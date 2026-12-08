const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;

app.use(cors());
app.use(express.json({ limit: '5mb' }));

// متغيرات البيئة من Render
const RESEND_API_KEY = (process.env.RESEND_API_KEY || '').trim();
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const RESEND_FROM = (process.env.RESEND_FROM || 'HAYA STORY <onboarding@resend.dev>').trim();
const FIVESIM_API_KEY = (process.env.FIVESIM_API_KEY || process.env.SIM5_API_KEY || '').trim();
const TOKEN_SECRET = (process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex')).trim();

// إعدادات التحقق المباشر من إيداعات USDT (TRC20) على شبكة TRON
const USDT_TRC20_WALLET = (process.env.USDT_TRC20_WALLET || '').trim();
const USDT_TRC20_CONTRACT = (process.env.USDT_TRC20_CONTRACT || 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').trim();
const TRONGRID_API_KEY = (process.env.TRONGRID_API_KEY || '').trim();
const FIREBASE_PROJECT_ID = (process.env.FIREBASE_PROJECT_ID || 'haya-story-store').trim();
const FIREBASE_WEB_API_KEY = (process.env.FIREBASE_WEB_API_KEY || '').trim();

// تخزين مؤقت للرموز والجلسات والأسعار والمعاملات والأقفال
const otpStore = new Map();
const adminSessions = new Map();
const usedTxIds = new Set();
const txLocks = new Set();
const userLocks = new Set();
const rateLimitStore = new Map();

let pricesCache = {
  data: null,
  expiresAt: 0
};

const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PRICES_CACHE_TTL_MS = 5 * 60 * 1000;

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of otpStore.entries()) {
    if (v.expiresAt <= now) otpStore.delete(k);
  }
  for (const [k, v] of adminSessions.entries()) {
    if (v.expiresAt <= now) adminSessions.delete(k);
  }
  for (const [k, v] of rateLimitStore.entries()) {
    if (v.resetAt <= now) rateLimitStore.delete(k);
  }
}, 5 * 60 * 1000);

function getClientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.ip || 'unknown';
}

function createRateLimiter({ windowMs, maxRequests, keyPrefix, message }) {
  return (req, res, next) => {
    const now = Date.now();
    const ip = getClientIp(req);
    const key = `${keyPrefix}:${ip}`;
    let entry = rateLimitStore.get(key);

    if (!entry || entry.resetAt <= now) {
      entry = { count: 1, resetAt: now + windowMs };
      rateLimitStore.set(key, entry);
      return next();
    }

    entry.count += 1;
    if (entry.count > maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.set('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        ok: false,
        error: message || 'تم تجاوز الحد المسموح من الطلبات، يرجى المحاولة لاحقاً.'
      });
    }

    return next();
  };
}

function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function createSessionToken(email) {
  const raw = `${email}:${Date.now()}:${crypto.randomBytes(16).toString('hex')}`;
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(raw).digest('hex');
  return Buffer.from(`${raw}:${sig}`).toString('base64url');
}

function requireAdminAuth(req, res, next) {
  const token = String(
    req.headers['x-admin-token'] ||
    req.headers['authorization']?.replace(/^Bearer\s+/i, '') ||
    ''
  ).trim();

  if (!token) {
    return res.status(401).json({ ok: false, error: 'مطلوب رمز جلسة الأدمن (X-Admin-Token)' });
  }

  const session = adminSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    adminSessions.delete(token);
    return res.status(401).json({ ok: false, error: 'انتهت صلاحية جلسة الأدمن، أعد تسجيل الدخول' });
  }

  req.adminEmail = session.email;
  next();
}

async function verifyFirebaseUserToken(req) {
  const authHeader = String(req.headers['authorization'] || '').trim();
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const idToken = match ? match[1].trim() : '';
  if (!idToken || idToken.length > 4096) {
    const err = new Error('يرجى تسجيل الدخول أولاً.');
    err.statusCode = 401;
    throw err;
  }

  if (!FIREBASE_WEB_API_KEY) {
    const err = new Error('إعداد التحقق من المستخدم (FIREBASE_WEB_API_KEY) غير مضبوط على السيرفر.');
    err.statusCode = 500;
    throw err;
  }

  const lookupRes = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    }
  );
  const lookupJson = await lookupRes.json().catch(() => ({}));
  const u = Array.isArray(lookupJson?.users) ? lookupJson.users[0] : null;
  if (!lookupRes.ok || !u || !u.localId || u.disabled) {
    const err = new Error('انتهت صلاحية جلسة المستخدم أو الرمز غير صالح.');
    err.statusCode = 401;
    throw err;
  }

  return {
    uid: String(u.localId),
    email: String(u.email || '').trim().toLowerCase(),
    idToken
  };
}

function normalizeTxId(raw) {
  const str = String(raw || '').trim();
  const match = str.match(/^[a-fA-F0-9]{64}$/);
  return match ? match[0].toLowerCase() : '';
}

function buildTronHeaders() {
  const h = { Accept: 'application/json' };
  if (TRONGRID_API_KEY) {
    h['TRON-PRO-API-KEY'] = TRONGRID_API_KEY;
  }
  return h;
}

async function inspectTronUsdtTransaction(txId) {
  if (!USDT_TRC20_WALLET) {
    const err = new Error('عنوان محفظة USDT_TRC20_WALLET غير مضبوط في متغيرات البيئة على Render.');
    err.statusCode = 500;
    throw err;
  }

  const headers = buildTronHeaders();
  const infoRes = await fetch(`https://api.trongrid.io/v1/transactions/${encodeURIComponent(txId)}`, { headers });
  const infoJson = await infoRes.json().catch(() => ({}));
  const txObj = Array.isArray(infoJson?.data) ? infoJson.data[0] : null;

  if (!infoRes.ok || !txObj) {
    const err = new Error('لم يتم العثور على المعاملة على شبكة TRON أو أنها لم تُفهرس بعد.');
    err.statusCode = 404;
    throw err;
  }

  const contractRet = txObj?.ret?.[0]?.contractRet;
  if (contractRet && contractRet !== 'SUCCESS') {
    const err = new Error(`المعاملة على شبكة TRON غير ناجحة (${contractRet}).`);
    err.statusCode = 400;
    throw err;
  }

  const eventsRes = await fetch(`https://api.trongrid.io/v1/transactions/${encodeURIComponent(txId)}/events`, { headers });
  const eventsJson = await eventsRes.json().catch(() => ({}));
  const events = Array.isArray(eventsJson?.data) ? eventsJson.data : [];

  const transferEvent = events.find((ev) => {
    const evName = String(ev?.event_name || '').toLowerCase();
    const contractAddr = String(ev?.contract_address || '').trim();
    const toAddr = String(ev?.result?.to || ev?.result?._to || '').trim();
    return (
      evName === 'transfer' &&
      contractAddr === USDT_TRC20_CONTRACT &&
      toAddr === USDT_TRC20_WALLET
    );
  });

  if (!transferEvent) {
    const err = new Error('المعاملة ليست تحويل USDT (TRC20) إلى عنوان المحفظة المعتمد.');
    err.statusCode = 400;
    throw err;
  }

  const rawValue = transferEvent?.result?.value ?? transferEvent?.result?._value ?? '0';
  const decimals = Number(transferEvent?.token_info?.decimals ?? 6);
  const actualAmount = Number((Number(rawValue) / Math.pow(10, decimals)).toFixed(6));

  if (!Number.isFinite(actualAmount) || actualAmount <= 0) {
    const err = new Error('قيمة المبلغ المحول في المعاملة غير صالحة.');
    err.statusCode = 400;
    throw err;
  }

  return {
    txId,
    toAddress: USDT_TRC20_WALLET,
    fromAddress: String(transferEvent?.result?.from || transferEvent?.result?._from || '').trim(),
    contractAddress: USDT_TRC20_CONTRACT,
    actualAmount
  };
}

function toFirestoreValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') return { doubleValue: val };
  if (typeof val === 'string') return { stringValue: val };
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map(toFirestoreValue) } };
  }
  if (typeof val === 'object') {
    const fields = {};
    for (const [k, v] of Object.entries(val)) {
      if (v !== undefined) fields[k] = toFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

function fromFirestoreValue(fv) {
  if (!fv || typeof fv !== 'object') return null;
  if ('stringValue' in fv) return fv.stringValue;
  if ('doubleValue' in fv) return Number(fv.doubleValue);
  if ('integerValue' in fv) return Number(fv.integerValue);
  if ('booleanValue' in fv) return Boolean(fv.booleanValue);
  if ('nullValue' in fv) return null;
  if ('arrayValue' in fv) return (fv.arrayValue?.values || []).map(fromFirestoreValue);
  if ('mapValue' in fv) {
    const out = {};
    for (const [k, v] of Object.entries(fv.mapValue?.fields || {})) {
      out[k] = fromFirestoreValue(v);
    }
    return out;
  }
  return null;
}

function parseFirestoreDocFields(docJson) {
  const out = {};
  for (const [k, v] of Object.entries(docJson?.fields || {})) {
    out[k] = fromFirestoreValue(v);
  }
  return out;
}

function buildFirestoreAuthHeaders(idToken = '') {
  const h = { 'Content-Type': 'application/json' };
  if (idToken) {
    h['Authorization'] = `Bearer ${idToken}`;
  }
  return h;
}

async function getFirestoreDoc(collectionName, docId, idToken = '') {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}/${encodeURIComponent(docId)}`;
  const res = await fetch(url, { headers: buildFirestoreAuthHeaders(idToken) });
  if (res.status === 404) return null;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    console.warn(`[Firestore GET ${collectionName}/${docId}] status=${res.status}`, json?.error?.message || '');
    return null;
  }
  return parseFirestoreDocFields(json);
}

async function upsertFirestoreDoc(collectionName, docId, fieldsObj, maskKeys = null, idToken = '', softFailOnPermission = false) {
  const keys = maskKeys || Object.keys(fieldsObj);
  const updateMaskParams = keys.map((k) => `updateMask.fieldPaths=${encodeURIComponent(k)}`).join('&');
  const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}/${encodeURIComponent(docId)}`;
  const url = updateMaskParams ? `${baseUrl}?${updateMaskParams}` : baseUrl;

  const res = await fetch(url, {
    method: 'PATCH',
    headers: buildFirestoreAuthHeaders(idToken),
    body: JSON.stringify({
      fields: Object.fromEntries(
        keys.filter((k) => fieldsObj[k] !== undefined).map((k) => [k, toFirestoreValue(fieldsObj[k])])
      )
    })
  });

  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = json?.error?.message || 'تعذر تحديث البيانات في قاعدة البيانات.';
    if (softFailOnPermission && (res.status === 403 || msg.includes('Missing or insufficient permissions'))) {
      console.warn(`[Firestore PATCH soft-skip ${collectionName}/${docId}]`, msg);
      return null;
    }
    const err = new Error(msg);
    err.statusCode = 502;
    throw err;
  }
  return parseFirestoreDocFields(json);
}

async function createFirestoreDoc(collectionName, fieldsObj, idToken = '') {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: buildFirestoreAuthHeaders(idToken),
    body: JSON.stringify({
      fields: Object.fromEntries(
        Object.entries(fieldsObj).filter(([, v]) => v !== undefined).map(([k, v]) => [k, toFirestoreValue(v)])
      )
    })
  });
  return res.json().catch(() => ({}));
}

async function sendOtpEmailViaResend(toEmail, code) {
  if (!RESEND_API_KEY) {
    throw new Error('مفتاح RESEND_API_KEY غير مضبوط في متغيرات البيئة على Render');
  }

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: RESEND_FROM,
      to: [toEmail],
      subject: 'رمز التحقق للدخول إلى لوحة تحكم HAYA STORY',
      html: `
        <div dir="rtl" style="font-family: Arial, sans-serif; line-height: 1.7; color: #111;">
          <h2>رمز التحقق - HAYA STORY</h2>
          <p>استخدم رمز التحقق التالي لإتمام الدخول إلى لوحة التحكم:</p>
          <div style="font-size: 28px; font-weight: bold; letter-spacing: 6px; padding: 12px 18px; background: #f3f4f6; display: inline-block; border-radius: 8px;">
            ${code}
          </div>
          <p style="color: #555; font-size: 13px;">الرمز صالح لمدة 10 دقائق فقط. إذا لم تطلب هذا الرمز فتجاهل الرسالة.</p>
        </div>
      `
    })
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || data.error || `فشل إرسال البريد عبر Resend (${response.status})`);
  }

  return data;
}

// =========================================================================
// مسارات 5sim الحالية (محفوظة بالكامل دون أي تغيير أو مساس)
// =========================================================================
async function fetchFiveSimProfile() {
  if (!FIVESIM_API_KEY) {
    const err = new Error('مفتاح FIVESIM_API_KEY غير مضبوط في Render');
    err.statusCode = 500;
    throw err;
  }

  const response = await fetch('https://5sim.net/v1/user/profile', {
    headers: {
      Authorization: `Bearer ${FIVESIM_API_KEY}`,
      Accept: 'application/json'
    }
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(data.message || data.error || 'فشل جلب بيانات حساب 5sim');
    err.statusCode = response.status || 502;
    throw err;
  }

  return data;
}

async function fetchFiveSimGuestPrices(product = '', country = '') {
  const queryParams = new URLSearchParams();
  if (product) queryParams.set('product', String(product).trim().toLowerCase());
  if (country) queryParams.set('country', String(country).trim().toLowerCase());

  const qs = queryParams.toString();
  const url = `https://5sim.net/v1/guest/prices${qs ? `?${qs}` : ''}`;

  if (!qs && pricesCache.data && pricesCache.expiresAt > Date.now()) {
    return pricesCache.data;
  }

  const response = await fetch(url, {
    headers: { Accept: 'application/json' }
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(data.message || data.error || 'فشل جلب أسعار الخدمات والدول من المزوّد');
    err.statusCode = response.status || 502;
    throw err;
  }

  if (!qs) {
    pricesCache = {
      data,
      expiresAt: Date.now() + PRICES_CACHE_TTL_MS
    };
  }

  return data;
}

function buildCountriesListForProduct(rawPrices, product) {
  const prodKey = String(product || '').trim().toLowerCase();
  const countries = [];

  if (!rawPrices || typeof rawPrices !== 'object') {
    return countries;
  }

  if (prodKey && rawPrices[prodKey] && typeof rawPrices[prodKey] === 'object') {
    const byCountry = rawPrices[prodKey];
    for (const [countryCode, operators] of Object.entries(byCountry)) {
      const entry = summarizeCountryOperators(countryCode, operators);
      if (entry) countries.push(entry);
    }
  } else {
    for (const [countryCode, productsMap] of Object.entries(rawPrices)) {
      if (!productsMap || typeof productsMap !== 'object') continue;
      const operators = prodKey ? productsMap[prodKey] : null;
      if (!operators || typeof operators !== 'object') continue;
      const entry = summarizeCountryOperators(countryCode, operators);
      if (entry) countries.push(entry);
    }
  }

  countries.sort((a, b) => a.basePrice - b.basePrice);
  return countries;
}

function summarizeCountryOperators(countryCode, operators) {
  if (!operators || typeof operators !== 'object') return null;
  let minCost = Infinity;
  let totalCount = 0;

  for (const [, info] of Object.entries(operators)) {
    if (!info || typeof info !== 'object') continue;
    const cost = Number(info.cost);
    const count = Number(info.count || 0);
    if (Number.isFinite(cost) && cost > 0 && count > 0) {
      if (cost < minCost) minCost = cost;
      totalCount += count;
    }
  }

  if (!Number.isFinite(minCost) || minCost === Infinity) {
    return null;
  }

  return {
    country: String(countryCode).toLowerCase(),
    basePrice: Number(minCost.toFixed(4)),
    availableCount: totalCount
  };
}

async function handleFiveSimBalance(req, res) {
  try {
    const data = await fetchFiveSimProfile();
    return res.json({
      ok: true,
      balance: data.balance,
      rating: data.rating,
      email: data.email,
      profile: data
    });
  } catch (err) {
    console.error('Error in 5sim handler:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر الاتصال بخدمة 5sim'
    });
  }
}

function sanitizeSlug(val, fallback, maxLen = 32) {
  const clean = String(val || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, maxLen);
  return clean || fallback;
}

async function handleBuyFiveSimNumber(req, res) {
  let authUser = null;
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    authUser = await verifyFirebaseUserToken(req);

    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً، انتظر لحظة.' });
    }
    userLocks.add(authUser.uid);

    const source = req.method === 'POST' ? { ...req.query, ...req.body } : req.query;
    const country = sanitizeSlug(source.country, 'usa');
    const product = sanitizeSlug(source.product, 'whatsapp');
    const operator = sanitizeSlug(source.operator, 'any');

    const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
    const currentBalance = userDoc ? Number(userDoc.balance ?? 0) : 0;

    console.log(`[BUY START] uid=${authUser.uid} email=${authUser.email} country=${country} product=${product} currentBalance=${currentBalance}`);

    if (!Number.isFinite(currentBalance) || currentBalance <= 0) {
      console.log(`[BUY REJECTED - ZERO BALANCE] uid=${authUser.uid} currentBalance=${currentBalance}`);
      return res.status(402).json({
        ok: false,
        error: `رصيدك الحالي (${currentBalance}) غير كافٍ لإتمام شراء هذا الرقم.`
      });
    }

    const buyUrl = `https://5sim.net/v1/user/buy/activation/${encodeURIComponent(country)}/${encodeURIComponent(operator)}/${encodeURIComponent(product)}`;
    const r = await fetch(buyUrl, {
      headers: {
        Authorization: `Bearer ${FIVESIM_API_KEY}`,
        Accept: 'application/json'
      }
    });

    const text = await r.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }

    if (!r.ok) {
      console.log(`[BUY 5SIM ERROR] uid=${authUser.uid} status=${r.status} body=${text}`);
      const rawErrText = typeof data === 'string'
        ? data
        : (data.message || data.error || text || 'تعذر شراء الرقم من المزوّد');
      const friendlyErr = String(rawErrText).toLowerCase().includes('not enough user balance')
        ? 'يرجى الانتظار ريثما يتم إتمام التحديثات الحالية على الخدمة، والمحاولة بعد قليل.'
        : rawErrText;

      return res.status(r.status === 400 ? 400 : (r.status || 502)).json({
        ok: false,
        error: friendlyErr
      });
    }

    const price = Number(data.price || 0);
    console.log(`[BUY 5SIM OK] uid=${authUser.uid} id=${data.id} phone=${data.phone} price=${price} currentBalance=${currentBalance}`);

    if (!Number.isFinite(price) || price <= 0 || currentBalance < price) {
      if (data.id) {
        await fetch(`https://5sim.net/v1/user/cancel/${encodeURIComponent(String(data.id))}`, {
          headers: { Authorization: `Bearer ${FIVESIM_API_KEY}`, Accept: 'application/json' }
        }).catch(() => {});
      }
      return res.status(402).json({
        ok: false,
        error: `رصيدك (${currentBalance}) أقل من سعر الرقم (${price}).`
      });
    }

    const newBalance = Number((currentBalance - price).toFixed(4));
    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: userDoc?.email || authUser.email || '',
      name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

    const orderDocId = `${authUser.uid}_${String(data.id)}`;
    await upsertFirestoreDoc('number_orders', orderDocId, {
      orderId: String(data.id),
      userId: authUser.uid,
      userEmail: authUser.email || '',
      phone: String(data.phone || ''),
      country: data.country || country,
      product: data.product || product,
      price,
      status: data.status || 'PENDING',
      createdAtIso: new Date().toISOString()
    }, null, authUser.idToken, true);

    console.log(`[BUY SUCCESS] uid=${authUser.uid} newBalance=${newBalance}`);

    return res.json({
      ok: true,
      id: data.id,
      phone: data.phone,
      status: data.status,
      price,
      newBalance,
      country: data.country || country,
      product: data.product || product,
      sms: Array.isArray(data.sms) ? data.sms : []
    });
  } catch (err) {
    console.error('Error in /api/5sim/buy:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message || 'خطأ أثناء شراء الرقم' });
  } finally {
    if (authUser?.uid) userLocks.delete(authUser.uid);
  }
}

async function handleCheckFiveSimOrder(req, res) {
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    await verifyFirebaseUserToken(req);

    const id = String(req.params.id || '').trim();
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) {
      return res.status(400).json({ ok: false, error: 'رقم الطلب غير صالح' });
    }

    const r = await fetch(`https://5sim.net/v1/user/check/${encodeURIComponent(id)}`, {
      headers: {
        Authorization: `Bearer ${FIVESIM_API_KEY}`,
        Accept: 'application/json'
      }
    });

    const text = await r.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = {}; }

    if (!r.ok) {
      return res.status(r.status || 502).json({
        ok: false,
        error: data.message || data.error || text || 'تعذر فحص حالة الرقم'
      });
    }

    const smsList = Array.isArray(data.sms) ? data.sms : [];
    const lastSms = smsList.length > 0 ? smsList[smsList.length - 1] : null;
    const code = lastSms ? String(lastSms.code || lastSms.text || '').trim() : '';

    return res.json({
      ok: true,
      id: data.id,
      phone: data.phone,
      status: data.status,
      code,
      sms: smsList
    });
  } catch (err) {
    console.error('Error in /api/5sim/check:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message || 'خطأ أثناء فحص كود التفعيل' });
  }
}

async function handleCancelFiveSimOrder(req, res) {
  let authUser = null;
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    authUser = await verifyFirebaseUserToken(req);
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً.' });
    }
    userLocks.add(authUser.uid);

    const id = String(req.params.id || '').trim();
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) {
      return res.status(400).json({ ok: false, error: 'رقم الطلب غير صالح' });
    }

    const orderDocId = `${authUser.uid}_${id}`;
    const orderDoc = await getFirestoreDoc('number_orders', orderDocId, authUser.idToken);
    if (orderDoc && orderDoc.userId && orderDoc.userId !== authUser.uid) {
      return res.status(403).json({ ok: false, error: 'لا تملك صلاحية إلغاء هذا الطلب.' });
    }

    const r = await fetch(`https://5sim.net/v1/user/cancel/${encodeURIComponent(id)}`, {
      headers: {
        Authorization: `Bearer ${FIVESIM_API_KEY}`,
        Accept: 'application/json'
      }
    });

    const text = await r.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }

    if (!r.ok) {
      return res.status(r.status || 502).json({
        ok: false,
        error: typeof data === 'string' ? data : (data.message || data.error || text || 'تعذر إلغاء الرقم من المزوّد')
      });
    }

    const refundDocId = `${authUser.uid}_${id}`;
    const refundDoc = await getFirestoreDoc('refunded_orders', refundDocId, authUser.idToken);
    const refundAmount = Number(orderDoc?.price || data?.price || 0);
    let newBalance = null;

    if (!refundDoc && Number.isFinite(refundAmount) && refundAmount > 0) {
      const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
      const currentBal = userDoc ? Number(userDoc.balance || 0) : 0;
      newBalance = Number((currentBal + refundAmount).toFixed(4));

      await upsertFirestoreDoc('users', authUser.uid, {
        uid: authUser.uid,
        email: userDoc?.email || authUser.email || '',
        name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
        balance: newBalance
      }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

      await upsertFirestoreDoc('refunded_orders', refundDocId, {
        orderId: id,
        userId: authUser.uid,
        amount: refundAmount,
        refundedAtIso: new Date().toISOString()
      }, null, authUser.idToken, true);
    }

    return res.json({ ok: true, newBalance, data });
  } catch (err) {
    console.error('Error in /api/5sim/cancel:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message || 'خطأ أثناء إلغاء الرقم' });
  } finally {
    if (authUser?.uid) userLocks.delete(authUser.uid);
  }
}

// =========================================================================
// [محدّث] مسارات المزودين الخارجيين (ReloadFox وغيره) - معزولة تماماً عن 5sim
// =========================================================================
const ENV_API_KEY_PATTERN = /^[A-Z0-9_]+_API_KEY$/;

function resolveProviderApiKeyFromEnv(varName) {
  const cleanName = String(varName || '').trim().toUpperCase();
  if (!ENV_API_KEY_PATTERN.test(cleanName)) {
    const err = new Error('قيد أمني: يُسمح فقط بأسماء المتغيرات التي تنتهي بـ _API_KEY (أحرف كبيرة وأرقام و _).');
    err.statusCode = 400;
    throw err;
  }
  const secretVal = String(process.env[cleanName] || '').trim();
  return { cleanName, exists: Boolean(secretVal), secretVal };
}

function buildProviderAuthHeaders(authType, apiKey) {
  const headers = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-Currency': 'usd'
  };
  const mode = String(authType || 'bearer').toLowerCase();
  if (mode === 'x-api-key') {
    headers['X-API-Key'] = apiKey;
  } else if (mode === 'api-token') {
    headers['api-token'] = apiKey;
  } else if (mode === 'query') {
    // يتم تمريره في الرابط عند الطلب
  } else {
    headers['Authorization'] = `Bearer ${apiKey}`;
  }
  return headers;
}

function appendQueryApiKeyIfNeeded(rawUrl, authType, apiKey) {
  const mode = String(authType || 'bearer').toLowerCase();
  if (mode !== 'query') return rawUrl;
  const u = new URL(rawUrl);
  if (!u.searchParams.has('api_key') && !u.searchParams.has('token')) {
    u.searchParams.set('api_key', apiKey);
  }
  return u.toString();
}

function validateSafeExternalUrl(rawUrl) {
  const parsed = new URL(String(rawUrl || '').trim());
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('رابط API غير صالح.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '0.0.0.0' ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    host.startsWith('169.254.')
  ) {
    throw new Error('عنوان الخادم غير مسموح به أمنياً.');
  }
  return parsed.toString().replace(/\/+$/, '');
}


function inferDefaultFieldsFromProductMeta(item) {
  const rawType = String(item?.type || item?.delivery_type || item?.deliveryType || '').toLowerCase();
  const textBlob = [
    item?.name,
    item?.name_ar,
    item?.title,
    item?.title_ar,
    item?.category,
    item?.category_name,
    item?.category_name_ar,
    item?.sub_category,
    item?.sub_category_ar,
    item?.game,
    item?.app,
    item?.brand
  ]
    .map(v => (v && typeof v === 'object' ? `${v.ar || ''} ${v.en || ''}` : String(v || '')))
    .join(' ')
    .toLowerCase();

  // If clearly voucher/giftcard/code only and not direct topup, skip auto-forcing unless specified
  const isCodeCard =
    rawType.includes('card') ||
    rawType.includes('voucher') ||
    rawType.includes('pin') ||
    rawType.includes('serial') ||
    /\b(gift\s*card|voucher|itunes|google\s*play|playstation\s*store|xbox\s*card|steam\s*wallet|بطاقة|قسيمة|أكواد|كود)\b/i.test(textBlob);

  const isDirectTopupGameOrApp =
    rawType.includes('topup') ||
    rawType.includes('direct') ||
    rawType.includes('id') ||
    /(pubg|ببجي|بوبجي|شدات|uc\b|free\s*fire|فري\s*فاير|جواهر|mobile\s*legends|موبايل\s*ليجند|jawaker|جواكر|yalla\s*ludo|يلا\s*لودو|bigo|بيجو|likee|لايكي|tiktok|تيك\s*توك|genshin|قنشن|valorant|فالورانت|call\s*of\s*duty|كود\s*موبايل|efootball|بيس|fifa|فيفا|fc\s*mobile|roblox|روبلوكس|شحن\s*فوري|عبر\s*id|بالايدي)/i.test(textBlob);

  const needsZone =
    Boolean(item?.zone_id || item?.requires_zone || item?.need_zone || item?.server_id) ||
    /(mobile\s*legends|موبايل\s*ليجند|genshin|قنشن)/i.test(textBlob);

  const inferred = [];
  if (isDirectTopupGameOrApp && !isCodeCard) {
    inferred.push({
      key: 'player_id',
      label: String(item?.id_label || item?.field_label || 'معرّف الحساب / Player ID').trim(),
      placeholder: 'أدخل رقم الـ ID هنا بدقة...',
      required: true
    });
    if (needsZone) {
      inferred.push({
        key: 'zone_id',
        label: String(item?.zone_label || 'رقم السيرفر / Zone ID').trim(),
        placeholder: 'أدخل Zone ID...',
        required: true
      });
    }
  }
  return inferred;
}

function extractDynamicInputFields(item) {
  const fields = [];
  const rawFields = Array.isArray(item?.fields)
    ? item.fields
    : Array.isArray(item?.required_fields)
      ? item.required_fields
      : Array.isArray(item?.inputs)
        ? item.inputs
        : Array.isArray(item?.parameters)
          ? item.parameters
          : [];

  for (const f of rawFields) {
    if (typeof f === 'string') {
      const k = f.trim();
      if (k) {
        fields.push({
          key: k,
          label: k === 'zone_id' || k === 'server_id' ? 'رقم السيرفر (Zone / Server ID)' : 'معرّف الحساب (Player ID)',
          placeholder: `أدخل ${k}...`,
          required: true
        });
      }
    } else if (f && typeof f === 'object') {
      const k = String(f.name || f.key || f.id || f.field || '').trim();
      if (k) {
        fields.push({
          key: k,
          label: String(f.label || f.title || f.display_name || k).trim(),
          placeholder: String(f.placeholder || f.hint || `أدخل ${f.label || k}...`).trim(),
          required: f.required !== false,
          options: Array.isArray(f.options) ? f.options : null
        });
      }
    }
  }

  if (fields.length === 0) {
    const needsPlayer = Boolean(
      item?.requires_id ||
      item?.need_id ||
      item?.player_id ||
      item?.requiresPlayerId ||
      String(item?.type || '').toLowerCase().includes('topup') ||
      String(item?.type || '').toLowerCase().includes('direct')
    );
    if (needsPlayer) {
      fields.push({
        key: 'player_id',
        label: String(item?.id_label || item?.field_label || 'معرّف الحساب / Player ID').trim(),
        placeholder: 'أدخل رقم الـ ID هنا بدقة...',
        required: true
      });
      if (item?.zone_id || item?.requires_zone || item?.need_zone || item?.server_id) {
        fields.push({
          key: 'zone_id',
          label: String(item?.zone_label || 'رقم السيرفر / Zone ID').trim(),
          placeholder: 'أدخل Zone ID...',
          required: true
        });
      }
    } else {
      const inferred = inferDefaultFieldsFromProductMeta(item);
      fields.push(...inferred);
    }
  }

  return fields;
}

function extractProductPriceUsd(item) {
  if (!item || typeof item !== 'object') return 0;
  const candidates = [
    item.price_usd,
    item.usd_price,
    item.price,
    item.cost,
    item.rate,
    item.amount,
    item.sell_price,
    item.min_price,
    item?.pricing?.usd,
    item?.pricing?.price,
    item?.prices?.USD,
    item?.prices?.usd
  ];
  for (const val of candidates) {
    if (val !== undefined && val !== null && typeof val !== 'object') {
      const n = Number(val);
      if (Number.isFinite(n) && n > 0) return n;
    }
  }
  return 0;
}

function extractProductNameAr(item, idx = 0) {
  if (!item || typeof item !== 'object') return `منتج ${idx + 1}`;
  const raw =
    item.name_ar ??
    item.title_ar ??
    (typeof item.name === 'object' ? (item.name.ar || item.name.en) : item.name) ??
    (typeof item.title === 'object' ? (item.title.ar || item.title.en) : item.title) ??
    item.product_name ??
    item.service_name ??
    `منتج ${idx + 1}`;
  return String(raw).trim();
}

function extractProductCategoryAr(item) {
  if (!item || typeof item !== 'object') return 'تصنيف عام';
  const catObj = item.category;
  if (catObj && typeof catObj === 'object') {
    return String(catObj.name_ar || catObj.name || catObj.title || 'تصنيف عام').trim();
  }
  return String(
    item.category_name_ar ??
    item.category_name ??
    item.category ??
    item.group ??
    item.brand ??
    'تصنيف عام'
  ).trim();
}

function normalizeRemoteCatalogItems(rawJson) {
  const itemsList = Array.isArray(rawJson)
    ? rawJson
    : Array.isArray(rawJson?.data)
      ? rawJson.data
      : Array.isArray(rawJson?.products)
        ? rawJson.products
        : Array.isArray(rawJson?.data?.products)
          ? rawJson.data.products
          : Array.isArray(rawJson?.items)
            ? rawJson.items
            : Array.isArray(rawJson?.services)
              ? rawJson.services
              : [];

  return itemsList.map((item, idx) => {
    const id = String(item?.id ?? item?.product_id ?? item?.productId ?? item?.service ?? item?.code ?? `item_${idx}`);
    const name = extractProductNameAr(item, idx);
    const category = extractProductCategoryAr(item);
    const categoryId = String(
      item?.category_id ??
      item?.categoryId ??
      (typeof item?.category === 'object' ? item.category.id : '') ??
      ''
    ).trim();
    const subCategory = String(
      item?.sub_category_ar ??
      item?.sub_category ??
      item?.subcategory ??
      item?.game ??
      item?.app ??
      item?.brand ??
      ''
    ).trim();
    const price = extractProductPriceUsd(item);
    const activeFlag = item?.active !== undefined
      ? Boolean(item.active)
      : item?.in_stock !== undefined
        ? Boolean(item.in_stock)
        : item?.available !== undefined
          ? Boolean(item.available)
          : String(item?.status || 'active').toLowerCase() !== 'inactive';
    const inputFields = extractDynamicInputFields(item);
    const requiresPlayerId = inputFields.length > 0;
    const idLabel = inputFields[0]?.label || 'معرّف الحساب / Player ID';

    return {
      externalId: id,
      name,
      category,
      categoryId,
      subCategory,
      basePrice: Number.isFinite(price) && price > 0 ? price : 0,
      active: activeFlag,
      requiresPlayerId,
      idLabel,
      inputFields
    };
  });
}

// حساب السعر النهائي للباقة حسب أولوية الهوامش:
// 1. هامش الباقة المخصص
// 2. هامش القسم الفرعي (subCategory)
// 3. هامش القسم الرئيسي (mainCategory)
// 4. هامش المزود الافتراضي
function computeSellPriceUsdServer({
  basePrice,
  providerCurrency = 'USD',
  exchangeRate = 11000,
  pkg = null,
  subCat = null,
  mainCat = null,
  provider = null
}) {
  let baseUsd = Number(basePrice || 0);
  if (!Number.isFinite(baseUsd) || baseUsd <= 0) return 0;

  if (String(providerCurrency || 'USD').toUpperCase() === 'SYP') {
    baseUsd = exchangeRate > 0 ? (baseUsd / exchangeRate) : baseUsd;
  }

  let marginType = 'percent';
  let marginVal = 0;

  if (pkg && pkg.customMarginType && pkg.customMarginType !== 'inherit') {
    marginType = pkg.customMarginType;
    marginVal = Number(pkg.customMarginVal || 0);
  } else if (subCat && subCat.marginType && subCat.marginType !== 'inherit') {
    marginType = subCat.marginType;
    marginVal = Number(subCat.marginVal || 0);
  } else if (mainCat && mainCat.marginType && mainCat.marginType !== 'inherit') {
    marginType = mainCat.marginType;
    marginVal = Number(mainCat.marginVal || 0);
  } else if (provider) {
    marginType = provider.marginType || 'percent';
    marginVal = Number(provider.marginVal || 0);
  }

  const finalUsd = marginType === 'fixed'
    ? baseUsd + marginVal
    : baseUsd * (1 + marginVal / 100);

  return Number(finalUsd.toFixed(2));
}

// فحص وجود متغير البيئة بدون كشف قيمته
app.post('/api/admin/providers/check-env', requireAdminAuth, (req, res) => {
  try {
    const { cleanName, exists } = resolveProviderApiKeyFromEnv(req.body?.envVarName);
    return res.json({
      ok: true,
      envVarName: cleanName,
      configured: exists,
      message: exists
        ? `المتغير ${cleanName} موجود ومضبوط على السيرفر.`
        : `المتغير ${cleanName} غير موجود حالياً في إعدادات Environment Variables على Render.`
    });
  } catch (err) {
    return res.status(err.statusCode || 400).json({ ok: false, error: err.message });
  }
});

// فحص رصيد المزود الديناميكي من السيرفر مباشرة
app.post('/api/admin/providers/balance', requireAdminAuth, async (req, res) => {
  try {
    const baseUrl = validateSafeExternalUrl(req.body?.baseUrl);
    const balancePath = String(req.body?.balancePath || '/api/account/balance').trim();
    const authType = String(req.body?.authType || 'bearer').trim();
    const { cleanName, exists, secretVal } = resolveProviderApiKeyFromEnv(req.body?.envVarName);

    if (!exists) {
      return res.status(400).json({
        ok: false,
        error: `متغير البيئة ${cleanName} غير مضبوط على Render.`
      });
    }

    const fullPath = balancePath.startsWith('http')
      ? balancePath
      : `${baseUrl}${balancePath.startsWith('/') ? '' : '/'}${balancePath}`;
    const targetUrl = appendQueryApiKeyIfNeeded(fullPath, authType, secretVal);

    const response = await fetch(targetUrl, {
      headers: buildProviderAuthHeaders(authType, secretVal)
    });
    const text = await response.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }

    if (!response.ok) {
      const detail = data?.message || data?.error || text || '';
      return res.status(response.status || 502).json({
        ok: false,
        error: `فشل جلب الرصيد من المزود (${response.status})${detail ? `: ${detail}` : ''}`
      });
    }

    const extractedBalance = Number(
      data?.balance ??
      data?.data?.balance ??
      data?.user?.balance ??
      data?.wallet?.balance ??
      data?.credit ??
      NaN
    );

    return res.json({
      ok: true,
      balance: Number.isFinite(extractedBalance) ? extractedBalance : null,
      currency: 'USD',
      raw: data
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر الاتصال بالمزود لجلب الرصيد.'
    });
  }
});


// جلب تفاصيل وحقول منتج فردي من المزود (GET /api/products/<id>) لاستخراج fields بدقة
app.post('/api/admin/providers/product-details', requireAdminAuth, async (req, res) => {
  try {
    const baseUrl = validateSafeExternalUrl(req.body?.baseUrl);
    const authType = String(req.body?.authType || 'bearer').trim();
    const externalId = String(req.body?.externalId || '').trim();
    const { cleanName, exists, secretVal } = resolveProviderApiKeyFromEnv(req.body?.envVarName);

    if (!externalId) {
      return res.status(400).json({ ok: false, error: 'معرّف المنتج الخارجي مطلوب.' });
    }
    if (!exists) {
      return res.status(400).json({ ok: false, error: `متغير البيئة ${cleanName} غير مضبوط على Render.` });
    }

    const headers = buildProviderAuthHeaders(authType, secretVal);
    const prodUrl = appendQueryApiKeyIfNeeded(
      `${baseUrl}/api/products/${encodeURIComponent(externalId)}`,
      authType,
      secretVal
    );

    const response = await fetch(prodUrl, { headers });
    const text = await response.text();
    let rawJson = {};
    try { rawJson = JSON.parse(text); } catch (_) { rawJson = {}; }

    if (!response.ok) {
      const detail = rawJson?.message || rawJson?.error || text || '';
      return res.status(response.status || 502).json({
        ok: false,
        error: `فشل جلب تفاصيل المنتج (${response.status})${detail ? `: ${detail}` : ''}`
      });
    }

    const prodObj = rawJson?.data && typeof rawJson.data === 'object' && !Array.isArray(rawJson.data)
      ? rawJson.data
      : (rawJson?.product && typeof rawJson.product === 'object' ? rawJson.product : rawJson);

    const inputFields = extractDynamicInputFields(prodObj);
    const basePrice = extractProductPriceUsd(prodObj);

    return res.json({
      ok: true,
      externalId,
      basePrice,
      inputFields,
      requiresPlayerId: inputFields.length > 0,
      idLabel: inputFields[0]?.label || 'معرّف الحساب / Player ID',
      raw: prodObj
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب تفاصيل المنتج من المزود.'
    });
  }
});

// جلب وتنظيم كتالوج المزود الديناميكي (مع دعم البحث المباشر /api/products/search و الفئات categoryId)
app.post('/api/admin/providers/catalog', requireAdminAuth, async (req, res) => {
  try {
    const baseUrl = validateSafeExternalUrl(req.body?.baseUrl);
    const catalogPath = String(req.body?.catalogPath || '/api/products').trim();
    const authType = String(req.body?.authType || 'bearer').trim();
    const searchQuery = String(req.body?.searchQuery || '').trim();
    const categoryId = String(req.body?.categoryId || '').trim();
    const { cleanName, exists, secretVal } = resolveProviderApiKeyFromEnv(req.body?.envVarName);

    if (!exists) {
      return res.status(400).json({
        ok: false,
        error: `متغير البيئة ${cleanName} غير مضبوط على Render.`
      });
    }

    const headers = buildProviderAuthHeaders(authType, secretVal);
    let targetPath = catalogPath;

    if (searchQuery) {
      targetPath = `/api/products/search?query=${encodeURIComponent(searchQuery)}&limit=50`;
    } else if (categoryId) {
      const sep = catalogPath.includes('?') ? '&' : '?';
      targetPath = `${catalogPath}${sep}categoryId=${encodeURIComponent(categoryId)}&limit=50`;
    }

    const fullPath = targetPath.startsWith('http')
      ? targetPath
      : `${baseUrl}${targetPath.startsWith('/') ? '' : '/'}${targetPath}`;
    const targetUrl = appendQueryApiKeyIfNeeded(fullPath, authType, secretVal);

    let response = await fetch(targetUrl, { headers });
    let text = await response.text();
    let rawJson = {};
    try { rawJson = JSON.parse(text); } catch (_) { rawJson = {}; }

    if (!response.ok) {
      const detail = rawJson?.message || rawJson?.error || text || '';
      return res.status(response.status || 502).json({
        ok: false,
        error: `فشل جلب الكتالوج من المزود (${response.status})${detail ? `: ${detail}` : ''}`
      });
    }

    let normalizedItems = normalizeRemoteCatalogItems(rawJson);

    // في حال أرجع المسار الرئيسي الفئات فقط بدون البضائع الفعلية ولم يُحدد بحث، نجلب عبر مسار البحث العام
    if (normalizedItems.length === 0 && !searchQuery && !categoryId) {
      const fallbackSearchUrl = appendQueryApiKeyIfNeeded(`${baseUrl}/api/products/search?query=&limit=50`, authType, secretVal);
      const searchRes = await fetch(fallbackSearchUrl, { headers }).catch(() => null);
      if (searchRes && searchRes.ok) {
        const searchJson = await searchRes.json().catch(() => ({}));
        normalizedItems = normalizeRemoteCatalogItems(searchJson);
      }
    }

    // استخراج الفئات الرئيسية المتوفرة في استجابة المزود لتسهيل التصفح داخل لوحة التحكم
    const rawCategories = Array.isArray(rawJson?.categories)
      ? rawJson.categories
      : Array.isArray(rawJson?.data?.categories)
        ? rawJson.data.categories
        : (Array.isArray(rawJson) && normalizedItems.every(it => it.basePrice === 0) ? rawJson : []);

    const categories = rawCategories
      .map((c, idx) => ({
        id: String(c?.id ?? c?.categoryId ?? c?.category_id ?? `cat_${idx}`),
        name: String(c?.name_ar ?? c?.name ?? c?.title_ar ?? c?.title ?? `فئة ${idx + 1}`).trim()
      }))
      .filter(c => c.name);

    return res.json({
      ok: true,
      total: normalizedItems.length,
      items: normalizedItems,
      categories
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب كتالوج المزود.'
    });
  }
});

// =========================================================================
// تحديث دوري تلقائي لأسعار المنتجات المستوردة من المزودين في الخلفية (كل 5 دقائق)
// =========================================================================

// حفظ الكتالوج الديناميكي والأقسام والصور والباقات مباشرة في Firebase Firestore
// مع توحيد وتحديث الباقات ذات نفس product_id (externalId) داخل نفس القسم الفرعي تلقائياً
app.post('/api/admin/dynamic-catalog/save', requireAdminAuth, async (req, res) => {
  try {
    const idToken = String(req.headers['x-firebase-token'] || '').trim();
    const providers = Array.isArray(req.body?.providers) ? req.body.providers : [];
    const categories = Array.isArray(req.body?.categories) ? req.body.categories : [];
    const subCategories = Array.isArray(req.body?.subCategories) ? req.body.subCategories : [];
    const incomingPackages = Array.isArray(req.body?.packages) ? req.body.packages : [];
    const updatedAtIso = String(req.body?.updatedAtIso || new Date().toISOString());

    const existingCatalogDoc = await getFirestoreDoc('settings', 'dynamic_catalog', idToken).catch(() => null);
    const existingPackages = Array.isArray(existingCatalogDoc?.packages) ? existingCatalogDoc.packages : [];
    const existingBySubAndProduct = new Map();
    for (const ep of existingPackages) {
      const subKey = String(ep?.subCategoryId || '').trim();
      const prodKey = String(ep?.externalId ?? ep?.product_id ?? '').trim();
      if (subKey && prodKey && !existingBySubAndProduct.has(`${subKey}::${prodKey}`)) {
        existingBySubAndProduct.set(`${subKey}::${prodKey}`, ep);
      }
    }

    const packages = incomingPackages.map((pkg) => {
      const subKey = String(pkg?.subCategoryId || '').trim();
      const prodKey = String(pkg?.externalId ?? pkg?.product_id ?? '').trim();
      if (!subKey || !prodKey) return pkg;
      const matchedExisting = existingBySubAndProduct.get(`${subKey}::${prodKey}`);
      if (matchedExisting && matchedExisting.id) {
        const preserveCustomName = matchedExisting.customTitleEdited && !pkg.customTitleEdited;
        return {
          ...matchedExisting,
          ...pkg,
          id: matchedExisting.id,
          title: preserveCustomName ? matchedExisting.title : pkg.title,
          customTitleEdited: Boolean(pkg.customTitleEdited || matchedExisting.customTitleEdited),
          externalId: prodKey,
          updatedAtIso
        };
      }
      return {
        ...pkg,
        externalId: prodKey
      };
    });

    const payload = {
      providers,
      categories,
      subCategories,
      packages,
      updatedAtIso
    };

    const saved = await upsertFirestoreDoc(
      'settings',
      'dynamic_catalog',
      payload,
      ['providers', 'categories', 'subCategories', 'packages', 'updatedAtIso'],
      idToken,
      false
    );

    return res.json({
      ok: true,
      counts: {
        providers: providers.length,
        categories: categories.length,
        subCategories: subCategories.length,
        packages: packages.length
      },
      savedAt: updatedAtIso,
      data: saved || payload
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر حفظ بيانات الكتالوج في قاعدة البيانات.'
    });
  }
});


// استيراد / تحديث باقات المزود في قسم فرعي محدد (UPDATE إذا كان product_id موجوداً في نفس القسم الفرعي، وإلا INSERT)
app.post('/api/admin/providers/import-packages', requireAdminAuth, async (req, res) => {
  try {
    const idToken = String(req.headers['x-firebase-token'] || '').trim();
    const providerId = String(req.body?.providerId || '').trim();
    const subCategoryId = String(req.body?.subCategoryId || '').trim();
    const items = Array.isArray(req.body?.items) ? req.body.items : [];

    if (!providerId || !subCategoryId || items.length === 0) {
      return res.status(400).json({ ok: false, error: 'بيانات المزود أو القسم الفرعي أو الباقات غير مكتملة.' });
    }

    const dynDoc = await getFirestoreDoc('settings', 'dynamic_catalog', idToken);
    if (!dynDoc) {
      return res.status(404).json({ ok: false, error: 'ملف الكتالوج غير موجود في قاعدة البيانات.' });
    }

    const providers = Array.isArray(dynDoc.providers) ? dynDoc.providers : [];
    const categories = Array.isArray(dynDoc.categories) ? dynDoc.categories : [];
    const subCategories = Array.isArray(dynDoc.subCategories) ? dynDoc.subCategories : [];
    const packages = Array.isArray(dynDoc.packages) ? dynDoc.packages : [];

    const prov = providers.find(p => String(p.id) === providerId);
    if (!prov) {
      return res.status(404).json({ ok: false, error: 'المزود المحدد غير موجود.' });
    }

    let inserted = 0;
    let updated = 0;
    const nowIso = new Date().toISOString();

    for (const item of items) {
      const productId = String(item?.externalId ?? item?.product_id ?? item?.id ?? '').trim();
      if (!productId) continue;

      const rawPrice = Number(item?.basePrice ?? item?.price ?? 0);
      const isAvailablePrice = Number.isFinite(rawPrice) && rawPrice > 0;
      const extractedFields = Array.isArray(item?.inputFields) ? item.inputFields : [];

      const existingMatches = packages.filter(
        p => String(p.subCategoryId) === subCategoryId && String(p.externalId ?? p.product_id ?? '').trim() === productId
      );

      if (existingMatches.length > 0) {
        for (const existingPkg of existingMatches) {
          existingPkg.providerId = providerId;
          if (!existingPkg.customTitleEdited) {
            existingPkg.title = String(item?.name || item?.title || existingPkg.title || '').trim();
          }
          existingPkg.subText = String(item?.subCategory || item?.category || existingPkg.subText || 'تسليم فوري').trim();
          existingPkg.basePrice = isAvailablePrice ? rawPrice : 0;
          existingPkg.providerCurrency = prov.currency || 'USD';
          existingPkg.active = item?.active !== false && isAvailablePrice;
          existingPkg.autoPausedByPriceZero = !isAvailablePrice;
          existingPkg.requiresPlayerId = extractedFields.length > 0 || Boolean(item?.requiresPlayerId);
          existingPkg.idLabel = extractedFields[0]?.label || item?.idLabel || existingPkg.idLabel || 'معرّف الحساب / Player ID';
          existingPkg.inputFields = extractedFields;
          existingPkg.updatedAtIso = nowIso;
        }
        updated += 1;
      } else {
        packages.push({
          id: `pkg_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
          subCategoryId,
          providerId,
          externalId: productId,
          title: String(item?.name || item?.title || `منتج ${productId}`).trim(),
          subText: String(item?.subCategory || item?.category || 'تسليم فوري').trim(),
          basePrice: isAvailablePrice ? rawPrice : 0,
          providerCurrency: prov.currency || 'USD',
          active: item?.active !== false && isAvailablePrice,
          autoPausedByPriceZero: !isAvailablePrice,
          requiresPlayerId: extractedFields.length > 0 || Boolean(item?.requiresPlayerId),
          idLabel: extractedFields[0]?.label || item?.idLabel || 'معرّف الحساب / Player ID',
          inputFields: extractedFields,
          customMarginType: 'inherit',
          customMarginVal: 0,
          createdAtIso: nowIso
        });
        inserted += 1;
      }
    }

    await upsertFirestoreDoc(
      'settings',
      'dynamic_catalog',
      { providers, categories, subCategories, packages, updatedAtIso: nowIso },
      ['providers', 'categories', 'subCategories', 'packages', 'updatedAtIso'],
      idToken,
      false
    );

    return res.json({
      ok: true,
      inserted,
      updated,
      packages
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر تنفيذ عملية الاستيراد والتحديث.'
    });
  }
});

async function syncAllDynamicCatalogPricesInBackground() {
  try {
    const dynDoc = await getFirestoreDoc('settings', 'dynamic_catalog');
    if (!dynDoc) return;

    const providers = Array.isArray(dynDoc.providers) ? dynDoc.providers : [];
    const packages = Array.isArray(dynDoc.packages) ? dynDoc.packages : [];
    if (!providers.length || !packages.length) return;

    const provMap = new Map(providers.map(p => [p.id, p]));
    let anyChanged = false;

    for (const pkg of packages) {
      const prov = provMap.get(pkg.providerId);
      if (!prov || !pkg.externalId) continue;

      try {
        const { exists, secretVal } = resolveProviderApiKeyFromEnv(prov.envVarName);
        if (!exists) continue;

        const baseUrl = validateSafeExternalUrl(prov.baseUrl);
        const headers = buildProviderAuthHeaders(prov.authType, secretVal);
        const prodUrl = appendQueryApiKeyIfNeeded(
          `${baseUrl}/api/products/${encodeURIComponent(String(pkg.externalId))}`,
          prov.authType,
          secretVal
        );

        const res = await fetch(prodUrl, { headers });
        if (!res.ok) continue;
        const json = await res.json().catch(() => ({}));
        const prodObj = json?.data && typeof json.data === 'object' && !Array.isArray(json.data) ? json.data : json;

        const liveBasePrice = extractProductPriceUsd(prodObj);
        const isActiveRemote = prodObj?.active !== undefined
          ? Boolean(prodObj.active)
          : prodObj?.in_stock !== undefined
            ? Boolean(prodObj.in_stock)
            : String(prodObj?.status || 'active').toLowerCase() !== 'inactive';

        if (liveBasePrice > 0) {
          if (Math.abs(Number(pkg.basePrice || 0) - liveBasePrice) > 0.0001) {
            pkg.basePrice = liveBasePrice;
            anyChanged = true;
          }
          if (isActiveRemote && (pkg.autoPausedByPriceZero || pkg.autoPausedBySource)) {
            pkg.active = true;
            pkg.autoPausedByPriceZero = false;
            pkg.autoPausedBySource = false;
            anyChanged = true;
          }
        } else {
          if (Number(pkg.basePrice || 0) !== 0) {
            pkg.basePrice = 0;
            anyChanged = true;
          }
          if (pkg.active !== false) {
            pkg.active = false;
            pkg.autoPausedByPriceZero = true;
            anyChanged = true;
          }
        }

        if (!isActiveRemote && pkg.active !== false) {
          pkg.active = false;
          pkg.autoPausedBySource = true;
          anyChanged = true;
        }
      } catch (_) {}
    }

    if (anyChanged) {
      await upsertFirestoreDoc(
        'settings',
        'dynamic_catalog',
        {
          packages,
          updatedAtIso: new Date().toISOString()
        },
        ['packages', 'updatedAtIso'],
        '',
        true
      );
      console.log('[AUTO PRICE SYNC] تم تحديث أسعار وحالة توفر الباقات المستوردة في الخلفية.');
    }
  } catch (err) {
    console.warn('[AUTO PRICE SYNC WARN]', err?.message || err);
  }
}

setInterval(syncAllDynamicCatalogPricesInBackground, 5 * 60 * 1000);
setTimeout(syncAllDynamicCatalogPricesInBackground, 20 * 1000);

// =========================================================================
// تنفيذ طلب شراء منتج رقمي مستورد:
// 1) السرية التامة: السيرفر يقرأ إعدادات المزود من Firestore داخلياً (بدون أي إشارة للمزود في المتصفح)
// 2) فحص السعر اللحظي GET /api/products/<product_id> وإعادة حساب سعر البيع بالهامش ومقارنته بالسعر المعروض
// 3) تنفيذ الشراء بخطوتين تلقائياً: POST /api/orders ثم POST /api/orders/<order_id>/pay مع {"paymentProvider": null}
// =========================================================================
app.post('/api/providers/order', buyLimiterSafeWrapper, async (req, res) => {
  let authUser = null;
  try {
    authUser = await verifyFirebaseUserToken(req);
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً، انتظر لحظة.' });
    }
    userLocks.add(authUser.uid);

    const packageId = String(req.body?.packageId || '').trim();
    const displayedSellPrice = Number(req.body?.displayedSellPrice ?? req.body?.sellPrice ?? 0);
    const dynamicFields = (req.body?.fields && typeof req.body.fields === 'object') ? req.body.fields : {};
    const fallbackPlayerId = String(req.body?.playerId || dynamicFields.player_id || '').trim();

    if (!packageId) {
      return res.status(400).json({ ok: false, error: 'معرّف الباقة غير صالح.' });
    }

    const dynDoc = await getFirestoreDoc('settings', 'dynamic_catalog', authUser.idToken);
    if (!dynDoc) {
      return res.status(404).json({ ok: false, error: 'الباقة المطلوبة غير متوفرة حالياً.' });
    }

    const providers = Array.isArray(dynDoc.providers) ? dynDoc.providers : [];
    const categories = Array.isArray(dynDoc.categories) ? dynDoc.categories : [];
    const subCategories = Array.isArray(dynDoc.subCategories) ? dynDoc.subCategories : [];
    const packages = Array.isArray(dynDoc.packages) ? dynDoc.packages : [];

    const pkg = packages.find(p => String(p.id) === packageId);
    if (!pkg || pkg.active === false) {
      return res.status(404).json({ ok: false, error: 'هذه الباقة غير متاحة للشراء حالياً.' });
    }

    const provider = providers.find(pr => String(pr.id) === String(pkg.providerId));
    if (!provider) {
      return res.status(503).json({ ok: false, error: 'الخدمة غير متاحة مؤقتاً، يرجى المحاولة لاحقاً.' });
    }

    const subCat = subCategories.find(s => String(s.id) === String(pkg.subCategoryId)) || null;
    const mainCat = subCat ? (categories.find(c => String(c.id) === String(subCat.categoryId)) || null) : null;

    const rateDoc = await getFirestoreDoc('settings', 'exchange_rate', authUser.idToken);
    const exchangeRate = Number(rateDoc?.sypPerUsd || 11000);

    const { exists, secretVal } = resolveProviderApiKeyFromEnv(provider.envVarName);
    if (!exists) {
      return res.status(503).json({ ok: false, error: 'الخدمة غير مفعّلة حالياً، يرجى المحاولة لاحقاً.' });
    }

    const baseUrl = validateSafeExternalUrl(provider.baseUrl);
    const headers = buildProviderAuthHeaders(provider.authType, secretVal);

    // 1. فحص السعر اللحظي من المزود قبل أي خصم (GET /api/products/<product_id>)
    let liveBasePrice = Number(pkg.basePrice || 0);
    const liveProductUrl = appendQueryApiKeyIfNeeded(
      `${baseUrl}/api/products/${encodeURIComponent(String(pkg.externalId))}`,
      provider.authType,
      secretVal
    );

    const liveProdRes = await fetch(liveProductUrl, { headers }).catch(() => null);
    if (liveProdRes && liveProdRes.ok) {
      const liveProdJson = await liveProdRes.json().catch(() => ({}));
      const prodData = liveProdJson?.data && typeof liveProdJson.data === 'object' && !Array.isArray(liveProdJson.data)
        ? liveProdJson.data
        : liveProdJson;

      const isAvailableNow = prodData?.active !== undefined
        ? Boolean(prodData.active)
        : prodData?.in_stock !== undefined
          ? Boolean(prodData.in_stock)
          : String(prodData?.status || 'active').toLowerCase() !== 'inactive';

      if (!isAvailableNow) {
        return res.status(409).json({ ok: false, error: 'نفدت الكمية من هذه الباقة حالياً، يرجى اختيار باقة أخرى.' });
      }

      const fetchedLiveCost = extractProductPriceUsd(prodData);
      const liveExtractedFields = extractDynamicInputFields(prodData);
      let pkgChanged = false;

      if (liveExtractedFields.length > 0 && (!Array.isArray(pkg.inputFields) || pkg.inputFields.length === 0)) {
        pkg.inputFields = liveExtractedFields;
        pkg.requiresPlayerId = true;
        pkg.idLabel = liveExtractedFields[0]?.label || pkg.idLabel || 'معرّف الحساب / Player ID';
        pkgChanged = true;
      }

      if (fetchedLiveCost > 0) {
        liveBasePrice = fetchedLiveCost;
        if (Math.abs(Number(pkg.basePrice || 0) - fetchedLiveCost) > 0.0001) {
          pkg.basePrice = fetchedLiveCost;
          pkgChanged = true;
        }
      }

      if (pkgChanged) {
        await upsertFirestoreDoc(
          'settings',
          'dynamic_catalog',
          { packages, updatedAtIso: new Date().toISOString() },
          ['packages', 'updatedAtIso'],
          authUser.idToken,
          true
        );
      }
    }

    // إعادة حساب سعر البيع النهائي بالهامش المخصص للقسم/المزود
    const currentSellPrice = computeSellPriceUsdServer({
      basePrice: liveBasePrice,
      providerCurrency: pkg.providerCurrency || provider.currency || 'USD',
      exchangeRate,
      pkg,
      subCat,
      mainCat,
      provider
    });

    if (!Number.isFinite(currentSellPrice) || currentSellPrice <= 0) {
      return res.status(400).json({ ok: false, error: 'تعذر احتساب سعر الباقة حالياً.' });
    }

    // حماية إجبارية: مقارنة سعر البيع الجديد بعد الربح مع السعر المعروض للزبون
    if (Number.isFinite(displayedSellPrice) && displayedSellPrice > 0 && currentSellPrice > displayedSellPrice + 0.005) {
      return res.status(409).json({
        ok: false,
        priceUpdated: true,
        newSellPrice: currentSellPrice,
        error: `تم تحديث سعر الباقة إلى ${currentSellPrice.toFixed(2)}$ نتيجة تغير السعر العالمي. يرجى تأكيد الشراء بالسعر الجديد.`
      });
    }

    const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
    const currentBalance = userDoc ? Number(userDoc.balance ?? 0) : 0;
    if (!Number.isFinite(currentBalance) || currentBalance < currentSellPrice) {
      return res.status(402).json({
        ok: false,
        error: `رصيدك الحالي (${currentBalance.toFixed(2)}$) أقل من سعر الباقة (${currentSellPrice.toFixed(2)}$).`
      });
    }

    // 2. إتمام الشراء بخطوتين تلقائياً:
    // الخطوة الأولى: إنشاء الطلب POST /api/orders
    const createOrderPath = String(provider.orderPath || '/api/orders').trim() || '/api/orders';
    const fullCreateUrl = createOrderPath.startsWith('http')
      ? createOrderPath
      : `${baseUrl}${createOrderPath.startsWith('/') ? '' : '/'}${createOrderPath}`;
    const createOrderUrl = appendQueryApiKeyIfNeeded(fullCreateUrl, provider.authType, secretVal);

    const sanitizedInputs = {};
    for (const [k, v] of Object.entries(dynamicFields)) {
      const valStr = String(v ?? '').trim();
      if (valStr) sanitizedInputs[k] = valStr;
    }
    if (fallbackPlayerId) {
      if (!sanitizedInputs.player_id) sanitizedInputs.player_id = fallbackPlayerId;
      if (!sanitizedInputs.playerId) sanitizedInputs.playerId = fallbackPlayerId;
    }

    const isDirectDelivery =
      subCat?.deliveryType === 'direct_id' ||
      pkg.requiresPlayerId === true ||
      (Array.isArray(pkg.inputFields) && pkg.inputFields.length > 0);

    if (isDirectDelivery && Object.keys(sanitizedInputs).length === 0) {
      return res.status(400).json({
        ok: false,
        error: 'يرجى إدخال معرّف الحساب / اللاعب (Player ID) المطلوب لإتمام عملية الشحن.'
      });
    }

    const primaryIdVal = sanitizedInputs.player_id || sanitizedInputs.playerId || fallbackPlayerId || '';
    const orderBody = {
      productId: pkg.externalId,
      product_id: pkg.externalId,
      quantity: 1,
      ...sanitizedInputs
    };
    if (primaryIdVal) {
      orderBody.playerId = primaryIdVal;
      orderBody.player_id = primaryIdVal;
      orderBody.accountId = primaryIdVal;
    }
    if (sanitizedInputs.zone_id || sanitizedInputs.zoneId) {
      const zVal = sanitizedInputs.zone_id || sanitizedInputs.zoneId;
      orderBody.zoneId = zVal;
      orderBody.zone_id = zVal;
      orderBody.serverId = zVal;
    }
    if (Object.keys(sanitizedInputs).length > 0) {
      orderBody.fields = sanitizedInputs;
      orderBody.inputs = sanitizedInputs;
    }

    const createResp = await fetch(createOrderUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(orderBody)
    });
    const createText = await createResp.text();
    let createData = {};
    try { createData = JSON.parse(createText); } catch (_) { createData = { raw: createText }; }

    if (!createResp.ok || createData?.ok === false || createData?.status === 'error') {
      return res.status(502).json({
        ok: false,
        error: 'تعذر تنفيذ الطلب حالياً، يرجى التأكد من البيانات المدخلة والمحاولة مرة أخرى.'
      });
    }

    const createdOrderId = String(
      createData?.id ??
      createData?.order_id ??
      createData?.orderId ??
      createData?.data?.id ??
      createData?.data?.order_id ??
      createData?.order?.id ??
      ''
    ).trim();

    if (!createdOrderId) {
      return res.status(502).json({
        ok: false,
        error: 'تعذر استلام رقم تأكيد الطلب، لم يتم خصم أي مبلغ من رصيدك.'
      });
    }

    // الخطوة الثانية: تأكيد الدفع فوراً POST /api/orders/<order_id>/pay مع {"paymentProvider": null}
    const payPath = `/api/orders/${encodeURIComponent(createdOrderId)}/pay`;
    const payUrl = appendQueryApiKeyIfNeeded(`${baseUrl}${payPath}`, provider.authType, secretVal);

    const payResp = await fetch(payUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({ paymentProvider: null })
    });
    const payText = await payResp.text();
    let payData = {};
    try { payData = JSON.parse(payText); } catch (_) { payData = { raw: payText }; }

    if (!payResp.ok || payData?.ok === false || payData?.status === 'error') {
      return res.status(502).json({
        ok: false,
        error: 'تعذر إتمام عملية الدفع والتنفيذ للطلب، لم يتم خصم أي مبلغ من رصيدك.'
      });
    }

    // خصم الرصيد بعد نجاح الخطوتين
    const newBalance = Number((currentBalance - currentSellPrice).toFixed(4));
    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: userDoc?.email || authUser.email || '',
      name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

    // استخراج كود البطاقة (code / serial / pin) إن وُجد
    const cardItem = Array.isArray(payData?.cards) ? payData.cards[0]
      : Array.isArray(payData?.data?.cards) ? payData.data.cards[0]
      : Array.isArray(payData?.codes) ? payData.codes[0]
      : null;

    const serialOrPin = String(
      payData?.code ??
      payData?.pin ??
      payData?.serial ??
      payData?.voucher ??
      payData?.data?.code ??
      payData?.data?.pin ??
      payData?.data?.serial ??
      cardItem?.code ??
      cardItem?.pin ??
      cardItem?.serial ??
      createData?.code ??
      createData?.data?.code ??
      ''
    ).trim();

    const executionStatus = String(payData?.status || payData?.data?.status || 'completed').trim();

    // استجابة نظيفة تماماً للزبون خالية من أي إشارة أو اسم لأي مزود خارجي
    return res.json({
      ok: true,
      orderRef: createdOrderId,
      executionStatus,
      serialOrPin,
      chargedPrice: currentSellPrice,
      newBalance
    });
  } catch (err) {
    console.error('Error in /api/providers/order:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'حدث خطأ أثناء تنفيذ الطلب.'
    });
  } finally {
    if (authUser?.uid) userLocks.delete(authUser.uid);
  }
});

function buyLimiterSafeWrapper(req, res, next) {
  return buyLimiter(req, res, next);
}

app.get('/', (req, res) => {
  res.json({ ok: true, service: 'haya-story-api', status: 'running' });
});

app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy' });
});

app.post(
  '/api/usdt/verify-deposit',
  createRateLimiter({
    windowMs: 10 * 60 * 1000,
    maxRequests: 20,
    keyPrefix: 'usdt_verify',
    message: 'تم إرسال محاولات تحقق كثيرة، يرجى الانتظار قليلاً ثم المحاولة.'
  }),
  async (req, res) => {
    const txId = normalizeTxId(req.body?.txId || req.body?.refCode);
    const requestedAmount = Number(req.body?.amount);

    if (!txId) {
      return res.status(400).json({ ok: false, error: 'يرجى إدخال معرف معاملة (TxID) صحيح (64 حرفاً).' });
    }
    if (!Number.isFinite(requestedAmount) || requestedAmount <= 0 || requestedAmount > 100000) {
      return res.status(400).json({ ok: false, error: 'يرجى إدخال مبلغ صحيح ضمن الحدود المسموحة.' });
    }
    if (usedTxIds.has(txId) || txLocks.has(txId)) {
      return res.status(409).json({ ok: false, error: 'معرف المعاملة (TxID) مستخدم مسبقاً أو قيد المعالجة.' });
    }

    txLocks.add(txId);
    let lockedUserId = null;
    try {
      const authUser = await verifyFirebaseUserToken(req);
      if (userLocks.has(authUser.uid)) {
        return res.status(409).json({ ok: false, error: 'يوجد عملية شحن قيد المعالجة لحسابك حالياً.' });
      }
      userLocks.add(authUser.uid);
      lockedUserId = authUser.uid;

      const existingLedger = await getFirestoreDoc('used_usdt_txids', txId, authUser.idToken);
      if (existingLedger) {
        usedTxIds.add(txId);
        return res.status(409).json({ ok: false, error: 'معرف المعاملة (TxID) مسجل مسبقاً ولا يمكن استخدامه مرة أخرى.' });
      }

      const txInfo = await inspectTronUsdtTransaction(txId);
      const diff = Math.abs(txInfo.actualAmount - requestedAmount);
      if (diff > 0.01) {
        return res.status(400).json({
          ok: false,
          error: `المبلغ المدخل (${requestedAmount}) لا يطابق المبلغ الفعلي للمعاملة على الشبكة (${txInfo.actualAmount}).`
        });
      }

      const creditedAmount = Number(txInfo.actualAmount.toFixed(2));
      const currentUserDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
      const currentBal = currentUserDoc ? Number(currentUserDoc.balance || 0) : 0;
      const newBalance = Number((currentBal + creditedAmount).toFixed(2));

      await upsertFirestoreDoc('users', authUser.uid, {
        uid: authUser.uid,
        email: currentUserDoc?.email || authUser.email || '',
        name: currentUserDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
        balance: newBalance
      }, ['uid', 'email', 'name', 'balance'], authUser.idToken);

      await upsertFirestoreDoc('used_usdt_txids', txId, {
        txId,
        userId: authUser.uid,
        userEmail: authUser.email || '',
        toAddress: txInfo.toAddress,
        fromAddress: txInfo.fromAddress,
        amount: creditedAmount,
        verifiedAtIso: new Date().toISOString()
      }, null, authUser.idToken);

      await createFirestoreDoc('topup_receipts', {
        userId: authUser.uid,
        userEmail: authUser.email || '',
        method: 'usdt',
        currency: 'USD',
        exchangeRateUsed: 1,
        estimatedUsd: creditedAmount,
        walletAddress: txInfo.toAddress,
        refCode: txId,
        txId,
        amount: creditedAmount,
        status: 'auto_verified',
        createdAtIso: new Date().toISOString()
      }, authUser.idToken);

      usedTxIds.add(txId);

      return res.json({
        ok: true,
        txId,
        creditedAmount,
        newBalance,
        message: 'تم التحقق من المعاملة على شبكة TRON وإضافة الرصيد تلقائياً.'
      });
    } catch (err) {
      console.error('Error in /api/usdt/verify-deposit:', err);
      return res.status(err.statusCode || 500).json({
        ok: false,
        error: err.message || 'تعذر التحقق من معاملة USDT على الشبكة.'
      });
    } finally {
      if (lockedUserId) userLocks.delete(lockedUserId);
      txLocks.delete(txId);
    }
  }
);

app.post(
  '/request-otp',
  createRateLimiter({
    windowMs: 15 * 60 * 1000,
    maxRequests: 6,
    keyPrefix: 'req_otp',
    message: 'تم إرسال عدة طلبات رمز تحقق، يرجى الانتظار قليلاً قبل إعادة المحاولة.'
  }),
  async (req, res) => {
    try {
      const email = String(req.body?.email || '').trim().toLowerCase();
      if (!email) {
        return res.status(400).json({ ok: false, error: 'يرجى إدخال البريد الإلكتروني' });
      }

      if (!ADMIN_EMAIL) {
        return res.status(500).json({ ok: false, error: 'متغير ADMIN_EMAIL غير مضبوط على Render' });
      }

      if (email !== ADMIN_EMAIL) {
        return res.status(403).json({ ok: false, error: 'هذا البريد غير مصرح له بالدخول إلى لوحة التحكم' });
      }

      const code = generateOtpCode();
      otpStore.set(email, {
        code,
        attempts: 0,
        expiresAt: Date.now() + OTP_TTL_MS
      });

      await sendOtpEmailViaResend(email, code);

      return res.json({
        ok: true,
        message: 'تم إرسال رمز التحقق إلى بريدك الإلكتروني'
      });
    } catch (err) {
      console.error('Error in /request-otp:', err);
      return res.status(500).json({
        ok: false,
        error: err.message || 'حدث خطأ أثناء إرسال رمز التحقق'
      });
    }
  }
);

app.post(
  '/verify-otp',
  createRateLimiter({
    windowMs: 15 * 60 * 1000,
    maxRequests: 10,
    keyPrefix: 'verify_otp',
    message: 'محاولات تحقق كثيرة، يرجى الانتظار قليلاً.'
  }),
  (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();

    if (!email || !code) {
      return res.status(400).json({ ok: false, error: 'يرجى إدخال البريد الإلكتروني ورمز التحقق' });
    }

    const record = otpStore.get(email);
    if (!record) {
      return res.status(400).json({ ok: false, error: 'لم يتم طلب رمز تحقق لهذا البريد أو انتهت صلاحيته' });
    }

    if (record.expiresAt < Date.now()) {
      otpStore.delete(email);
      return res.status(400).json({ ok: false, error: 'انتهت صلاحية رمز التحقق، اطلب رمزاً جديداً' });
    }

    record.attempts = (record.attempts || 0) + 1;
    if (record.attempts > 5) {
      otpStore.delete(email);
      return res.status(429).json({ ok: false, error: 'تم تجاوز عدد محاولات إدخال الرمز، اطلب رمزاً جديداً' });
    }

    if (record.code !== code) {
      return res.status(400).json({ ok: false, error: 'رمز التحقق غير صحيح' });
    }

    otpStore.delete(email);

    const token = createSessionToken(email);
    adminSessions.set(token, {
      email,
      expiresAt: Date.now() + SESSION_TTL_MS
    });

    return res.json({
      ok: true,
      token,
      message: 'تم التحقق بنجاح وتفعيل جلسة الأدمن'
    });
  }
);

app.get('/verify-session', requireAdminAuth, (req, res) => {
  res.json({ ok: true, email: req.adminEmail });
});

app.get('/api/5sim/prices', async (req, res) => {
  try {
    const product = String(req.query?.product || '').trim().toLowerCase();
    const country = String(req.query?.country || '').trim().toLowerCase();

    const raw = await fetchFiveSimGuestPrices(product, country);
    const countries = product ? buildCountriesListForProduct(raw, product) : [];

    return res.json({
      ok: true,
      product: product || null,
      countries,
      raw
    });
  } catch (err) {
    console.error('Error in /api/5sim/prices:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب أسعار الدول من المزوّد'
    });
  }
});

const buyLimiter = createRateLimiter({
  windowMs: 5 * 60 * 1000,
  maxRequests: 25,
  keyPrefix: '5sim_buy',
  message: 'تم تجاوز حد طلبات الشراء المؤقت، يرجى الانتظار قليلاً.'
});

app.get('/api/5sim/buy', buyLimiter, handleBuyFiveSimNumber);
app.post('/api/5sim/buy', buyLimiter, handleBuyFiveSimNumber);
app.get('/api/5sim/check/:id', handleCheckFiveSimOrder);
app.get('/api/5sim/cancel/:id', handleCancelFiveSimOrder);
app.post('/api/5sim/cancel/:id', handleCancelFiveSimOrder);

app.get('/5sim/balance', requireAdminAuth, handleFiveSimBalance);

app.listen(PORT, () => {
  console.log(`HAYA STORY API listening on port ${PORT}`);
});
