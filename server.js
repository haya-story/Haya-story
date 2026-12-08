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
// [جديد] مسارات المزودين الخارجيين (Dynamic Providers) - معزولة تماماً عن 5sim
// قيد أمني صارم: السماح بقراءة متغيرات البيئة التي تنتهي بـ _API_KEY فقط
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
    'Content-Type': 'application/json'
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
    const balancePath = String(req.body?.balancePath || '/balance').trim();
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
      return res.status(response.status || 502).json({
        ok: false,
        error: data?.message || data?.error || `فشل جلب الرصيد من المزود (${response.status})`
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
      currency: data?.currency || data?.data?.currency || 'USD',
      raw: data
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر الاتصال بالمزود لجلب الرصيد.'
    });
  }
});

// جلب وتنظيم كتالوج المزود الديناميكي حسب التصنيفات
app.post('/api/admin/providers/catalog', requireAdminAuth, async (req, res) => {
  try {
    const baseUrl = validateSafeExternalUrl(req.body?.baseUrl);
    const catalogPath = String(req.body?.catalogPath || '/products').trim();
    const authType = String(req.body?.authType || 'bearer').trim();
    const { cleanName, exists, secretVal } = resolveProviderApiKeyFromEnv(req.body?.envVarName);

    if (!exists) {
      return res.status(400).json({
        ok: false,
        error: `متغير البيئة ${cleanName} غير مضبوط على Render.`
      });
    }

    const fullPath = catalogPath.startsWith('http')
      ? catalogPath
      : `${baseUrl}${catalogPath.startsWith('/') ? '' : '/'}${catalogPath}`;
    const targetUrl = appendQueryApiKeyIfNeeded(fullPath, authType, secretVal);

    const response = await fetch(targetUrl, {
      headers: buildProviderAuthHeaders(authType, secretVal)
    });
    const text = await response.text();
    let rawJson = {};
    try { rawJson = JSON.parse(text); } catch (_) { rawJson = {}; }

    if (!response.ok) {
      return res.status(response.status || 502).json({
        ok: false,
        error: rawJson?.message || rawJson?.error || `فشل جلب الكتالوج من المزود (${response.status})`
      });
    }

    const itemsList = Array.isArray(rawJson)
      ? rawJson
      : Array.isArray(rawJson?.data)
        ? rawJson.data
        : Array.isArray(rawJson?.products)
          ? rawJson.products
          : Array.isArray(rawJson?.items)
            ? rawJson.items
            : Array.isArray(rawJson?.services)
              ? rawJson.services
              : [];

    const normalizedItems = itemsList.map((item, idx) => {
      const id = String(item?.id ?? item?.product_id ?? item?.service ?? item?.code ?? `item_${idx}`);
      const name = String(item?.name ?? item?.title ?? item?.product_name ?? item?.service_name ?? `منتج ${idx + 1}`).trim();
      const category = String(
        item?.category ??
        item?.category_name ??
        item?.group ??
        item?.type ??
        item?.brand ??
        'تصنيف عام'
      ).trim();
      const subCategory = String(
        item?.sub_category ??
        item?.subcategory ??
        item?.game ??
        item?.app ??
        item?.brand ??
        ''
      ).trim();
      const price = Number(
        item?.price ??
        item?.cost ??
        item?.rate ??
        item?.amount ??
        item?.sell_price ??
        0
      );
      const activeFlag = item?.active !== undefined
        ? Boolean(item.active)
        : item?.available !== undefined
          ? Boolean(item.available)
          : String(item?.status || 'active').toLowerCase() !== 'inactive';
      const requiresPlayerId = Boolean(
        item?.requires_id ??
        item?.need_id ??
        item?.player_id ??
        (Array.isArray(item?.fields) && item.fields.length > 0)
      );
      const idLabel = String(item?.id_label ?? item?.field_label ?? 'معرّف الحساب / Player ID').trim();

      return {
        externalId: id,
        name,
        category,
        subCategory,
        basePrice: Number.isFinite(price) && price > 0 ? price : 0,
        active: activeFlag,
        requiresPlayerId,
        idLabel
      };
    });

    return res.json({
      ok: true,
      total: normalizedItems.length,
      items: normalizedItems
    });
  } catch (err) {
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب كتالوج المزود.'
    });
  }
});

// تنفيذ طلب شراء منتج رقمي مستورد عبر المزود الديناميكي المربوط بالباقة
app.post('/api/providers/order', buyLimiterSafeWrapper, async (req, res) => {
  let authUser = null;
  try {
    authUser = await verifyFirebaseUserToken(req);
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً، انتظر لحظة.' });
    }
    userLocks.add(authUser.uid);

    const providerConfig = req.body?.provider || {};
    const productPayload = req.body?.product || {};
    const playerId = String(req.body?.playerId || '').trim();
    const expectedSellPrice = Number(req.body?.sellPrice || 0);

    if (!Number.isFinite(expectedSellPrice) || expectedSellPrice <= 0) {
      return res.status(400).json({ ok: false, error: 'سعر الباقة غير صالح.' });
    }

    const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
    const currentBalance = userDoc ? Number(userDoc.balance ?? 0) : 0;
    if (!Number.isFinite(currentBalance) || currentBalance < expectedSellPrice) {
      return res.status(402).json({
        ok: false,
        error: `رصيدك الحالي (${currentBalance.toFixed(2)}$) أقل من سعر الباقة (${expectedSellPrice.toFixed(2)}$).`
      });
    }

    const baseUrl = validateSafeExternalUrl(providerConfig.baseUrl);
    const orderPath = String(providerConfig.orderPath || '/order').trim();
    const authType = String(providerConfig.authType || 'bearer').trim();
    const { cleanName, exists, secretVal } = resolveProviderApiKeyFromEnv(providerConfig.envVarName);

    if (!exists) {
      return res.status(500).json({
        ok: false,
        error: `مزود الخدمة غير مفعّل على السيرفر (${cleanName}).`
      });
    }

    const fullPath = orderPath.startsWith('http')
      ? orderPath
      : `${baseUrl}${orderPath.startsWith('/') ? '' : '/'}${orderPath}`;
    const targetUrl = appendQueryApiKeyIfNeeded(fullPath, authType, secretVal);

    const providerResp = await fetch(targetUrl, {
      method: 'POST',
      headers: buildProviderAuthHeaders(authType, secretVal),
      body: JSON.stringify({
        product_id: productPayload.externalId,
        service: productPayload.externalId,
        quantity: 1,
        player_id: playerId || undefined,
        account: playerId || undefined
      })
    });

    const respText = await providerResp.text();
    let respData = {};
    try { respData = JSON.parse(respText); } catch (_) { respData = { raw: respText }; }

    if (!providerResp.ok || respData?.ok === false || respData?.status === 'error') {
      return res.status(providerResp.status === 400 ? 400 : 502).json({
        ok: false,
        error: respData?.message || respData?.error || 'تعذر تنفيذ الطلب من المزود حالياً.'
      });
    }

    const newBalance = Number((currentBalance - expectedSellPrice).toFixed(4));
    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: userDoc?.email || authUser.email || '',
      name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

    const providerOrderId = String(respData?.order_id ?? respData?.id ?? respData?.data?.id ?? '');
    const serialOrPin = String(respData?.code ?? respData?.pin ?? respData?.serial ?? respData?.data?.code ?? '').trim();

    return res.json({
      ok: true,
      providerOrderId,
      serialOrPin,
      newBalance,
      data: respData
    });
  } catch (err) {
    console.error('Error in /api/providers/order:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'حدث خطأ أثناء تنفيذ الطلب عبر المزود.'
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
