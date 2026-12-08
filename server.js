const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;

app.use(cors());
app.use(express.json({ limit: '64kb' }));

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


// ============================================================================
// FoxReload Provider Integration (Uses RELOADFOX_API_KEY; keeps 5sim intact)
// ============================================================================
const FOXRELOAD_API_KEY = (process.env.RELOADFOX_API_KEY || '').trim();
const FOXRELOAD_BASE_URL = 'https://public-api.foxreload.com/api';

let foxCatalogCache = {
  data: null,
  expiresAt: 0
};
const FOX_CATALOG_TTL_MS = 15 * 60 * 1000;

let foxBatchAccumulator = {
  productsMap: new Map(),
  categoriesList: [],
  categoriesLoaded: false,
  updatedAt: 0
};

const FOX_SERVER_AR_SYNONYMS = [
  { re: /pubg/i, ar: 'ببجي موبايل شدات' },
  { re: /free\s*fire/i, ar: 'فري فاير جواهر' },
  { re: /roblox/i, ar: 'روبلوكس روبوكس' },
  { re: /mobile\s*legends|mlbb/i, ar: 'موبايل ليجند' },
  { re: /bigo/i, ar: 'بيجو لايف' },
  { re: /tiktok/i, ar: 'تيك توك عملات متابعين' },
  { re: /yalla\s*ludo/i, ar: 'يلا لودو' },
  { re: /yalla/i, ar: 'يلا لايف' },
  { re: /tango/i, ar: 'تانجو' },
  { re: /poppo/i, ar: 'بوبو لايف' },
  { re: /likee/i, ar: 'لايكي' },
  { re: /soulchill/i, ar: 'سول شيل' },
  { re: /azar/i, ar: 'أزار' },
  { re: /hago/i, ar: 'هاجو' },
  { re: /imo/i, ar: 'إيمو' },
  { re: /jawaker/i, ar: 'جواكر توكنز' },
  { re: /clash\s*of\s*clans/i, ar: 'كلاش أوف كلانس' },
  { re: /clash\s*royale/i, ar: 'كلاش رويال' },
  { re: /brawl\s*stars/i, ar: 'براول ستارز' },
  { re: /lords\s*mobile/i, ar: 'لوردس موبايل' },
  { re: /call\s*of\s*duty|cod/i, ar: 'كول أوف ديوتي' },
  { re: /fc\s*mobile|fifa/i, ar: 'فيفا كرة القدم' },
  { re: /efootball/i, ar: 'إي فوتبول بيس' },
  { re: /valorant/i, ar: 'فالورانت' },
  { re: /genshin/i, ar: 'قنشن إمباكت' },
  { re: /fortnite/i, ar: 'فورتنايت' },
  { re: /minecraft/i, ar: 'ماين كرافت' },
  { re: /google\s*play/i, ar: 'بطاقات جوجل بلاي غوغل' },
  { re: /itunes|apple/i, ar: 'بطاقات آيتونز أبل' },
  { re: /playstation|psn/i, ar: 'بطاقات بلايستيشن' },
  { re: /xbox/i, ar: 'إكسبوكس' },
  { re: /nintendo/i, ar: 'نينتندو' },
  { re: /steam/i, ar: 'بطاقات ستيم' },
  { re: /razer/i, ar: 'بطاقات ريزر جولد' },
  { re: /amazon/i, ar: 'بطاقات أمازون' },
  { re: /paypal/i, ar: 'باي بال' },
  { re: /mastercard/i, ar: 'ماستركارد' },
  { re: /visa/i, ar: 'فيزا' },
  { re: /netflix/i, ar: 'اشتراك نتفليكس' },
  { re: /shahid/i, ar: 'اشتراك شاهد' },
  { re: /spotify/i, ar: 'اشتراك سبوتيفاي' },
  { re: /youtube/i, ar: 'يوتيوب بريميوم' },
  { re: /chatgpt|openai/i, ar: 'شات جي بي تي' },
  { re: /canva/i, ar: 'كانفا' },
  { re: /osn/i, ar: 'اشتراك أو إس إن' },
  { re: /disney/i, ar: 'ديزني بلس' },
  { re: /anghami/i, ar: 'أنغامي' },
  { re: /iptv/i, ar: 'اشتراك قنوات IPTV' },
  { re: /instagram/i, ar: 'إنستغرام متابعين لايكات' },
  { re: /telegram/i, ar: 'تيليجرام نجوم أعضاء' },
  { re: /facebook/i, ar: 'فيسبوك متابعين' },
  { re: /snapchat/i, ar: 'سناب شات' },
  { re: /twitter|\bx\b/i, ar: 'تويتر إكس' },
  { re: /discord/i, ar: 'ديسكورد نيترو' },
  { re: /noon/i, ar: 'بطاقات نون' },
  { re: /shein/i, ar: 'بطاقات شي إن' },
  { re: /talabat/i, ar: 'طلبات' },
  { re: /free\s*fire|pubg|game|games/i, ar: 'ألعاب شحن' },
  { re: /card|gift/i, ar: 'بطاقات هدايا رقمية' },
  { re: /live|chat|voice/i, ar: 'تطبيقات دردشة وبث مباشر' },
  { re: /follower|view|like|social/i, ar: 'خدمات سوشيال ميديا' }
];

function buildFoxSearchKeywords(title, categoryName, packages) {
  const combined = `${title} ${categoryName} ${(packages || []).map(p => p.title).join(' ')}`;
  const arTags = [];
  for (const rule of FOX_SERVER_AR_SYNONYMS) {
    if (rule.re.test(combined)) arTags.push(rule.ar);
  }
  return arTags.join(' | ');
}

function buildFoxReloadHeaders(extra = {}) {
  return {
    'X-API-Key': FOXRELOAD_API_KEY,
    'X-Language': 'en',
    'X-Currency': 'usd',
    'Accept': 'application/json',
    ...extra
  };
}

async function callFoxReloadApi(pathStr, options = {}) {
  if (!FOXRELOAD_API_KEY) {
    const err = new Error('مفتاح RELOADFOX_API_KEY غير مضبوط في متغيرات البيئة على Render');
    err.statusCode = 500;
    throw err;
  }
  const cleanPath = pathStr.startsWith('/') ? pathStr : `/${pathStr}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), options.timeoutMs || 14000);
  try {
    const res = await fetch(`${FOXRELOAD_BASE_URL}${cleanPath}`, {
      method: options.method || 'GET',
      headers: buildFoxReloadHeaders(options.headers || {}),
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: controller.signal
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }
    if (!res.ok) {
      const err = new Error(data?.message || data?.error || `فشل طلب FoxReload (${res.status})`);
      err.statusCode = res.status || 502;
      err.raw = data;
      throw err;
    }
    return data;
  } finally {
    clearTimeout(timeoutId);
  }
}

function extractFoxArray(payload, depth = 0) {
  if (!payload || depth > 4) return [];
  if (Array.isArray(payload)) return payload;
  const keys = ['data', 'items', 'products', 'categories', 'results', 'list', 'records'];
  for (const k of keys) {
    if (Array.isArray(payload[k]) && payload[k].length > 0) return payload[k];
  }
  if (typeof payload === 'object') {
    for (const v of Object.values(payload)) {
      if (Array.isArray(v) && v.length > 0 && typeof v[0] === 'object') return v;
      if (v && typeof v === 'object') {
        const sub = extractFoxArray(v, depth + 1);
        if (sub.length > 0) return sub;
      }
    }
  }
  return [];
}

function normalizeFoxProductItem(raw, fallbackCategory = '') {
  if (!raw || typeof raw !== 'object') return null;
  const id = String(raw.id || raw.product_id || raw.productId || raw.slug || '').trim();
  const title = String(raw.name || raw.title || raw.product_name || raw.productName || raw.label || '').trim();
  if (!id && !title) return null;

  const categoryName = String(
    raw.category?.name || raw.categoryName || raw.category_name || raw.category || fallbackCategory || ''
  ).trim();

  const imageUrl = String(
    raw.image || raw.imageUrl || raw.image_url || raw.icon || raw.iconUrl || raw.icon_url ||
    raw.logo || raw.logoUrl || raw.logo_url || raw.thumbnail || raw.thumb ||
    raw.cover || raw.coverUrl || raw.picture || raw.avatar ||
    (Array.isArray(raw.images) && raw.images[0] ? (typeof raw.images[0] === 'string' ? raw.images[0] : (raw.images[0].url || raw.images[0].src || '')) : '') ||
    raw.category?.image || raw.category?.imageUrl || raw.category?.icon || ''
  ).trim();

  const subItemsRaw = Array.isArray(raw.items) ? raw.items : (Array.isArray(raw.packages) ? raw.packages : (Array.isArray(raw.denominations) ? raw.denominations : []));
  const packages = [];

  if (subItemsRaw.length > 0) {
    for (const sub of subItemsRaw) {
      if (!sub || typeof sub !== 'object') continue;
      const pkgId = String(sub.id || sub.itemId || sub.item_id || sub.product_id || id).trim();
      const pkgTitle = String(sub.name || sub.title || sub.label || title).trim();
      const costVal = Number(sub.price ?? sub.cost ?? sub.amount ?? sub.unitPrice ?? sub.unit_price ?? sub.salePrice ?? 0);
      if (pkgTitle && Number.isFinite(costVal) && costVal > 0) {
        packages.push({
          itemId: pkgId,
          title: pkgTitle,
          basePrice: Number(costVal.toFixed(4)),
          requiresPlayerId: Boolean(sub.requiresPlayerId || sub.needId || raw.requiresPlayerId || raw.fields?.length),
          inputLabel: String(sub.inputLabel || raw.inputLabel || '')
        });
      }
    }
  }

  if (packages.length === 0) {
    const singleCost = Number(raw.price ?? raw.cost ?? raw.amount ?? raw.minPrice ?? raw.min_price ?? raw.unitPrice ?? 0);
    if (Number.isFinite(singleCost) && singleCost > 0) {
      packages.push({
        itemId: id || title,
        title: title,
        basePrice: Number(singleCost.toFixed(4)),
        requiresPlayerId: Boolean(raw.requiresPlayerId || raw.needId || raw.fields?.length),
        inputLabel: String(raw.inputLabel || '')
      });
    }
  }

  const finalTitle = title || id;
  return {
    id: id || title,
    title: finalTitle,
    category: categoryName,
    arKeywords: buildFoxSearchKeywords(finalTitle, categoryName, packages),
    imageUrl,
    packages
  };
}

const FOX_SWEEP_TERMS = [
  'pubg', 'free fire', 'roblox', 'mobile legends', 'mlbb', 'fifa', 'fc mobile', 'call of duty', 'cod',
  'jawaker', 'clash', 'lords', 'valorant', 'genshin', 'fortnite', 'minecraft', 'brawl stars', 'efootball',
  'steam', 'playstation', 'psn', 'xbox', 'nintendo', 'roblox card',
  'google play', 'itunes', 'apple', 'razer', 'amazon', 'paypal', 'mastercard', 'visa', 'noon', 'shein', 'talabat',
  'netflix', 'shahid', 'spotify', 'youtube', 'chatgpt', 'canva', 'osn', 'disney', 'iptv', 'anghami',
  'tiktok', 'bigo', 'yalla', 'ludo', 'likee', 'tango', 'poppo', 'soulchill', 'azar', 'hago', 'imo',
  'instagram', 'telegram', 'facebook', 'snapchat', 'twitter', 'discord', 'followers', 'views', 'likes'
];

// Build incremental batch plan across all provider categories, pages, and sweep keywords
function buildFoxBatchSteps() {
  const steps = [{ type: 'categories_init' }];
  if (Array.isArray(foxBatchAccumulator.categoriesList)) {
    foxBatchAccumulator.categoriesList.forEach(c => {
      if (c && c.id) steps.push({ type: 'category_products', catId: c.id, catName: c.name });
    });
  }
  for (let page = 1; page <= 12; page++) {
    steps.push({ type: 'products_page', page });
  }
  for (let i = 0; i < FOX_SWEEP_TERMS.length; i += 4) {
    steps.push({ type: 'sweep_terms', terms: FOX_SWEEP_TERMS.slice(i, i + 4) });
  }
  steps.push({ type: 'enrich_missing' });
  return steps;
}

async function fetchFoxCatalogBatch(cursor = 0, batchSize = 3, reset = false) {
  if (reset) {
    foxBatchAccumulator = {
      productsMap: new Map(),
      categoriesList: [],
      categoriesLoaded: false,
      updatedAt: Date.now()
    };
  }

  const safeBatchSize = Math.min(6, Math.max(1, Number(batchSize) || 3));
  let idx = Math.max(0, Number(cursor) || 0);
  let steps = buildFoxBatchSteps();
  const batchProductsMap = new Map();

  const upsertProduct = async (norm) => {
    if (!norm) return;
    if (norm.packages.length === 0 && norm.id) {
      try {
        const detail = await callFoxReloadApi(`/products/${encodeURIComponent(norm.id)}`, { timeoutMs: 8000 });
        const detailObj = detail?.data || detail;
        const enriched = normalizeFoxProductItem(detailObj, norm.category);
        if (enriched && enriched.packages.length > 0) {
          norm = {
            ...norm,
            imageUrl: norm.imageUrl || enriched.imageUrl,
            packages: enriched.packages,
            arKeywords: buildFoxSearchKeywords(norm.title, norm.category, enriched.packages)
          };
        }
      } catch (_) {}
    }
    if (norm.packages.length > 0) {
      foxBatchAccumulator.productsMap.set(norm.id, norm);
      batchProductsMap.set(norm.id, norm);
    } else if (!foxBatchAccumulator.productsMap.has(norm.id)) {
      foxBatchAccumulator.productsMap.set(norm.id, norm);
    }
  };

  let executed = 0;
  let earlyStopPages = false;

  while (idx < steps.length && executed < safeBatchSize) {
    const step = steps[idx];
    idx += 1;
    executed += 1;

    if (step.type === 'categories_init') {
      const catData = await callFoxReloadApi('/categories/?limit=100').catch(() => null);
      const rawCats = catData ? extractFoxArray(catData) : [];
      const newCats = [];
      for (const c of rawCats) {
        if (!c || typeof c !== 'object') continue;
        const cId = String(c.id || c.slug || '').trim();
        const cName = String(c.name || c.title || '').trim();
        if (cName) newCats.push({ id: cId, name: cName });
        const embedded = extractFoxArray(c);
        for (const p of embedded) {
          const norm = normalizeFoxProductItem(p, cName);
          if (norm) await upsertProduct(norm);
        }
      }
      if (newCats.length > 0) {
        foxBatchAccumulator.categoriesList = newCats;
        foxBatchAccumulator.categoriesLoaded = true;
        steps = buildFoxBatchSteps();
      }
    } else if (step.type === 'category_products') {
      const catProds = await callFoxReloadApi(`/categories/${encodeURIComponent(step.catId)}/products?limit=100`).catch(() => null);
      if (catProds) {
        const cRows = extractFoxArray(catProds);
        for (const p of cRows) {
          const norm = normalizeFoxProductItem(p, step.catName);
          if (norm) await upsertProduct(norm);
        }
      }
    } else if (step.type === 'products_page') {
      if (earlyStopPages) continue;
      const prodPage = await callFoxReloadApi(`/products/?limit=100&page=${step.page}`).catch(() => null);
      const rows = prodPage ? extractFoxArray(prodPage) : [];
      if (!rows.length) {
        earlyStopPages = true;
        while (idx < steps.length && steps[idx].type === 'products_page') {
          idx += 1;
        }
      } else {
        for (const p of rows) {
          const norm = normalizeFoxProductItem(p);
          if (norm) await upsertProduct(norm);
        }
        if (rows.length < 100) {
          earlyStopPages = true;
          while (idx < steps.length && steps[idx].type === 'products_page') {
            idx += 1;
          }
        }
      }
    } else if (step.type === 'sweep_terms') {
      for (const term of step.terms) {
        const sData = await callFoxReloadApi(`/products/search?query=${encodeURIComponent(term)}&limit=50`).catch(() => null);
        if (!sData) continue;
        const rows = extractFoxArray(sData);
        for (const p of rows) {
          const norm = normalizeFoxProductItem(p);
          if (norm) await upsertProduct(norm);
        }
      }
    } else if (step.type === 'enrich_missing') {
      const missing = [...foxBatchAccumulator.productsMap.values()].filter(p => !p.packages || p.packages.length === 0).slice(0, 25);
      await Promise.all(missing.map(async (prod) => {
        try {
          const detail = await callFoxReloadApi(`/products/${encodeURIComponent(prod.id)}`, { timeoutMs: 8000 });
          const detailObj = detail?.data || detail;
          const enriched = normalizeFoxProductItem(detailObj, prod.category);
          if (enriched && enriched.packages.length > 0) {
            const merged = {
              ...prod,
              imageUrl: prod.imageUrl || enriched.imageUrl,
              packages: enriched.packages,
              arKeywords: buildFoxSearchKeywords(prod.title, prod.category, enriched.packages)
            };
            foxBatchAccumulator.productsMap.set(prod.id, merged);
            batchProductsMap.set(prod.id, merged);
          }
        } catch (_) {}
      }));
    }
  }

  foxBatchAccumulator.updatedAt = Date.now();
  const validAllProducts = [...foxBatchAccumulator.productsMap.values()].filter(p => Array.isArray(p.packages) && p.packages.length > 0);
  const done = idx >= steps.length;

  if (validAllProducts.length > 0) {
    foxCatalogCache = {
      data: {
        categories: foxBatchAccumulator.categoriesList,
        products: validAllProducts,
        fetchedAt: new Date().toISOString()
      },
      expiresAt: Date.now() + FOX_CATALOG_TTL_MS
    };
  }

  return {
    batchProducts: [...batchProductsMap.values()],
    totalCount: validAllProducts.length,
    categories: foxBatchAccumulator.categoriesList,
    cursor: idx,
    totalSteps: steps.length,
    done,
    fetchedAt: new Date().toISOString()
  };
}

async function fetchFullFoxReloadCatalog(forceRefresh = false) {
  if (!forceRefresh && foxCatalogCache.data && foxCatalogCache.expiresAt > Date.now()) {
    return foxCatalogCache.data;
  }

  let cursor = 0;
  let isFirst = true;
  let guard = 0;
  while (guard < 40) {
    guard += 1;
    const stepRes = await fetchFoxCatalogBatch(cursor, 5, isFirst);
    isFirst = false;
    cursor = stepRes.cursor;
    if (stepRes.done) break;
  }

  const products = [...foxBatchAccumulator.productsMap.values()].filter(p => p.packages.length > 0);
  const resultPayload = {
    categories: foxBatchAccumulator.categoriesList,
    products,
    fetchedAt: new Date().toISOString()
  };

  if (products.length === 0 && foxCatalogCache.data && Array.isArray(foxCatalogCache.data.products) && foxCatalogCache.data.products.length > 0) {
    return foxCatalogCache.data;
  }

  if (products.length > 0) {
    foxCatalogCache = {
      data: resultPayload,
      expiresAt: Date.now() + FOX_CATALOG_TTL_MS
    };
  }

  return resultPayload;
}

app.get('/api/foxreload/balance', requireAdminAuth, async (req, res) => {
  try {
    const data = await callFoxReloadApi('/access/me/balances/');
    const root = data?.data || data || {};
    let balance = null;
    let currency = 'USD';

    if (Array.isArray(root) && root.length > 0) {
      const usdRow = root.find(b => String(b.currency || b.code || b.currencyCode || '').toUpperCase() === 'USD') || root[0];
      const rawArrBal = usdRow?.balance ?? usdRow?.available ?? usdRow?.availableBalance ?? usdRow?.amount ?? usdRow?.credit ?? usdRow?.value;
      if (rawArrBal !== undefined && rawArrBal !== null) balance = Number(rawArrBal);
      currency = String(usdRow?.currency || usdRow?.code || usdRow?.currencyCode || 'USD').toUpperCase();
    } else if (typeof root === 'object') {
      const rawBal = root.balance ?? root.usd_balance ?? root.available ?? root.availableBalance ?? root.amount ?? root.credit ?? root.wallet?.balance ?? root.balances?.USD ?? root.balances?.usd;
      if (rawBal !== undefined && rawBal !== null) {
        balance = Number(rawBal);
      } else if (Array.isArray(root.balances) && root.balances.length > 0) {
        const usdRow = root.balances.find(b => String(b.currency || b.code || '').toUpperCase() === 'USD') || root.balances[0];
        const bVal = usdRow?.balance ?? usdRow?.available ?? usdRow?.amount;
        if (bVal !== undefined && bVal !== null) balance = Number(bVal);
        currency = String(usdRow?.currency || usdRow?.code || 'USD').toUpperCase();
      }
      if (root.currency) currency = String(root.currency).toUpperCase();
    }

    return res.json({
      ok: true,
      balance: Number.isFinite(balance) ? balance : null,
      currency,
      data
    });
  } catch (err) {
    console.error('Error in /api/foxreload/balance:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

// Incremental batch endpoint for free-tier hosting reliability
app.get('/api/foxreload/catalog-batch', async (req, res) => {
  try {
    const cursor = Math.max(0, Number(req.query?.cursor || 0) || 0);
    const batchSize = Math.min(6, Math.max(1, Number(req.query?.batchSize || 3) || 3));
    const reset = req.query?.reset === '1' || req.query?.reset === 'true';
    const batchResult = await fetchFoxCatalogBatch(cursor, batchSize, reset);
    return res.json({
      ok: true,
      ...batchResult
    });
  } catch (err) {
    console.error('Error in /api/foxreload/catalog-batch:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('/api/foxreload/full-catalog', async (req, res) => {
  try {
    const force = req.query?.refresh === '1' || req.query?.refresh === 'true';
    const catalogData = await fetchFullFoxReloadCatalog(force);
    return res.json({
      ok: true,
      count: catalogData.products.length,
      categories: catalogData.categories,
      products: catalogData.products,
      fetchedAt: catalogData.fetchedAt
    });
  } catch (err) {
    console.error('Error in /api/foxreload/full-catalog:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('/api/foxreload/catalog', async (req, res) => {
  try {
    const force = req.query?.refresh === '1' || req.query?.refresh === 'true';
    const catalogData = await fetchFullFoxReloadCatalog(force);
    return res.json({
      ok: true,
      count: catalogData.products.length,
      categories: catalogData.categories,
      products: catalogData.products,
      fetchedAt: catalogData.fetchedAt
    });
  } catch (err) {
    console.error('Error in /api/foxreload/catalog:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('/api/foxreload/categories', async (req, res) => {
  try {
    const limitVal = Math.min(100, Math.max(1, Number(req.query?.limit || 50) || 50));
    const data = await callFoxReloadApi(`/categories/?limit=${limitVal}`);
    return res.json({ ok: true, data });
  } catch (err) {
    console.error('Error in /api/foxreload/categories:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('/api/foxreload/search', async (req, res) => {
  try {
    const q = String(req.query?.query || '').trim();
    const limitVal = Math.min(50, Math.max(1, Number(req.query?.limit || 20) || 20));
    if (q.length < 2) {
      return res.status(400).json({ ok: false, error: 'أدخل حرفين على الأقل للبحث في منتجات FoxReload.' });
    }
    const data = await callFoxReloadApi(`/products/search?query=${encodeURIComponent(q)}&limit=${limitVal}`);
    const normalizedItems = extractFoxArray(data).map(p => normalizeFoxProductItem(p)).filter(Boolean);
    return res.json({ ok: true, data, normalizedItems });
  } catch (err) {
    console.error('Error in /api/foxreload/search:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.get('/api/foxreload/products/:productId', async (req, res) => {
  try {
    const productId = String(req.params.productId || '').trim();
    if (!productId || productId.length > 100) {
      return res.status(400).json({ ok: false, error: 'معرّف المنتج غير صالح.' });
    }
    const data = await callFoxReloadApi(`/products/${encodeURIComponent(productId)}`);
    return res.json({ ok: true, data });
  } catch (err) {
    console.error('Error in /api/foxreload/products/:productId:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.post('/api/foxreload/order', async (req, res) => {
  let authUser = null;
  try {
    authUser = await verifyFirebaseUserToken(req);
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً.' });
    }
    userLocks.add(authUser.uid);

    const productId = String(req.body?.productId || '').trim();
    const itemId = String(req.body?.itemId || productId || '').trim();
    const quantity = Math.max(1, Math.min(50, parseInt(req.body?.quantity || 1, 10) || 1));
    const quotedSellPrice = Number(req.body?.finalPrice ?? req.body?.expectedPrice ?? 0);
    const marginPercent = Math.max(0, Math.min(500, Number(req.body?.marginPercent ?? 0) || 0));
    const playerId = String(req.body?.playerId || '').trim();

    if (!itemId) {
      return res.status(400).json({ ok: false, error: 'معرّف الباقة (itemId) مطلوب.' });
    }

    // Live price verification directly from FoxReload before charging or ordering
    let liveBaseCost = null;
    if (productId) {
      try {
        const liveDetail = await callFoxReloadApi(`/products/${encodeURIComponent(productId)}`);
        const detailObj = liveDetail?.data || liveDetail;
        const normProd = normalizeFoxProductItem(detailObj);
        if (normProd && Array.isArray(normProd.packages)) {
          const matchedPkg = normProd.packages.find(p => String(p.itemId) === itemId) || normProd.packages[0];
          if (matchedPkg && Number.isFinite(matchedPkg.basePrice) && matchedPkg.basePrice > 0) {
            liveBaseCost = matchedPkg.basePrice;
          }
        }
      } catch (_) {}
    }

    if (liveBaseCost === null) {
      // Fallback: refresh catalog cache and check live base price
      const freshCat = await fetchFullFoxReloadCatalog(true).catch(() => null);
      if (freshCat && Array.isArray(freshCat.products)) {
        for (const p of freshCat.products) {
          const matchedPkg = (p.packages || []).find(pkg => String(pkg.itemId) === itemId);
          if (matchedPkg && Number.isFinite(matchedPkg.basePrice) && matchedPkg.basePrice > 0) {
            liveBaseCost = matchedPkg.basePrice;
            break;
          }
        }
      }
    }

    let finalSellPrice = quotedSellPrice;
    if (liveBaseCost !== null && liveBaseCost > 0) {
      const liveUnitSell = Number((liveBaseCost * (1 + marginPercent / 100)).toFixed(2));
      const liveTotalSell = Number((liveUnitSell * quantity).toFixed(2));
      if (Number.isFinite(quotedSellPrice) && quotedSellPrice > 0 && Math.abs(liveTotalSell - quotedSellPrice) > 0.009) {
        return res.status(409).json({
          ok: false,
          priceChanged: true,
          updatedPrice: liveTotalSell,
          liveBaseCost,
          error: `تم تحديث السعر لحظياً من المزوّد إلى ${liveTotalSell.toFixed(2)}$، يرجى تأكيد السعر الجديد.`
        });
      }
      finalSellPrice = liveTotalSell;
    }

    if (!Number.isFinite(finalSellPrice) || finalSellPrice <= 0) {
      return res.status(400).json({ ok: false, error: 'السعر النهائي غير صالح.' });
    }

    // Ensure our own FoxReload wallet balance can cover the live cost
    if (liveBaseCost !== null && liveBaseCost > 0) {
      const foxBalData = await callFoxReloadApi('/access/me/balances/').catch(() => null);
      const bRoot = foxBalData?.data || foxBalData || {};
      let foxAvailable = null;
      if (Array.isArray(bRoot) && bRoot.length > 0) {
        const usdRow = bRoot.find(b => String(b.currency || b.code || '').toUpperCase() === 'USD') || bRoot[0];
        foxAvailable = Number(usdRow?.balance ?? usdRow?.available ?? usdRow?.amount ?? 0);
      } else if (typeof bRoot === 'object') {
        const rawB = bRoot.balance ?? bRoot.usd_balance ?? bRoot.available ?? bRoot.amount ?? bRoot.wallet?.balance;
        if (rawB !== undefined && rawB !== null) foxAvailable = Number(rawB);
      }
      if (foxAvailable !== null && Number.isFinite(foxAvailable) && foxAvailable < liveBaseCost * quantity) {
        return res.status(503).json({
          ok: false,
          error: 'الخدمة قيد التحديث حالياً، يرجى المحاولة بعد قليل.'
        });
      }
    }

    const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
    const currentBalance = userDoc ? Number(userDoc.balance ?? 0) : 0;
    if (!Number.isFinite(currentBalance) || currentBalance < finalSellPrice) {
      return res.status(402).json({
        ok: false,
        error: `رصيدك الحالي (${currentBalance.toFixed(2)}$) أقل من السعر النهائي (${finalSellPrice.toFixed(2)}$).`
      });
    }

    const orderItemPayload = { itemId, quantity };
    if (playerId) {
      orderItemPayload.playerId = playerId;
      orderItemPayload.account = playerId;
    }

    const createdOrder = await callFoxReloadApi('/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: {
        items: [orderItemPayload]
      }
    });

    const orderId = String(
      createdOrder?.id || createdOrder?.data?.id || createdOrder?.orderId || ''
    ).trim();

    let payResult = null;
    if (orderId) {
      payResult = await callFoxReloadApi(`/orders/${encodeURIComponent(orderId)}/pay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { paymentProvider: null }
      });
    }

    const newBalance = Number((currentBalance - finalSellPrice).toFixed(2));
    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: userDoc?.email || authUser.email || '',
      name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

    const orderDetails = orderId
      ? await callFoxReloadApi(`/orders/${encodeURIComponent(orderId)}/`).catch(() => payResult)
      : payResult;

    return res.json({
      ok: true,
      orderId,
      chargedAmount: finalSellPrice,
      newBalance,
      order: orderDetails,
      raw: { createdOrder, payResult }
    });
  } catch (err) {
    console.error('Error in /api/foxreload/order:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  } finally {
    if (authUser?.uid) userLocks.delete(authUser.uid);
  }
});


app.get('/api/foxreload/order-status/:orderId', async (req, res) => {
  try {
    await verifyFirebaseUserToken(req);
    const orderId = String(req.params.orderId || '').trim();
    if (!orderId || orderId.length > 100) {
      return res.status(400).json({ ok: false, error: 'رقم الطلب غير صالح.' });
    }
    const data = await callFoxReloadApi(`/orders/${encodeURIComponent(orderId)}/`);
    return res.json({ ok: true, orderId, data });
  } catch (err) {
    console.error('Error in /api/foxreload/order-status/:orderId:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`HAYA STORY API listening on port ${PORT}`);
});
