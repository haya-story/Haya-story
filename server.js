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
const RELOADFOX_API_KEY = (process.env.RELOADFOX_API_KEY || '').trim();
const RELOADFOX_BASE_URL = (process.env.RELOADFOX_BASE_URL || 'https://api.foxreload.com').trim().replace(/\/+$/, '');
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

let reloadFoxCatalogCache = {
  data: null,
  expiresAt: 0
};

const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PRICES_CACHE_TTL_MS = 5 * 60 * 1000;
const RELOADFOX_CACHE_TTL_MS = 2 * 60 * 1000;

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

// ==========================================
// دوال مزود الأرقام الفورية (5SIM)
// ==========================================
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

    if (!Number.isFinite(currentBalance) || currentBalance <= 0) {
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

// ==========================================
// دوال مزود الألعاب والبطاقات والخدمات (ReloadFox)
// ==========================================
function buildReloadFoxHeaders() {
  if (!RELOADFOX_API_KEY) {
    const err = new Error('مفتاح RELOADFOX_API_KEY غير مضبوط في متغيرات البيئة على Render');
    err.statusCode = 500;
    throw err;
  }
  return {
    Authorization: `Bearer ${RELOADFOX_API_KEY}`,
    'X-API-Key': RELOADFOX_API_KEY,
    Accept: 'application/json',
    'Content-Type': 'application/json'
  };
}

async function reloadFoxRequest(endpointPath, options = {}) {
  const headers = buildReloadFoxHeaders();
  const cleanPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  const candidateBases = [...new Set([
    RELOADFOX_BASE_URL,
    'https://api.foxreload.com',
    'https://foxreload.com'
  ])];

  let lastErr = null;
  for (const base of candidateBases) {
    try {
      const url = `${base}${cleanPath}`;
      const res = await fetch(url, {
        method: options.method || 'GET',
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined
      });
      const text = await res.text();
      let json = {};
      try { json = JSON.parse(text); } catch (_) { json = { raw: text }; }

      if (res.ok) {
        return json;
      }

      const msg = json?.message || json?.error || json?.detail || `HTTP ${res.status}`;
      lastErr = new Error(msg);
      lastErr.statusCode = res.status;
      if (res.status === 401 || res.status === 403) {
        throw lastErr;
      }
    } catch (err) {
      lastErr = err;
      if (err.statusCode === 401 || err.statusCode === 403) {
        throw err;
      }
    }
  }

  throw lastErr || new Error('تعذر الاتصال بمنصة ReloadFox');
}

function extractArrayFromPayload(payload) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.results)) return payload.results;
  if (Array.isArray(payload?.data)) return payload.data;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.categories)) return payload.categories;
  if (Array.isArray(payload?.products)) return payload.products;
  return [];
}

async function fetchReloadFoxLiveCatalog(forceRefresh = false) {
  if (!forceRefresh && reloadFoxCatalogCache.data && reloadFoxCatalogCache.expiresAt > Date.now()) {
    return reloadFoxCatalogCache.data;
  }

  const [catPayload, prodPayload] = await Promise.all([
    reloadFoxRequest('/api/categories/?limit=200').catch(() => ({})),
    reloadFoxRequest('/api/products/?limit=500').catch(() =>
      reloadFoxRequest('/api/services/?limit=500').catch(() => ({}))
    )
  ]);

  const rawCategories = extractArrayFromPayload(catPayload);
  const rawProducts = extractArrayFromPayload(prodPayload);

  const normalizedProducts = rawProducts.map((p) => {
    const id = String(p.id ?? p.product_id ?? p.sku ?? p.code ?? '').trim();
    const title = String(p.name ?? p.title ?? p.product_name ?? 'منتج رقمي').trim();
    const basePrice = Number(p.price ?? p.cost ?? p.usd_price ?? p.amount ?? 0);
    const categoryId = String(p.category_id ?? p.category?.id ?? p.category ?? '').trim();
    const categoryName = String(p.category_name ?? p.category?.name ?? p.group ?? '').trim();
    const image = String(p.image ?? p.icon ?? p.logo ?? p.thumbnail ?? '').trim();
    const requiresId = Boolean(
      p.requires_id ?? p.need_id ?? p.player_id_required ??
      /id|player|uid|account|حساب|معرف|ايدي/i.test(String(p.input_label || p.description || categoryName || title))
    );
    const inputLabel = String(p.input_label ?? p.field_label ?? (requiresId ? 'أدخل معرّف اللاعب / الحساب (ID):' : '')).trim();
    const available = p.in_stock !== false && p.available !== false && p.active !== false;

    return {
      id,
      title,
      basePrice: Number.isFinite(basePrice) && basePrice > 0 ? Number(basePrice.toFixed(4)) : 0,
      categoryId,
      categoryName,
      image,
      requiresId,
      inputLabel,
      available
    };
  }).filter((p) => p.id && p.basePrice > 0 && p.available);

  const normalizedCategories = rawCategories.map((c) => ({
    id: String(c.id ?? c.slug ?? '').trim(),
    name: String(c.name ?? c.title ?? '').trim(),
    slug: String(c.slug ?? c.code ?? '').trim().toLowerCase(),
    image: String(c.image ?? c.icon ?? c.logo ?? '').trim()
  })).filter((c) => c.id || c.name);

  const result = {
    categories: normalizedCategories,
    products: normalizedProducts,
    fetchedAtIso: new Date().toISOString()
  };

  reloadFoxCatalogCache = {
    data: result,
    expiresAt: Date.now() + RELOADFOX_CACHE_TTL_MS
  };

  return result;
}

app.get('/api/reloadfox/balance', requireAdminAuth, async (req, res) => {
  try {
    const candidateEndpoints = ['/api/user/balance/', '/api/balance/', '/api/profile/', '/api/user/'];
    let balanceData = null;
    let lastError = null;

    for (const ep of candidateEndpoints) {
      try {
        const resp = await reloadFoxRequest(ep);
        const obj = resp?.data || resp;
        const rawBal = obj?.balance ?? obj?.usdt_balance ?? obj?.wallet_balance ?? obj?.credit;
        if (rawBal !== undefined && rawBal !== null) {
          balanceData = {
            balance: Number(rawBal),
            currency: String(obj?.currency || 'USDT').toUpperCase(),
            raw: obj
          };
          break;
        }
      } catch (e) {
        lastError = e;
      }
    }

    if (!balanceData) {
      throw lastError || new Error('تعذر قراءة الرصيد من ReloadFox');
    }

    return res.json({
      ok: true,
      balance: Number.isFinite(balanceData.balance) ? balanceData.balance : 0,
      currency: balanceData.currency,
      profile: balanceData.raw
    });
  } catch (err) {
    console.error('Error in /api/reloadfox/balance:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب رصيد ReloadFox'
    });
  }
});

app.get('/api/reloadfox/catalog', async (req, res) => {
  try {
    const force = req.query?.refresh === '1';
    const catalogData = await fetchReloadFoxLiveCatalog(force);
    return res.json({
      ok: true,
      ...catalogData
    });
  } catch (err) {
    console.error('Error in /api/reloadfox/catalog:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'تعذر جلب قائمة المنتجات والأسعار الحية من ReloadFox'
    });
  }
});

const reloadFoxOrderLimiter = createRateLimiter({
  windowMs: 5 * 60 * 1000,
  maxRequests: 25,
  keyPrefix: 'rf_order',
  message: 'تم تجاوز حد طلبات الشحن المؤقت، يرجى الانتظار قليلاً.'
});

app.post('/api/reloadfox/order', reloadFoxOrderLimiter, async (req, res) => {
  let authUser = null;
  try {
    authUser = await verifyFirebaseUserToken(req);
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً، انتظر لحظة.' });
    }
    userLocks.add(authUser.uid);

    const productId = String(req.body?.productId || '').trim();
    const playerId = String(req.body?.playerId || req.body?.accountId || '').trim();
    const quotedSellPrice = Number(req.body?.quotedSellPrice || 0);

    if (!productId) {
      return res.status(400).json({ ok: false, error: 'معرف المنتج غير صالح.' });
    }

    // 1. جلب السعر اللحظي المحدث من ReloadFox مباشرة قبل الخصم لحماية رصيدك
    const liveCatalog = await fetchReloadFoxLiveCatalog(true);
    const liveProduct = liveCatalog.products.find((p) => p.id === productId);
    if (!liveProduct || !liveProduct.available) {
      return res.status(404).json({ ok: false, error: 'هذا المنتج غير متوفر حالياً لدى المزوّد.' });
    }

    // قراءة هامش ربح ReloadFox المستقل من قاعدة البيانات
    const pricingDoc = await getFirestoreDoc('settings', 'pricing', authUser.idToken);
    const rfMarginPercent = Number(pricingDoc?.reloadfoxMarginPercent ?? 0);
    const safeMargin = Number.isFinite(rfMarginPercent) && rfMarginPercent >= 0 ? rfMarginPercent : 0;
    const liveSellPrice = Number((liveProduct.basePrice * (1 + safeMargin / 100)).toFixed(2));

    if (quotedSellPrice > 0 && Math.abs(liveSellPrice - quotedSellPrice) > 0.009) {
      return res.status(409).json({
        ok: false,
        priceUpdated: true,
        newSellPrice: liveSellPrice,
        error: `تم تحديث السعر اللحظي إلى ${liveSellPrice.toFixed(2)}$، يرجى إعادة المحاولة لتأكيد السعر.`
      });
    }

    // 2. التحقق من رصيد الزبون
    const userDoc = await getFirestoreDoc('users', authUser.uid, authUser.idToken);
    const currentBalance = userDoc ? Number(userDoc.balance ?? 0) : 0;
    if (!Number.isFinite(currentBalance) || currentBalance < liveSellPrice) {
      return res.status(402).json({
        ok: false,
        error: `رصيدك الحالي (${currentBalance.toFixed(2)}$) أقل من السعر النهائي (${liveSellPrice.toFixed(2)}$).`
      });
    }

    // 3. تنفيذ الطلب لدى ReloadFox
    const orderPayload = {
      product_id: productId,
      product: productId,
      quantity: 1
    };
    if (playerId) {
      orderPayload.player_id = playerId;
      orderPayload.account_id = playerId;
      orderPayload.user_id = playerId;
      orderPayload.target = playerId;
    }

    const orderEndpoints = ['/api/orders/', '/api/order/', '/api/orders/create/'];
    let rfOrderResp = null;
    let rfLastErr = null;

    for (const ep of orderEndpoints) {
      try {
        rfOrderResp = await reloadFoxRequest(ep, { method: 'POST', body: orderPayload });
        break;
      } catch (e) {
        rfLastErr = e;
        if (e.statusCode === 400 || e.statusCode === 401 || e.statusCode === 402 || e.statusCode === 403) {
          throw e;
        }
      }
    }

    if (!rfOrderResp) {
      throw rfLastErr || new Error('تعذر تنفيذ الطلب لدى ReloadFox');
    }

    const orderObj = rfOrderResp?.data || rfOrderResp;
    const providerOrderId = String(orderObj?.id ?? orderObj?.order_id ?? orderObj?.reference ?? '').trim();
    const voucherCode = String(orderObj?.code ?? orderObj?.voucher ?? orderObj?.pin ?? orderObj?.serial ?? '').trim();
    const orderStatus = String(orderObj?.status || 'completed').toLowerCase();

    // 4. خصم السعر النهائي من رصيد الزبون بعد نجاح الطلب
    const newBalance = Number((currentBalance - liveSellPrice).toFixed(2));
    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: userDoc?.email || authUser.email || '',
      name: userDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance'], authUser.idToken, true);

    return res.json({
      ok: true,
      providerOrderId,
      voucherCode,
      status: orderStatus,
      chargedPrice: liveSellPrice,
      baseCost: liveProduct.basePrice,
      newBalance,
      productTitle: liveProduct.title
    });
  } catch (err) {
    console.error('Error in /api/reloadfox/order:', err);
    return res.status(err.statusCode || 500).json({
      ok: false,
      error: err.message || 'حدث خطأ أثناء تنفيذ طلب الشحن'
    });
  } finally {
    if (authUser?.uid) userLocks.delete(authUser.uid);
  }
});

// ==========================================
// المسارات الأساسية والقديمة (5SIM + USDT + OTP)
// ==========================================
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
