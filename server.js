const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;

app.use(cors());
app.use(express.json());

// متغيرات البيئة من Render
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const RESEND_FROM = process.env.RESEND_FROM || 'HAYA STORY <onboarding@resend.dev>';
const FIVESIM_API_KEY = process.env.FIVESIM_API_KEY || process.env.SIM5_API_KEY || '';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');

// إعدادات التحقق المباشر من إيداعات USDT (TRC20) على شبكة TRON
const USDT_TRC20_WALLET = (process.env.USDT_TRC20_WALLET || 'TXQEeZHZXs14NjJPbKbLq6c7b6eNACQiXG').trim();
const USDT_TRC20_CONTRACT = (process.env.USDT_TRC20_CONTRACT || 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').trim();
const TRONGRID_API_KEY = (process.env.TRONGRID_API_KEY || '').trim();
const FIREBASE_PROJECT_ID = (process.env.FIREBASE_PROJECT_ID || 'haya-story-store').trim();
const FIREBASE_WEB_API_KEY = (process.env.FIREBASE_WEB_API_KEY || '').trim();

// تخزين مؤقت للرموز والجلسات والأسعار والمعاملات المستخدمة
const otpStore = new Map();
const adminSessions = new Map();
const usedTxIds = new Set();
const txLocks = new Set();
let pricesCache = {
  data: null,
  expiresAt: 0
};

const OTP_TTL_MS = 10 * 60 * 1000; // 10 دقائق
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 ساعة
const PRICES_CACHE_TTL_MS = 5 * 60 * 1000; // 5 دقائق

function generateOtpCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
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

function decodeJwtPayload(idToken) {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) return null;
  const json = Buffer.from(parts[1], 'base64url').toString('utf8');
  return JSON.parse(json);
}

async function verifyFirebaseUserToken(req) {
  const authHeader = String(req.headers['authorization'] || '').trim();
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const idToken = match ? match[1].trim() : '';
  if (!idToken) {
    const err = new Error('يرجى تسجيل الدخول أولاً.');
    err.statusCode = 401;
    throw err;
  }

  let payload = null;
  try {
    payload = decodeJwtPayload(idToken);
  } catch (_) {
    payload = null;
  }

  const uid = String(payload?.sub || payload?.user_id || '').trim();
  const email = String(payload?.email || '').trim();
  if (!uid) {
    const err = new Error('رمز الدخول غير صالح.');
    err.statusCode = 401;
    throw err;
  }

  if (FIREBASE_WEB_API_KEY) {
    const lookupRes = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(FIREBASE_WEB_API_KEY)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    });
    const lookupJson = await lookupRes.json().catch(() => ({}));
    const u = Array.isArray(lookupJson?.users) ? lookupJson.users[0] : null;
    if (!lookupRes.ok || !u || !u.localId) {
      const err = new Error('انتهت صلاحية جلسة المستخدم أو الرمز غير صحيح.');
      err.statusCode = 401;
      throw err;
    }
    return { uid: String(u.localId), email: String(u.email || email || '') };
  }

  return { uid, email };
}

function normalizeTxId(raw) {
  const str = String(raw || '').trim();
  const match = str.match(/[a-fA-F0-9]{64}/);
  return match ? match[0].toLowerCase() : '';
}

function buildTronHeaders() {
  const h = { 'Accept': 'application/json' };
  if (TRONGRID_API_KEY) {
    h['TRON-PRO-API-KEY'] = TRONGRID_API_KEY;
  }
  return h;
}

async function inspectTronUsdtTransaction(txId) {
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

  const transferEvent = events.find(ev => {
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

async function getFirestoreDoc(collectionName, docId) {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}/${encodeURIComponent(docId)}`;
  const res = await fetch(url);
  if (res.status === 404) return null;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) return null;
  return parseFirestoreDocFields(json);
}

async function upsertFirestoreDoc(collectionName, docId, fieldsObj, maskKeys = null) {
  const keys = maskKeys || Object.keys(fieldsObj);
  const updateMaskParams = keys.map(k => `updateMask.fieldPaths=${encodeURIComponent(k)}`).join('&');
  const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}/${encodeURIComponent(docId)}`;
  const url = updateMaskParams ? `${baseUrl}?${updateMaskParams}` : baseUrl;

  const res = await fetch(url, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fields: Object.fromEntries(
        keys.filter(k => fieldsObj[k] !== undefined).map(k => [k, toFirestoreValue(fieldsObj[k])])
      )
    })
  });

  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(json?.error?.message || 'تعذر تحديث البيانات في قاعدة البيانات.');
    err.statusCode = 502;
    throw err;
  }
  return parseFirestoreDocFields(json);
}

async function createFirestoreDoc(collectionName, fieldsObj) {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${encodeURIComponent(collectionName)}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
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
      'Authorization': `Bearer ${RESEND_API_KEY}`,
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
      'Authorization': `Bearer ${FIVESIM_API_KEY}`,
      'Accept': 'application/json'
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
    headers: {
      'Accept': 'application/json'
    }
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

async function handleBuyFiveSimNumber(req, res) {
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    const source = req.method === 'POST' ? { ...req.query, ...req.body } : req.query;
    const country = String(source.country || 'usa').trim().toLowerCase();
    const product = String(source.product || 'whatsapp').trim().toLowerCase();
    const operator = String(source.operator || 'any').trim().toLowerCase();

    const buyUrl = `https://5sim.net/v1/user/buy/activation/${encodeURIComponent(country)}/${encodeURIComponent(operator)}/${encodeURIComponent(product)}`;
    const r = await fetch(buyUrl, {
      headers: {
        'Authorization': `Bearer ${FIVESIM_API_KEY}`,
        'Accept': 'application/json'
      }
    });

    const text = await r.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }

    if (!r.ok) {
      return res.status(r.status || 502).json({
        ok: false,
        error: typeof data === 'string' ? data : (data.message || data.error || text || 'تعذر شراء الرقم من المزوّد')
      });
    }

    return res.json({
      ok: true,
      id: data.id,
      phone: data.phone,
      status: data.status,
      price: data.price,
      country: data.country || country,
      product: data.product || product,
      sms: Array.isArray(data.sms) ? data.sms : []
    });
  } catch (err) {
    console.error('Error in /api/5sim/buy:', err);
    return res.status(500).json({ ok: false, error: err.message || 'خطأ أثناء شراء الرقم' });
  }
}

async function handleCheckFiveSimOrder(req, res) {
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    const id = encodeURIComponent(String(req.params.id || '').trim());
    if (!id) {
      return res.status(400).json({ ok: false, error: 'رقم الطلب مطلوب' });
    }

    const r = await fetch(`https://5sim.net/v1/user/check/${id}`, {
      headers: {
        'Authorization': `Bearer ${FIVESIM_API_KEY}`,
        'Accept': 'application/json'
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
    return res.status(500).json({ ok: false, error: err.message || 'خطأ أثناء فحص كود التفعيل' });
  }
}

async function handleCancelFiveSimOrder(req, res) {
  try {
    if (!FIVESIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح FIVESIM_API_KEY غير مضبوط في Render' });
    }

    const id = encodeURIComponent(String(req.params.id || '').trim());
    if (!id) {
      return res.status(400).json({ ok: false, error: 'رقم الطلب مطلوب' });
    }

    const r = await fetch(`https://5sim.net/v1/user/cancel/${id}`, {
      headers: {
        'Authorization': `Bearer ${FIVESIM_API_KEY}`,
        'Accept': 'application/json'
      }
    });

    const text = await r.text();
    let data = {};
    try { data = JSON.parse(text); } catch (_) { data = { raw: text }; }

    if (!r.ok) {
      return res.status(r.status || 502).json({
        ok: false,
        error: data.message || data.error || text || 'تعذر إلغاء الرقم من المزوّد'
      });
    }

    return res.json({ ok: true, data });
  } catch (err) {
    console.error('Error in /api/5sim/cancel:', err);
    return res.status(500).json({ ok: false, error: err.message || 'خطأ أثناء إلغاء الرقم' });
  }
}

// فحص حالة السيرفر
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'haya-story-api', status: 'running' });
});

app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy' });
});

// التحقق الفوري من إيداع USDT (TRC20) ومنع التكرار والتلاعب
app.post('/api/usdt/verify-deposit', async (req, res) => {
  const txId = normalizeTxId(req.body?.txId || req.body?.refCode);
  const requestedAmount = Number(req.body?.amount);

  if (!txId) {
    return res.status(400).json({ ok: false, error: 'يرجى إدخال معرف معاملة (TxID) صحيح (64 حرفاً).' });
  }
  if (!Number.isFinite(requestedAmount) || requestedAmount <= 0) {
    return res.status(400).json({ ok: false, error: 'يرجى إدخال مبلغ صحيح أكبر من صفر.' });
  }
  if (usedTxIds.has(txId) || txLocks.has(txId)) {
    return res.status(409).json({ ok: false, error: 'معرف المعاملة (TxID) مستخدم مسبقاً أو قيد المعالجة.' });
  }

  txLocks.add(txId);
  try {
    const authUser = await verifyFirebaseUserToken(req);

    // فحص سجل الإشعارات في Firestore للتأكد من عدم تكرار نفس TxID سابقاً
    const existingLedger = await getFirestoreDoc('used_usdt_txids', txId);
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
    const currentUserDoc = await getFirestoreDoc('users', authUser.uid);
    const currentBal = currentUserDoc ? Number(currentUserDoc.balance || 0) : 0;
    const newBalance = Number((currentBal + creditedAmount).toFixed(2));

    await upsertFirestoreDoc('users', authUser.uid, {
      uid: authUser.uid,
      email: currentUserDoc?.email || authUser.email || '',
      name: currentUserDoc?.name || (authUser.email ? authUser.email.split('@')[0] : 'مستخدم'),
      balance: newBalance
    }, ['uid', 'email', 'name', 'balance']);

    await upsertFirestoreDoc('used_usdt_txids', txId, {
      txId,
      userId: authUser.uid,
      userEmail: authUser.email || '',
      toAddress: txInfo.toAddress,
      fromAddress: txInfo.fromAddress,
      amount: creditedAmount,
      verifiedAtIso: new Date().toISOString()
    });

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
    });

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
    txLocks.delete(txId);
  }
});

// طلب إرسال رمز التحقق OTP
app.post('/request-otp', async (req, res) => {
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
});

// تأكيد رمز التحقق وإصدار التوكن
app.post('/verify-otp', (req, res) => {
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
});

// التحقق من صلاحية الجلسة الحالية
app.get('/verify-session', requireAdminAuth, (req, res) => {
  res.json({ ok: true, email: req.adminEmail });
});

// جلب أسعار الخدمات والدول من المزوّد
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

// شراء رقم، فحص كود التفعيل، وإلغاء الرقم
app.get('/api/5sim/buy', handleBuyFiveSimNumber);
app.post('/api/5sim/buy', handleBuyFiveSimNumber);
app.get('/api/5sim/check/:id', handleCheckFiveSimOrder);
app.get('/api/5sim/cancel/:id', handleCancelFiveSimOrder);
app.post('/api/5sim/cancel/:id', handleCancelFiveSimOrder);

// جلب رصيد وبيانات 5sim للأدمن الموثّق
app.get('/5sim/balance', requireAdminAuth, handleFiveSimBalance);
app.get('/5sim/profile', requireAdminAuth, handleFiveSimBalance);
app.get('/api/5sim/balance', requireAdminAuth, handleFiveSimBalance);
app.get('/api/5sim/profile', requireAdminAuth, handleFiveSimBalance);

// معالجة المسارات غير الموجودة بشكل واضح
app.use((req, res) => {
  res.status(404).json({
    ok: false,
    error: `المسار ${req.method} ${req.originalUrl} غير موجود على السيرفر`
  });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
