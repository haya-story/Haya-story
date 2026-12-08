const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({ origin: true }));
app.use(express.json({ limit: '1mb' }));

// ==========================================
// 1. Environment & Secrets Configuration
// ==========================================
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || 'haya.story2026@gmail.com').trim().toLowerCase();
const ADMIN_OTP_SECRET = String(process.env.ADMIN_OTP_SECRET || 'haya_admin_secret_2026').trim();
const RESEND_API_KEY = String(process.env.RESEND_API_KEY || '').trim();
const RESEND_FROM_EMAIL = String(process.env.RESEND_FROM_EMAIL || 'onboarding@resend.dev').trim();

const FIVESIM_API_KEY = String(process.env.FIVESIM_API_KEY || '').trim();
const FIVESIM_BASE_URL = String(process.env.FIVESIM_BASE_URL || 'https://5sim.net/v1').replace(/\/+$/, '');

// FoxReload API Configuration (supports both RELOADFOX_* from Render and FOXRELOAD_* variable names)
const FOXRELOAD_BASE_URL = String(
  process.env.RELOADFOX_BASE_URL ||
  process.env.FOXRELOAD_BASE_URL ||
  'https://public-api.foxreload.com/api'
).replace(/\/+$/, '');
const FOXRELOAD_API_KEY = String(
  process.env.RELOADFOX_API_KEY ||
  process.env.FOXRELOAD_API_KEY ||
  ''
).trim();
const FOXRELOAD_SECRET_KEY = String(
  process.env.RELOADFOX_SECRET_KEY ||
  process.env.FOXRELOAD_SECRET_KEY ||
  ''
).trim();

// TRON / TRC20 USDT Configuration
const TRONGRID_API_KEY = String(process.env.TRONGRID_API_KEY || '').trim();
const TRONGRID_BASE_URL = String(process.env.TRONGRID_BASE_URL || 'https://api.trongrid.io').replace(/\/+$/, '');
const EXPECTED_USDT_TRC20_ADDRESS = String(
  process.env.USDT_TRC20_ADDRESS ||
  process.env.USDT_TRC20_WALLET ||
  process.env.TRON_WALLET_ADDRESS ||
  'TXQEeZHZXs14NjJPbKbLq6c7b6eNACQiXG'
).trim();
const USDT_TRC20_CONTRACT = String(process.env.USDT_TRC20_CONTRACT || 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t').trim();

// Firebase Admin / Firestore REST or Admin SDK fallback
const FIREBASE_PROJECT_ID = String(process.env.FIREBASE_PROJECT_ID || 'haya-story-store').trim();
const FIREBASE_WEB_API_KEY = String(process.env.FIREBASE_WEB_API_KEY || '').trim();

const FIREBASE_PUBLIC_CONFIG = {
  apiKey: String(process.env.FIREBASE_API_KEY || FIREBASE_WEB_API_KEY || '').trim(),
  authDomain: String(process.env.FIREBASE_AUTH_DOMAIN || `${FIREBASE_PROJECT_ID}.firebaseapp.com`).trim(),
  projectId: FIREBASE_PROJECT_ID,
  storageBucket: String(process.env.FIREBASE_STORAGE_BUCKET || `${FIREBASE_PROJECT_ID}.firebasestorage.app`).trim(),
  messagingSenderId: String(process.env.FIREBASE_MESSAGING_SENDER_ID || '').trim(),
  appId: String(process.env.FIREBASE_APP_ID || '').trim()
};

// ==========================================
// 2. In-Memory Stores (OTP & Used TxIDs)
// ==========================================
const otpStore = new Map(); // email -> { codeHash, expiresAt, attempts }
const usedTxIds = new Set(); // txid -> true
const foxCatalogCache = { products: [], fetchedAt: 0 };

// ==========================================
// 3. Helper Functions
// ==========================================
function hashOtpCode(email, code) {
  return crypto
    .createHmac('sha256', ADMIN_OTP_SECRET)
    .update(`${String(email || '').toLowerCase()}:${String(code || '').trim()}`)
    .digest('hex');
}

function createAdminToken(email) {
  const payload = {
    email: String(email || '').toLowerCase(),
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + 20 * 60 * 1000
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_OTP_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.');
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', ADMIN_OTP_SECRET).update(encoded).digest('base64url');
  if (sig !== expectedSig) return null;
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || !payload.exp || Date.now() > Number(payload.exp)) {
      return null;
    }
    return payload;
  } catch (_) {
    return null;
  }
}

function isValidAdminRequest(req) {
  const token = String(req.headers['x-admin-token'] || '').trim();
  return Boolean(verifyAdminToken(token));
}

async function sendOtpEmail(toEmail, code) {
  if (!RESEND_API_KEY) {
    console.log(`[ADMIN OTP DEV LOG] Email: ${toEmail} | Code: ${code}`);
    return { delivered: true, devLog: true };
  }

  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: RESEND_FROM_EMAIL,
      to: [toEmail],
      subject: 'رمز التحقق للوحة التحكم - HAYA STORY',
      html: `<div style="font-family:sans-serif;direction:rtl;text-align:right">
        <h2>رمز التحقق للوحة التحكم</h2>
        <p>رمز التحقق الخاص بك هو:</p>
        <div style="font-size:28px;font-weight:bold;letter-spacing:4px;color:#0f172a">${code}</div>
        <p>الرمز صالح لمدة 10 دقائق فقط.</p>
      </div>`
    })
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`فشل إرسال البريد الإلكتروني: ${errText || resp.status}`);
  }
  return { delivered: true };
}

function normalizeTxId(raw) {
  const str = String(raw || '').trim();
  const match = str.match(/[a-fA-F0-9]{64}/);
  return match ? match[0].toLowerCase() : '';
}

function base58ToHex(addr) {
  const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let num = BigInt(0);
  for (const ch of String(addr || '').trim()) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) return '';
    num = num * BigInt(58) + BigInt(idx);
  }
  let hex = num.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const bytes = Buffer.from(hex, 'hex');
  if (bytes.length < 25) return '';
  return bytes.subarray(0, 21).toString('hex').toLowerCase();
}

async function verifyTronUsdtTransaction(txid, expectedAmount) {
  if (!EXPECTED_USDT_TRC20_ADDRESS) {
    throw new Error('لم يتم ضبط عنوان محفظة USDT TRC20 على السيرفر.');
  }

  const headers = {};
  if (TRONGRID_API_KEY) {
    headers['TRON-PRO-API-KEY'] = TRONGRID_API_KEY;
  }

  const txInfoRes = await fetch(`${TRONGRID_BASE_URL}/wallet/gettransactioninfobyid?value=${txid}`, { headers });
  const txInfo = await txInfoRes.json().catch(() => ({}));
  if (!txInfo || !txInfo.id) {
    throw new Error('لم يتم العثور على المعاملة على شبكة TRON بعد، يرجى المحاولة بعد قليل.');
  }

  const receiptResult = txInfo?.receipt?.result;
  if (receiptResult && receiptResult !== 'SUCCESS') {
    throw new Error('المعاملة على شبكة TRON غير ناجحة أو مرفوضة.');
  }

  const txRes = await fetch(`${TRONGRID_BASE_URL}/wallet/gettransactionbyid?value=${txid}`, { headers });
  const txObj = await txRes.json().catch(() => ({}));
  const contract = txObj?.raw_data?.contract?.[0];
  if (!contract || contract.type !== 'TriggerSmartContract') {
    throw new Error('نوع المعاملة ليس تحويل عقد ذكي TRC20.');
  }

  const paramVal = contract?.parameter?.value || {};
  const contractAddressHex = String(paramVal.contract_address || '').toLowerCase();
  const expectedContractHex = base58ToHex(USDT_TRC20_CONTRACT);
  if (expectedContractHex && contractAddressHex && contractAddressHex !== expectedContractHex) {
    throw new Error('العقد الذكي للمعاملة لا يطابق عملة USDT TRC20 الرسمية.');
  }

  const dataHex = String(paramVal.data || '').toLowerCase();
  if (!dataHex.startsWith('a9059cbb') || dataHex.length < 136) {
    throw new Error('بيانات تحويل TRC20 غير مكتملة.');
  }

  const toHex40 = dataHex.slice(32, 72);
  const amountHex = dataHex.slice(72, 136);
  const expectedToHex40 = base58ToHex(EXPECTED_USDT_TRC20_ADDRESS).replace(/^41/, '');
  if (expectedToHex40 && toHex40 !== expectedToHex40) {
    throw new Error('عنوان المستلم في المعاملة لا يطابق محفظة المتجر المعتمدة.');
  }

  const rawUnits = BigInt('0x' + amountHex);
  const actualUsd = Number(rawUnits) / 1e6;
  const reqAmt = Number(expectedAmount || 0);

  if (!Number.isFinite(actualUsd) || actualUsd <= 0) {
    throw new Error('قيمة USDT المحولة غير صالحة.');
  }
  if (reqAmt > 0 && actualUsd + 0.01 < reqAmt) {
    throw new Error(`المبلغ الواصل على الشبكة (${actualUsd.toFixed(2)} USDT) أقل من المبلغ المدخل (${reqAmt.toFixed(2)} USDT).`);
  }

  return {
    verified: true,
    txid,
    actualUsd: Number(actualUsd.toFixed(2))
  };
}

async function verifyFirebaseUserFromRequest(req) {
  const authHeader = String(req.headers['authorization'] || '');
  if (!authHeader.startsWith('Bearer ')) return null;
  const idToken = authHeader.slice('Bearer '.length).trim();
  if (!idToken || !FIREBASE_WEB_API_KEY) return null;

  try {
    const resp = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_WEB_API_KEY}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    });
    const data = await resp.json().catch(() => ({}));
    const user = data?.users?.[0];
    if (!user || !user.localId) return null;
    return {
      uid: user.localId,
      email: String(user.email || '').toLowerCase(),
      idToken
    };
  } catch (_) {
    return null;
  }
}

function firestoreValueToJs(val) {
  if (!val || typeof val !== 'object') return null;
  if (val.stringValue !== undefined) return val.stringValue;
  if (val.booleanValue !== undefined) return val.booleanValue;
  if (val.integerValue !== undefined) return Number(val.integerValue);
  if (val.doubleValue !== undefined) return Number(val.doubleValue);
  if (val.nullValue !== undefined) return null;
  if (val.arrayValue) {
    return (val.arrayValue.values || []).map(firestoreValueToJs);
  }
  if (val.mapValue) {
    const out = {};
    const fields = val.mapValue.fields || {};
    for (const [k, v] of Object.entries(fields)) {
      out[k] = firestoreValueToJs(v);
    }
    return out;
  }
  return null;
}

function jsToFirestoreValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') {
    if (Number.isInteger(val)) return { integerValue: String(val) };
    return { doubleValue: val };
  }
  if (typeof val === 'string') return { stringValue: val };
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map(jsToFirestoreValue) } };
  }
  if (typeof val === 'object') {
    const fields = {};
    for (const [k, v] of Object.entries(val)) {
      fields[k] = jsToFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

async function getFirestoreUserDoc(uid, idToken = '') {
  const baseUrl = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/users/${encodeURIComponent(uid)}`;
  const headers = {};
  if (idToken) headers['Authorization'] = `Bearer ${idToken}`;
  const resp = await fetch(baseUrl, { headers });
  if (!resp.ok) return null;
  const docJson = await resp.json().catch(() => null);
  if (!docJson || !docJson.fields) return null;
  const parsed = {};
  for (const [k, v] of Object.entries(docJson.fields)) {
    parsed[k] = firestoreValueToJs(v);
  }
  return parsed;
}

async function updateFirestoreUserBalance(uid, newBalance, idToken = '') {
  const cleanBal = Number(Number(newBalance).toFixed(2));
  const url = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/users/${encodeURIComponent(uid)}?updateMask.fieldPaths=balance`;
  const headers = { 'Content-Type': 'application/json' };
  if (idToken) headers['Authorization'] = `Bearer ${idToken}`;
  const resp = await fetch(url, {
    method: 'PATCH',
    headers,
    body: JSON.stringify({
      fields: {
        balance: jsToFirestoreValue(cleanBal)
      }
    })
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw new Error(`فشل تحديث الرصيد في قاعدة البيانات: ${errText || resp.status}`);
  }
  return cleanBal;
}

async function getStoreConfigFromFirestore() {
  try {
    const url = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/store_config/main`;
    const resp = await fetch(url);
    if (!resp.ok) return {};
    const docJson = await resp.json().catch(() => null);
    if (!docJson || !docJson.fields) return {};
    const out = {};
    for (const [k, v] of Object.entries(docJson.fields)) {
      out[k] = firestoreValueToJs(v);
    }
    return out;
  } catch (_) {
    return {};
  }
}

function applyNumberProfitMarginServer(basePrice, marginPercent) {
  const num = Number(basePrice || 0);
  const pct = Number(marginPercent ?? 0);
  const safePct = Number.isFinite(pct) && pct >= 0 ? pct : 0;
  return Number((num * (1 + safePct / 100)).toFixed(2));
}

async function fivesimFetch(path, method = 'GET', body = null) {
  if (!FIVESIM_API_KEY) {
    throw new Error('لم يتم ضبط مفتاح 5SIM API على السيرفر.');
  }
  const opts = {
    method,
    headers: {
      Authorization: `Bearer ${FIVESIM_API_KEY}`,
      Accept: 'application/json'
    }
  };
  if (body) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(`${FIVESIM_BASE_URL}${path}`, opts);
  const text = await resp.text().catch(() => '');
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch (_) {
    parsed = { raw: text };
  }
  if (!resp.ok) {
    const msg = parsed?.message || parsed?.error || text || `5SIM Error ${resp.status}`;
    const err = new Error(String(msg));
    err.statusCode = resp.status;
    err.rawText = String(msg);
    throw err;
  }
  return parsed;
}

// ==========================================
// 4. FoxReload Helper Functions
// ==========================================
const FOXRELOAD_CANDIDATE_BASES = Array.from(new Set([
  FOXRELOAD_BASE_URL,
  'https://public-api.foxreload.com/api',
  'https://api.foxreload.com/v1'
].filter(Boolean)));

function buildFoxReloadHeaders(extraPath = '') {
  const headers = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-Language': 'en',
    'X-Currency': 'usd'
  };
  if (FOXRELOAD_API_KEY) {
    headers['Authorization'] = `Bearer ${FOXRELOAD_API_KEY}`;
    headers['X-API-Key'] = FOXRELOAD_API_KEY;
  }
  if (FOXRELOAD_SECRET_KEY) {
    const ts = String(Date.now());
    const sig = crypto
      .createHmac('sha256', FOXRELOAD_SECRET_KEY)
      .update(`${ts}:${extraPath}`)
      .digest('hex');
    headers['X-Timestamp'] = ts;
    headers['X-Signature'] = sig;
  }
  return headers;
}

async function foxReloadFetchSingle(baseUrl, endpointPath, method = 'GET', payload = null, timeoutMs = 10000) {
  const cleanPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  const opts = {
    method,
    headers: buildFoxReloadHeaders(cleanPath),
    signal: AbortSignal.timeout(timeoutMs)
  };
  if (payload && method !== 'GET') {
    opts.body = JSON.stringify(payload);
  }
  const resp = await fetch(`${baseUrl}${cleanPath}`, opts);
  const text = await resp.text().catch(() => '');
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {
    data = { raw: text };
  }
  if (!resp.ok) {
    const errMsg = data?.message || data?.detail || data?.error || text || `FoxReload HTTP ${resp.status}`;
    const err = new Error(String(errMsg));
    err.statusCode = resp.status;
    err.code = data?.code || '';
    throw err;
  }
  return data;
}

async function foxReloadFetch(endpointPath, method = 'GET', payload = null, fallbackPaths = []) {
  if (!FOXRELOAD_API_KEY && !FOXRELOAD_SECRET_KEY) {
    throw new Error('لم يتم ضبط بيانات اعتماد FoxReload API على السيرفر.');
  }
  const pathsToTry = [endpointPath, ...(Array.isArray(fallbackPaths) ? fallbackPaths : [])];
  let lastErr = null;

  for (const baseUrl of FOXRELOAD_CANDIDATE_BASES) {
    for (const p of pathsToTry) {
      try {
        return await foxReloadFetchSingle(baseUrl, p, method, payload);
      } catch (err) {
        lastErr = err;
        const isNotFound = err?.statusCode === 404 || String(err?.code || '').toUpperCase() === 'NOT_FOUND';
        if (!isNotFound && method !== 'GET') {
          throw err;
        }
      }
    }
  }

  throw lastErr || new Error('تعذر الاتصال بمزود FoxReload.');
}

function extractFoxBalanceValue(rawData) {
  const root = rawData?.data ?? rawData ?? {};
  if (Array.isArray(root) && root.length > 0) {
    const usdRow = root.find(r => String(r?.currency || '').toLowerCase() === 'usd') || root[0];
    const bal = Number(usdRow?.balance ?? usdRow?.available ?? usdRow?.amount ?? usdRow?.credit ?? 0);
    const currency = String(usdRow?.currency || 'USD').trim().toUpperCase();
    return { balance: Number.isFinite(bal) ? bal : 0, currency };
  }
  const bal = Number(root?.balance ?? root?.available ?? root?.amount ?? root?.credit ?? rawData?.balance ?? 0);
  const currency = String(root?.currency || rawData?.currency || 'USD').trim().toUpperCase();
  return { balance: Number.isFinite(bal) ? bal : 0, currency };
}

function extractAnyFoxArray(raw, depth = 0) {
  if (!raw || depth > 4) return [];
  if (Array.isArray(raw)) return raw;
  for (const k of ['products', 'items', 'data', 'categories', 'results', 'list', 'records']) {
    if (Array.isArray(raw[k]) && raw[k].length) return raw[k];
  }
  if (typeof raw === 'object') {
    for (const v of Object.values(raw)) {
      if (Array.isArray(v) && v.length && typeof v[0] === 'object') return v;
      if (v && typeof v === 'object') {
        const sub = extractAnyFoxArray(v, depth + 1);
        if (sub.length) return sub;
      }
    }
  }
  return [];
}

function isTestFoxEntry(name, id = '', category = '') {
  const hay = `${name} ${id} ${category}`.toLowerCase();
  return /\btest\s*orders?\b|\btest\b|اختبار|تجريب/.test(hay);
}

function normalizeFoxProductsList(rawData, fallbackCategoryName = '') {
  const list = extractAnyFoxArray(rawData);

  return list
    .map((p, idx) => {
      if (!p || typeof p !== 'object') return null;
      const id = String(p?.id ?? p?.product_id ?? p?.productId ?? p?.code ?? p?.slug ?? `fox_${idx + 1}`).trim();
      const name = String(p?.name || p?.title || p?.product_name || p?.productName || p?.label || '').trim();
      if (!name) return null;
      const category = String(
        p?.category?.name || p?.categoryName || p?.category_name || p?.category || p?.type || p?.group || fallbackCategoryName || 'digital'
      ).trim();

      if (isTestFoxEntry(name, id, category)) return null;

      const image = String(
        p?.image || p?.image_url || p?.imageUrl || p?.img || p?.icon || p?.thumbnail || p?.logo || ''
      ).trim();
      const rawItems = Array.isArray(p?.items)
        ? p.items
        : (Array.isArray(p?.packages)
          ? p.packages
          : (Array.isArray(p?.denominations)
            ? p.denominations
            : (Array.isArray(p?.variants) ? p.variants : (Array.isArray(p?.skus) ? p.skus : []))));

      let items = rawItems
        .map((it, iIdx) => {
          if (!it || typeof it !== 'object') return null;
          const itemName = String(it?.name || it?.title || it?.label || `${name} - باقة ${iIdx + 1}`).trim();
          const itemId = String(it?.id ?? it?.item_id ?? it?.itemId ?? it?.code ?? `${id}_item_${iIdx + 1}`).trim();
          if (isTestFoxEntry(itemName, itemId, category)) return null;
          const price = Number(it?.price ?? it?.cost ?? it?.amount ?? it?.basePrice ?? it?.unitPrice ?? it?.wholesale_price ?? 0);
          if (!Number.isFinite(price) || price <= 0) return null;
          return {
            id: itemId,
            name: itemName,
            price
          };
        })
        .filter(Boolean);

      if (!items.length) {
        const singlePrice = Number(p?.price ?? p?.cost ?? p?.amount ?? p?.wholesale_price ?? 0);
        if (Number.isFinite(singlePrice) && singlePrice > 0) {
          items = [{ id: `${id}_default`, name, price: singlePrice }];
        } else {
          // Do not fabricate fake $1 packages for top-level categories/containers
          return null;
        }
      }

      return { id, name, category, image, items };
    })
    .filter(Boolean);
}

// ==========================================
// 5. Routes
// ==========================================
app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'haya-story-api', time: new Date().toISOString() });
});

app.get('/api/config/public', (req, res) => {
  res.json({
    ok: true,
    firebase: FIREBASE_PUBLIC_CONFIG,
    usdtTrc20Address: EXPECTED_USDT_TRC20_ADDRESS
  });
});

app.post('/api/admin/auth/request-otp', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email || email !== ADMIN_EMAIL) {
      return res.status(403).json({ ok: false, error: 'البريد الإلكتروني غير مصرّح له بدخول لوحة التحكم.' });
    }

    const code = String(crypto.randomInt(100000, 999999));
    otpStore.set(email, {
      codeHash: hashOtpCode(email, code),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0
    });

    await sendOtpEmail(email, code);
    return res.json({ ok: true, message: 'تم إرسال رمز التحقق إلى بريدك الإلكتروني.' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر إرسال رمز التحقق.' });
  }
});

app.post('/api/admin/auth/verify-otp', (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    if (!email || email !== ADMIN_EMAIL || !code) {
      return res.status(400).json({ ok: false, error: 'بيانات التحقق غير مكتملة.' });
    }

    const entry = otpStore.get(email);
    if (!entry) {
      return res.status(400).json({ ok: false, error: 'يرجى طلب رمز تحقق جديد أولاً.' });
    }
    if (Date.now() > entry.expiresAt) {
      otpStore.delete(email);
      return res.status(400).json({ ok: false, error: 'انتهت صلاحية رمز التحقق، اطلب رمزاً جديداً.' });
    }
    if (entry.attempts >= 5) {
      otpStore.delete(email);
      return res.status(429).json({ ok: false, error: 'تم تجاوز الحد الأقصى للمحاولات، اطلب رمزاً جديداً.' });
    }

    entry.attempts += 1;
    const incomingHash = hashOtpCode(email, code);
    if (incomingHash !== entry.codeHash) {
      return res.status(401).json({ ok: false, error: 'رمز التحقق غير صحيح.' });
    }

    otpStore.delete(email);
    const token = createAdminToken(email);
    return res.json({ ok: true, token, expiresInMinutes: 20 });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'تعذر التحقق من الرمز.' });
  }
});

// ==========================================
// 6. FoxReload API Routes
// ==========================================
app.get('/api/foxreload/balance', async (req, res) => {
  try {
    const data = await foxReloadFetch('/access/me/balances/', 'GET', null, ['/balance', '/user/balance']);
    const extracted = extractFoxBalanceValue(data);
    return res.json({ ok: true, balance: extracted.balance, currency: extracted.currency });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر جلب رصيد FoxReload.' });
  }
});

app.get('/api/foxreload/catalog', async (req, res) => {
  try {
    const forceRefresh = req.query?.refresh === '1' || req.query?.refresh === 'true' || req.query?.popular === '1';
    const isFresh = !forceRefresh && foxCatalogCache.products.length > 0 && (Date.now() - foxCatalogCache.fetchedAt) < 10 * 60 * 1000;
    const page = Math.max(1, Number(req.query?.page || 1) || 1);
    const limit = Math.min(200, Math.max(1, Number(req.query?.limit || 40) || 40));
    const hasPaginationParams = req.query?.page !== undefined || req.query?.limit !== undefined;

    let products = foxCatalogCache.products;
    if (!isFresh || !products.length) {
      let data = await foxReloadFetch(
        '/products/?limit=200',
        'GET',
        null,
        ['/products/', '/products', '/catalog/products', '/items', '/categories/?limit=100', '/categories/']
      ).catch(() => null);

      products = normalizeFoxProductsList(data);

      // If top-level response returned categories/sections without real priced items, drill down per category
      if (!products.length && data) {
        const rawEntries = extractAnyFoxArray(data).filter(c => {
          const cName = String(c?.name || c?.title || c?.label || '').trim();
          const cId = String(c?.id ?? c?.category_id ?? c?.slug ?? '').trim();
          return cName && !isTestFoxEntry(cName, cId);
        }).slice(0, 30);

        const merged = [];
        const catalogDeadline = Date.now() + 20000;
        for (const c of rawEntries) {
          if (Date.now() > catalogDeadline) break;
          const cid = c?.id ?? c?.category_id ?? c?.slug;
          const cname = String(c?.name || c?.title || c?.label || '').trim();
          if (!cid) continue;

          const cProdsRaw = await foxReloadFetch(
            `/categories/${encodeURIComponent(String(cid))}/products?limit=200`,
            'GET',
            null,
            [
              `/categories/${encodeURIComponent(String(cid))}`,
              `/products?category_id=${encodeURIComponent(String(cid))}&limit=200`,
              `/products/?category=${encodeURIComponent(String(cid))}&limit=200`
            ]
          ).catch(() => null);

          let cNorm = normalizeFoxProductsList(cProdsRaw, cname);

          // If products inside category still lack nested packages, inspect individual product details
          if (!cNorm.length && cProdsRaw) {
            const subItems = extractAnyFoxArray(cProdsRaw).slice(0, 40);
            for (const sp of subItems) {
              if (Date.now() > catalogDeadline) break;
              const spId = sp?.id ?? sp?.product_id ?? sp?.code;
              const spName = String(sp?.name || sp?.title || '').trim();
              if (!spId || isTestFoxEntry(spName, String(spId), cname)) continue;
              const detailRaw = await foxReloadFetch(
                `/products/${encodeURIComponent(String(spId))}`,
                'GET',
                null,
                [`/products/${encodeURIComponent(String(spId))}/items`, `/products/${encodeURIComponent(String(spId))}/packages`]
              ).catch(() => null);
              const detailNorm = normalizeFoxProductsList({ products: [detailRaw?.product || detailRaw?.data || detailRaw] }, cname);
              if (detailNorm.length) cNorm.push(...detailNorm);
            }
          }

          if (cNorm.length) {
            merged.push(...cNorm);
          }
        }
        if (merged.length) products = merged;
      }

      if (products.length) {
        foxCatalogCache.products = products;
        foxCatalogCache.fetchedAt = Date.now();
      }
    }

    if (hasPaginationParams) {
      const total = products.length;
      const totalPages = Math.max(1, Math.ceil(total / limit));
      const startIdx = (page - 1) * limit;
      const chunk = products.slice(startIdx, startIdx + limit);
      return res.json({
        ok: true,
        products: chunk,
        page,
        limit,
        total,
        totalPages,
        hasMore: page < totalPages
      });
    }

    return res.json({ ok: true, products, total: products.length });
  } catch (err) {
    if (foxCatalogCache.products.length) {
      return res.json({ ok: true, products: foxCatalogCache.products, stale: true });
    }
    return res.status(502).json({ ok: false, error: err.message || 'تعذر جلب منتجات FoxReload.' });
  }
});

app.get('/api/foxreload/product/:productId', async (req, res) => {
  try {
    const productId = String(req.params.productId || '').trim();
    if (!productId) {
      return res.status(400).json({ ok: false, error: 'معرّف المنتج مطلوب.' });
    }
    const data = await foxReloadFetch(`/products/${encodeURIComponent(productId)}`, 'GET');
    const rawProd = data?.product || data?.data || data;
    const normalizedArr = normalizeFoxProductsList({ products: [rawProd] });
    const product = normalizedArr[0] || rawProd;
    return res.json({ ok: true, product });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر جلب تفاصيل المنتج من FoxReload.' });
  }
});

app.post('/api/foxreload/order', async (req, res) => {
  try {
    const authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'يجب تسجيل الدخول لإتمام الشراء.' });
    }

    const productId = String(req.body?.productId || '').trim();
    const itemId = String(req.body?.itemId || '').trim();
    const playerId = String(req.body?.playerId || '').trim();
    const quotedPrice = Number(req.body?.quotedPrice);

    if (!productId || !itemId) {
      return res.status(400).json({ ok: false, error: 'بيانات الباقة غير مكتملة.' });
    }

    const prodData = await foxReloadFetch(`/products/${encodeURIComponent(productId)}`, 'GET');
    const rawProd = prodData?.product || prodData?.data || prodData;
    const normalizedProd = normalizeFoxProductsList({ products: [rawProd] })[0];
    const matchedItem = normalizedProd?.items?.find(i => String(i.id) === itemId);

    if (!matchedItem || !Number.isFinite(Number(matchedItem.price)) || Number(matchedItem.price) <= 0) {
      return res.status(400).json({ ok: false, error: 'الباقة المحددة غير متوفرة حالياً لدى المزوّد.' });
    }

    const storeCfg = await getStoreConfigFromFirestore();
    const marginPercent = Number(storeCfg?.numbersMarginPercent ?? 0);
    const liveSellPrice = applyNumberProfitMarginServer(Number(matchedItem.price), marginPercent);

    if (Number.isFinite(quotedPrice) && quotedPrice > 0 && Math.abs(liveSellPrice - quotedPrice) > 0.009) {
      return res.status(409).json({
        ok: false,
        priceChanged: true,
        latestSellPrice: liveSellPrice,
        error: 'تم تحديث السعر، يرجى إعادة المحاولة لتأكيد السعر.'
      });
    }

    const userDoc = await getFirestoreUserDoc(authUser.uid, authUser.idToken);
    const currentBal = Number(userDoc?.balance ?? 0);
    if (currentBal < liveSellPrice) {
      return res.status(400).json({ ok: false, error: 'رصيدك الحالي غير كافٍ لإتمام هذا الطلب.' });
    }

    const execResp = await foxReloadFetch('/orders', 'POST', {
      product_id: productId,
      item_id: itemId,
      player_id: playerId,
      account: playerId,
      reference: `haya_${authUser.uid}_${Date.now()}`
    });

    const newBalance = Number((currentBal - liveSellPrice).toFixed(2));
    await updateFirestoreUserBalance(authUser.uid, newBalance, authUser.idToken);

    const orderId = String(execResp?.order_id || execResp?.id || execResp?.data?.id || `fox_ord_${Date.now()}`);
    const deliveryData = String(execResp?.delivery || execResp?.pin || execResp?.code || execResp?.message || 'تم تنفيذ الطلب تلقائياً').trim();

    return res.json({
      ok: true,
      orderId,
      deliveryData,
      chargedPrice: liveSellPrice,
      newBalance
    });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر تنفيذ الطلب عبر FoxReload.' });
  }
});

// ==========================================
// 7. 5SIM Routes
// ==========================================
app.get('/5sim/balance', async (req, res) => {
  try {
    if (!isValidAdminRequest(req)) {
      return res.status(401).json({ ok: false, error: 'غير مصرح بالوصول.' });
    }
    const profile = await fivesimFetch('/user/profile');
    return res.json({
      ok: true,
      data: {
        balance: Number(profile?.balance ?? 0),
        frozen_balance: Number(profile?.frozen_balance ?? 0)
      }
    });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر جلب رصيد المزوّد.' });
  }
});

app.get('/api/5sim/prices', async (req, res) => {
  try {
    const product = String(req.query?.product || 'whatsapp').trim().toLowerCase();
    const raw = await fivesimFetch(`/guest/prices?product=${encodeURIComponent(product)}`);
    const productMap = raw?.[product] || {};
    const countries = [];

    for (const [countryKey, opsObj] of Object.entries(productMap)) {
      if (!opsObj || typeof opsObj !== 'object') continue;
      let minPrice = Infinity;
      let totalCount = 0;
      const cleanOps = {};

      for (const [opName, opInfo] of Object.entries(opsObj)) {
        const cost = Number(opInfo?.cost ?? opInfo?.price ?? 0);
        const count = Number(opInfo?.count ?? opInfo?.available ?? 0);
        if (Number.isFinite(cost) && cost > 0) {
          if (cost < minPrice) minPrice = cost;
        }
        if (Number.isFinite(count) && count > 0) {
          totalCount += count;
        }
        cleanOps[opName] = {
          cost: Number.isFinite(cost) ? cost : 0,
          count: Number.isFinite(count) ? count : 0
        };
      }

      if (Number.isFinite(minPrice) && minPrice > 0) {
        countries.push({
          country: String(countryKey).toLowerCase(),
          basePrice: minPrice,
          availableCount: totalCount,
          operators: cleanOps
        });
      }
    }

    countries.sort((a, b) => a.basePrice - b.basePrice);
    return res.json({ ok: true, product, countries });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر جلب أسعار الدول.' });
  }
});

app.post('/api/5sim/buy', async (req, res) => {
  try {
    const authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'يجب تسجيل الدخول لإتمام الشراء.' });
    }

    const product = String(req.body?.product || '').trim().toLowerCase();
    const country = String(req.body?.country || '').trim().toLowerCase();
    const operator = String(req.body?.operator || 'any').trim().toLowerCase() || 'any';
    const quotedPrice = Number(req.body?.quotedPrice);

    if (!product || !country) {
      return res.status(400).json({ ok: false, error: 'الخدمة والدولة مطلوبتان.' });
    }

    const pricesRaw = await fivesimFetch(`/guest/prices?product=${encodeURIComponent(product)}`);
    const countryOps = pricesRaw?.[product]?.[country];
    if (!countryOps || typeof countryOps !== 'object') {
      return res.status(404).json({ ok: false, noNumbersAvailable: true, error: 'أرقام غير متوفرة حالياً لهذه الدولة.' });
    }

    let chosenOp = operator !== 'any' ? operator : '';
    let baseCost = Infinity;
    let chosenCount = 0;

    for (const [opKey, info] of Object.entries(countryOps)) {
      const c = Number(info?.cost ?? 0);
      const q = Number(info?.count ?? 0);
      if (q > 0 && Number.isFinite(c) && c > 0) {
        if (!chosenOp || opKey === chosenOp) {
          if (c < baseCost) {
            baseCost = c;
            chosenOp = opKey;
            chosenCount = q;
          }
        }
      }
    }

    if (!chosenOp || !Number.isFinite(baseCost) || baseCost <= 0 || chosenCount <= 0) {
      return res.status(404).json({ ok: false, noNumbersAvailable: true, error: 'أرقام غير متوفرة حالياً لهذه الدولة.' });
    }

    const storeCfg = await getStoreConfigFromFirestore();
    const marginPercent = Number(storeCfg?.numbersMarginPercent ?? 0);
    const liveSellPrice = applyNumberProfitMarginServer(baseCost, marginPercent);

    if (Number.isFinite(quotedPrice) && quotedPrice > 0 && Math.abs(liveSellPrice - quotedPrice) > 0.009) {
      return res.status(409).json({
        ok: false,
        priceChanged: true,
        latestSellPrice: liveSellPrice,
        error: 'تم تحديث السعر، يرجى إعادة المحاولة لتأكيد السعر.'
      });
    }

    const userDoc = await getFirestoreUserDoc(authUser.uid, authUser.idToken);
    const currentBal = Number(userDoc?.balance ?? 0);
    if (currentBal < liveSellPrice) {
      return res.status(400).json({ ok: false, error: 'رصيدك الحالي غير كافٍ لإتمام هذا الطلب.' });
    }

    const orderData = await fivesimFetch(`/user/buy/activation/${encodeURIComponent(country)}/${encodeURIComponent(chosenOp)}/${encodeURIComponent(product)}`);
    const phone = String(orderData?.phone || '').trim();
    const activationId = String(orderData?.id || '').trim();

    if (!phone || !activationId) {
      return res.status(502).json({ ok: false, noNumbersAvailable: true, error: 'تعذر الحصول على رقم من المزوّد.' });
    }

    const newBalance = Number((currentBal - liveSellPrice).toFixed(2));
    await updateFirestoreUserBalance(authUser.uid, newBalance, authUser.idToken);

    const smsArr = Array.isArray(orderData?.sms) ? orderData.sms : [];
    const smsCode = smsArr.length > 0 ? String(smsArr[smsArr.length - 1]?.code || '').trim() : '';

    return res.json({
      ok: true,
      activationId,
      phone,
      smsCode,
      chargedPrice: liveSellPrice,
      newBalance
    });
  } catch (err) {
    const rawMsg = String(err?.rawText || err?.message || '');
    if (/no free phones|no numbers|not enough|out of stock/i.test(rawMsg)) {
      return res.status(404).json({ ok: false, noNumbersAvailable: true, error: 'أرقام غير متوفرة حالياً لهذه الدولة.' });
    }
    return res.status(502).json({ ok: false, error: rawMsg || 'تعذر حجز الرقم.' });
  }
});

app.get('/api/5sim/check/:id', async (req, res) => {
  try {
    const authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'غير مصرح.' });
    }
    const id = String(req.params.id || '').trim();
    if (!id) {
      return res.status(400).json({ ok: false, error: 'معرّف الطلب مطلوب.' });
    }
    const checkData = await fivesimFetch(`/user/check/${encodeURIComponent(id)}`);
    const smsArr = Array.isArray(checkData?.sms) ? checkData.sms : [];
    const code = smsArr.length > 0 ? String(smsArr[smsArr.length - 1]?.code || '').trim() : '';
    return res.json({
      ok: true,
      status: String(checkData?.status || ''),
      code,
      sms: smsArr
    });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر فحص حالة الرقم.' });
  }
});

app.post('/api/5sim/cancel/:id', async (req, res) => {
  try {
    const authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'غير مصرح.' });
    }
    const id = String(req.params.id || '').trim();
    if (!id) {
      return res.status(400).json({ ok: false, error: 'معرّف الطلب مطلوب.' });
    }

    const cancelData = await fivesimFetch(`/user/cancel/${encodeURIComponent(id)}`);
    const providerPrice = Number(cancelData?.price || 0);
    const storeCfg = await getStoreConfigFromFirestore();
    const marginPercent = Number(storeCfg?.numbersMarginPercent ?? 0);
    const refundUsd = providerPrice > 0 ? applyNumberProfitMarginServer(providerPrice, marginPercent) : 0;

    let updatedBalance = null;
    if (refundUsd > 0) {
      const userDoc = await getFirestoreUserDoc(authUser.uid, authUser.idToken);
      const currentBal = Number(userDoc?.balance ?? 0);
      updatedBalance = Number((currentBal + refundUsd).toFixed(2));
      await updateFirestoreUserBalance(authUser.uid, updatedBalance, authUser.idToken);
    }

    return res.json({
      ok: true,
      status: String(cancelData?.status || 'CANCELED'),
      refundedUsd: refundUsd,
      newBalance: updatedBalance
    });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err.message || 'تعذر إلغاء الرقم.' });
  }
});

// ==========================================
// 8. Automatic USDT (TRC20) Top-Up Verification
// ==========================================
app.post('/api/topup/usdt/verify', async (req, res) => {
  try {
    const authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'يجب تسجيل الدخول أولاً.' });
    }

    const txid = normalizeTxId(req.body?.txid);
    const amount = Number(req.body?.amount);

    if (!txid) {
      return res.status(400).json({ ok: false, error: 'معرّف المعاملة (TxID) غير صالح.' });
    }
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ ok: false, error: 'المبلغ المدخل غير صالح.' });
    }
    if (usedTxIds.has(txid)) {
      return res.status(409).json({ ok: false, error: 'تم استخدام رقم المعاملة (TxID) هذا مسبقاً.' });
    }

    const verification = await verifyTronUsdtTransaction(txid, amount);
    usedTxIds.add(txid);

    const creditAmount = Number(Math.max(amount, verification.actualUsd).toFixed(2));
    const userDoc = await getFirestoreUserDoc(authUser.uid, authUser.idToken);
    const prevBal = Number(userDoc?.balance ?? 0);
    const nextBal = Number((prevBal + creditAmount).toFixed(2));
    await updateFirestoreUserBalance(authUser.uid, nextBal, authUser.idToken);

    return res.json({
      ok: true,
      txid,
      creditedUsd: creditAmount,
      newBalance: nextBal
    });
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message || 'تعذر التحقق من معاملة USDT.' });
  }
});

app.listen(PORT, () => {
  console.log(`HAYA STORY API listening on port ${PORT}`);
});
