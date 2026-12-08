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

// FoxReload API Configuration (exact working setup from server_6.js)
const FOXRELOAD_API_KEY = String(
  process.env.RELOADFOX_API_KEY ||
  process.env.FOXRELOAD_API_KEY ||
  ''
).trim();
const FOXRELOAD_BASE_URL = 'https://public-api.foxreload.com/api';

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
// 2. In-Memory Stores (OTP, Locks & Cache)
// ==========================================
const otpStore = new Map(); // email -> { codeHash, expiresAt, attempts }
const usedTxIds = new Set(); // txid -> true
const userLocks = new Set(); // uid -> true

let foxCatalogCache = {
  data: null,
  expiresAt: 0
};
const FOX_CATALOG_TTL_MS = 10 * 60 * 1000;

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
  const token = String(
    req.headers['x-admin-token'] ||
    req.headers['authorization']?.replace(/^Bearer\s+/i, '') ||
    ''
  ).trim();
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
// 4. FoxReload Helper Functions (Exact Working Logic from server_6.js)
// ==========================================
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
  const res = await fetch(`${FOXRELOAD_BASE_URL}${cleanPath}`, {
    method: options.method || 'GET',
    headers: buildFoxReloadHeaders(options.headers || {}),
    body: options.body ? JSON.stringify(options.body) : undefined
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

function isTestFoxEntry(name, id = '', category = '') {
  const hay = `${name} ${id} ${category}`.toLowerCase();
  return /\btest\s*orders?\b|\btest\b|اختبار|تجريب/.test(hay);
}

function normalizeFoxProductItem(raw, fallbackCategory = '') {
  if (!raw || typeof raw !== 'object') return null;
  const id = String(raw.id || raw.product_id || raw.productId || raw.slug || '').trim();
  const title = String(raw.name || raw.title || raw.product_name || raw.productName || raw.label || '').trim();
  if (!id && !title) return null;

  const categoryName = String(
    raw.category?.name || raw.categoryName || raw.category_name || raw.category || fallbackCategory || ''
  ).trim();

  if (isTestFoxEntry(title, id, categoryName)) return null;

  const imageUrl = String(
    raw.image || raw.imageUrl || raw.image_url || raw.icon || raw.logo || raw.thumbnail || ''
  ).trim();

  const subItemsRaw = Array.isArray(raw.items) ? raw.items : (Array.isArray(raw.packages) ? raw.packages : (Array.isArray(raw.denominations) ? raw.denominations : []));
  const packages = [];

  if (subItemsRaw.length > 0) {
    for (const sub of subItemsRaw) {
      if (!sub || typeof sub !== 'object') continue;
      const pkgId = String(sub.id || sub.itemId || sub.item_id || sub.product_id || id).trim();
      const pkgTitle = String(sub.name || sub.title || sub.label || title).trim();
      if (isTestFoxEntry(pkgTitle, pkgId, categoryName)) continue;
      const costVal = Number(sub.price ?? sub.cost ?? sub.amount ?? sub.unitPrice ?? sub.unit_price ?? sub.salePrice ?? 0);
      if (pkgTitle && Number.isFinite(costVal) && costVal > 0) {
        packages.push({
          id: pkgId,
          itemId: pkgId,
          name: pkgTitle,
          title: pkgTitle,
          price: Number(costVal.toFixed(4)),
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
        id: id || title,
        itemId: id || title,
        name: title,
        title: title,
        price: Number(singleCost.toFixed(4)),
        basePrice: Number(singleCost.toFixed(4)),
        requiresPlayerId: Boolean(raw.requiresPlayerId || raw.needId || raw.fields?.length),
        inputLabel: String(raw.inputLabel || '')
      });
    }
  }

  return {
    id: id || title,
    name: title || id,
    title: title || id,
    category: categoryName,
    image: imageUrl,
    imageUrl,
    items: packages,
    packages
  };
}

async function fetchFullFoxReloadCatalog(forceRefresh = false) {
  if (!forceRefresh && foxCatalogCache.data && foxCatalogCache.expiresAt > Date.now()) {
    return foxCatalogCache.data;
  }

  const allProductsMap = new Map();
  const categoriesList = [];

  // 1. Fetch categories and any category products
  const catData = await callFoxReloadApi('/categories/?limit=100').catch(() => null);
  const rawCats = catData ? extractFoxArray(catData) : [];
  for (const c of rawCats) {
    if (!c || typeof c !== 'object') continue;
    const cId = String(c.id || c.slug || '').trim();
    const cName = String(c.name || c.title || '').trim();
    if (isTestFoxEntry(cName, cId)) continue;
    if (cName) categoriesList.push({ id: cId, name: cName });

    // If category embeds products directly
    const embedded = extractFoxArray(c);
    for (const p of embedded) {
      const norm = normalizeFoxProductItem(p, cName);
      if (norm && !allProductsMap.has(norm.id)) {
        allProductsMap.set(norm.id, norm);
      }
    }

    // Also try fetching products by category id if supported
    if (cId) {
      const catProds = await callFoxReloadApi(`/categories/${encodeURIComponent(cId)}/products?limit=100`).catch(() => null);
      if (catProds) {
        const cRows = extractFoxArray(catProds);
        for (const p of cRows) {
          const norm = normalizeFoxProductItem(p, cName);
          if (norm && !allProductsMap.has(norm.id)) {
            allProductsMap.set(norm.id, norm);
          }
        }
      }
    }
  }

  // 2. Fetch paginated products list if supported (up to 10 pages)
  for (let page = 1; page <= 10; page++) {
    const prodPage = await callFoxReloadApi(`/products/?limit=100&page=${page}`).catch(() => null);
    if (!prodPage) break;
    const rows = extractFoxArray(prodPage);
    if (!rows.length) break;
    let addedInPage = 0;
    for (const p of rows) {
      const norm = normalizeFoxProductItem(p);
      if (norm && !allProductsMap.has(norm.id)) {
        allProductsMap.set(norm.id, norm);
        addedInPage += 1;
      }
    }
    if (addedInPage === 0 || rows.length < 100) break;
  }

  // 3. Broad keyword sweep to ensure every popular & high-demand game/card/live-app/social/subscription is captured
  const sweepTerms = [
    'pubg', 'free fire', 'roblox', 'mobile legends', 'mlbb', 'fifa', 'fc mobile', 'call of duty', 'cod',
    'jawaker', 'clash', 'lords', 'valorant', 'genshin', 'fortnite', 'minecraft', 'brawl stars', 'efootball',
    'steam', 'playstation', 'psn', 'xbox', 'nintendo', 'roblox card',
    'google play', 'itunes', 'apple', 'razer', 'amazon', 'mastercard', 'visa', 'noon', 'shein', 'talabat',
    'netflix', 'shahid', 'spotify', 'youtube', 'chatgpt', 'canva', 'osn', 'disney', 'iptv', 'anghami',
    'tiktok', 'bigo', 'yalla', 'ludo', 'likee', 'tango', 'poppo', 'soulchill', 'azar', 'hago', 'imo',
    'instagram', 'telegram', 'facebook', 'snapchat', 'twitter', 'discord', 'followers', 'views', 'likes'
  ];

  for (const term of sweepTerms) {
    const sData = await callFoxReloadApi(`/products/search?query=${encodeURIComponent(term)}&limit=50`).catch(() => null);
    if (!sData) continue;
    const rows = extractFoxArray(sData);
    for (const p of rows) {
      const norm = normalizeFoxProductItem(p);
      if (norm && !allProductsMap.has(norm.id)) {
        allProductsMap.set(norm.id, norm);
      }
    }
  }

  // Enrich products missing package prices via /products/:id (up to 60 items)
  const enrichTargets = [...allProductsMap.values()].filter(p => p.packages.length === 0).slice(0, 60);
  await Promise.all(enrichTargets.map(async (prod) => {
    try {
      const detail = await callFoxReloadApi(`/products/${encodeURIComponent(prod.id)}`);
      const detailObj = detail?.data || detail;
      const enriched = normalizeFoxProductItem(detailObj, prod.category);
      if (enriched && enriched.packages.length > 0) {
        allProductsMap.set(prod.id, {
          ...prod,
          image: prod.image || enriched.image,
          imageUrl: prod.imageUrl || enriched.imageUrl,
          items: enriched.items,
          packages: enriched.packages
        });
      }
    } catch (_) {}
  }));

  const products = [...allProductsMap.values()].filter(p => p.packages.length > 0);
  const resultPayload = {
    categories: categoriesList,
    products,
    fetchedAt: new Date().toISOString()
  };

  if (products.length > 0) {
    foxCatalogCache = {
      data: resultPayload,
      expiresAt: Date.now() + FOX_CATALOG_TTL_MS
    };
  }

  return resultPayload;
}

// ==========================================
// 5. General & Admin Auth Routes
// ==========================================
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'haya-story-api', status: 'running' });
});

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
// 6. FoxReload API Routes (Restored Working Routes + Frontend Compatibility)
// ==========================================
app.get('/api/foxreload/balance', async (req, res) => {
  try {
    const data = await callFoxReloadApi('/access/me/balances/');
    const root = data?.data || data || {};
    let balance = null;
    let currency = 'USD';

    if (Array.isArray(root) && root.length > 0) {
      const usdRow = root.find(b => String(b.currency || b.code || '').toUpperCase() === 'USD') || root[0];
      balance = Number(usdRow?.balance ?? usdRow?.available ?? usdRow?.amount ?? 0);
      currency = String(usdRow?.currency || usdRow?.code || 'USD').toUpperCase();
    } else if (typeof root === 'object') {
      const rawBal = root.balance ?? root.usd_balance ?? root.available ?? root.amount ?? root.wallet?.balance;
      if (rawBal !== undefined && rawBal !== null) {
        balance = Number(rawBal);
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

app.get('/api/foxreload/catalog', async (req, res) => {
  try {
    const force = req.query?.refresh === '1' || req.query?.refresh === 'true' || req.query?.popular === '1';
    const catalogData = await fetchFullFoxReloadCatalog(force);
    const allProducts = catalogData.products || [];

    const hasPaginationParams = req.query?.page !== undefined || req.query?.limit !== undefined;
    if (hasPaginationParams) {
      const page = Math.max(1, Number(req.query?.page || 1) || 1);
      const limit = Math.min(200, Math.max(1, Number(req.query?.limit || 40) || 40));
      const total = allProducts.length;
      const totalPages = Math.max(1, Math.ceil(total / limit));
      const startIdx = (page - 1) * limit;
      const chunk = allProducts.slice(startIdx, startIdx + limit);
      return res.json({
        ok: true,
        count: chunk.length,
        total,
        page,
        limit,
        totalPages,
        hasMore: page < totalPages,
        categories: catalogData.categories,
        products: chunk,
        fetchedAt: catalogData.fetchedAt
      });
    }

    return res.json({
      ok: true,
      count: allProducts.length,
      total: allProducts.length,
      categories: catalogData.categories,
      products: allProducts,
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
    const q = String(req.query?.query || req.query?.q || '').trim();
    const limitVal = Math.min(50, Math.max(1, Number(req.query?.limit || 20) || 20));
    if (q.length < 2) {
      return res.status(400).json({ ok: false, error: 'أدخل حرفين على الأقل للبحث في منتجات FoxReload.' });
    }
    const data = await callFoxReloadApi(`/products/search?query=${encodeURIComponent(q)}&limit=${limitVal}`);
    return res.json({ ok: true, data });
  } catch (err) {
    console.error('Error in /api/foxreload/search:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
});

async function handleFoxProductDetails(req, res) {
  try {
    const productId = String(req.params.productId || '').trim();
    if (!productId || productId.length > 100) {
      return res.status(400).json({ ok: false, error: 'معرّف المنتج غير صالح.' });
    }
    const data = await callFoxReloadApi(`/products/${encodeURIComponent(productId)}`);
    const rawProd = data?.product || data?.data || data;
    const normalized = normalizeFoxProductItem(rawProd);
    return res.json({ ok: true, product: normalized || rawProd, data });
  } catch (err) {
    console.error('Error in /api/foxreload/products/:productId:', err);
    return res.status(err.statusCode || 500).json({ ok: false, error: err.message });
  }
}

app.get('/api/foxreload/products/:productId', handleFoxProductDetails);
app.get('/api/foxreload/product/:productId', handleFoxProductDetails);

app.post('/api/foxreload/order', async (req, res) => {
  let authUser = null;
  try {
    authUser = await verifyFirebaseUserFromRequest(req);
    if (!authUser) {
      return res.status(401).json({ ok: false, error: 'يجب تسجيل الدخول لإتمام الشراء.' });
    }
    if (userLocks.has(authUser.uid)) {
      return res.status(409).json({ ok: false, error: 'يوجد طلب قيد التنفيذ لحسابك حالياً.' });
    }
    userLocks.add(authUser.uid);

    const productId = String(req.body?.productId || '').trim();
    const itemId = String(req.body?.itemId || productId || '').trim();
    const quantity = Math.max(1, Math.min(50, parseInt(req.body?.quantity || 1, 10) || 1));
    const quotedSellPrice = Number(req.body?.quotedPrice ?? req.body?.finalPrice ?? req.body?.expectedPrice ?? 0);
    const playerId = String(req.body?.playerId || req.body?.account || '').trim();

    const storeCfg = await getStoreConfigFromFirestore();
    const marginPercent = Math.max(0, Math.min(500, Number(req.body?.marginPercent ?? storeCfg?.numbersMarginPercent ?? 0) || 0));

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
          latestSellPrice: liveTotalSell,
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

    const userDoc = await getFirestoreUserDoc(authUser.uid, authUser.idToken);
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
    await updateFirestoreUserBalance(authUser.uid, newBalance, authUser.idToken);

    const orderDetails = orderId
      ? await callFoxReloadApi(`/orders/${encodeURIComponent(orderId)}/`).catch(() => payResult)
      : payResult;

    const finalObj = orderDetails?.data || orderDetails || payResult?.data || payResult || {};
    const deliveryData = String(
      finalObj?.delivery || finalObj?.pin || finalObj?.code || finalObj?.voucher || finalObj?.message || 'تم تنفيذ الطلب تلقائياً'
    ).trim();

    return res.json({
      ok: true,
      orderId,
      deliveryData,
      chargedAmount: finalSellPrice,
      chargedPrice: finalSellPrice,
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

// ==========================================
// 7. 5SIM Routes (Untouched from server_5.js)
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
// 8. Automatic USDT (TRC20) Top-Up Verification (Untouched from server_5.js)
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
