const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// ============================================================================
// Environment & Provider Configuration
// ============================================================================
const FIVE_SIM_API_KEY = process.env.FIVESIM_API_KEY || '';
const FOXRELOAD_BASE_URL = (process.env.FOXRELOAD_BASE_URL || 'https://foxreload.com/api').replace(/\/+$/, '');
const FOXRELOAD_API_KEY = process.env.FOXRELOAD_API_KEY || '';
const FOXRELOAD_SECRET_KEY = process.env.FOXRELOAD_SECRET_KEY || '';

const ADMIN_ALLOWED_EMAILS = String(process.env.ADMIN_EMAILS || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

const ADMIN_OTP_SECRET = process.env.ADMIN_OTP_SECRET || crypto.randomBytes(32).toString('hex');
const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 20 * 60 * 1000;

const otpStore = new Map();
const adminSessions = new Map();

// ============================================================================
// Localization & Enhanced Balance Helpers for FoxReload & Storefront
// ============================================================================
const FOX_REGION_MAP = [
  { re: /\b(global|worldwide|intl|international)\b/i, ar: 'عالمي' },
  { re: /\b(taiwan|tw)\b/i, ar: 'حساب تايواني' },
  { re: /\b(mena|middle east|arab)\b/i, ar: 'الشرق الأوسط' },
  { re: /\b(usa|us|america)\b/i, ar: 'أمريكي' },
  { re: /\b(saudi|ksa)\b/i, ar: 'سعودي' },
  { re: /\b(uae|emirates)\b/i, ar: 'إماراتي' },
  { re: /\b(egypt)\b/i, ar: 'مصري' },
  { re: /\b(turkey|tr)\b/i, ar: 'تركي' },
  { re: /\b(indonesia|id)\b/i, ar: 'إندونيسي' },
  { re: /\b(brazil|br)\b/i, ar: 'برازيلي' },
  { re: /\b(europe|eu)\b/i, ar: 'أوروبي' },
  { re: /\b(japan|jp)\b/i, ar: 'ياباني' },
  { re: /\b(korea|kr)\b/i, ar: 'كوري' },
  { re: /\b(malaysia|my)\b/i, ar: 'ماليزي' },
  { re: /\b(philippines|ph)\b/i, ar: 'فلبيني' },
  { re: /\b(vietnam|vn)\b/i, ar: 'فيتنامي' },
  { re: /\b(russia|ru)\b/i, ar: 'روسي' }
];

const FOX_BRAND_AR_MAP = [
  { re: /\bbigo\s*live\b/i, ar: 'بيجو لايف' },
  { re: /\broblox\b/i, ar: 'روبلوكس' },
  { re: /\bpubg\s*mobile\b|\bpubg\b/i, ar: 'ببجي موبايل' },
  { re: /\bfree\s*fire\b/i, ar: 'فري فاير' },
  { re: /\btiktok\b/i, ar: 'تيك توك' },
  { re: /\byalla\s*ludo\b/i, ar: 'يلا لودو' },
  { re: /\byalla\s*live\b/i, ar: 'يلا لايف' },
  { re: /\bmobile\s*legends\b|\bmlbb\b/i, ar: 'موبايل ليجند' },
  { re: /\bjawaker\b/i, ar: 'جواكر' },
  { re: /\bclash\s*of\s*clans\b/i, ar: 'كلاش أوف كلانس' },
  { re: /\bclash\s*royale\b/i, ar: 'كلاش رويال' },
  { re: /\bcall\s*of\s*duty\b|\bcod\b/i, ar: 'كول أوف ديوتي' },
  { re: /\bfc\s*mobile\b|\bfifa\b/i, ar: 'فيفا موبايل' },
  { re: /\bgoogle\s*play\b/i, ar: 'جوجل بلاي' },
  { re: /\bitunes\b|\bapple\s*gift\b|\bapple\b/i, ar: 'آيتونز وأبل' },
  { re: /\bplaystation\b|\bpsn\b/i, ar: 'بلايستيشن' },
  { re: /\bxbox\b/i, ar: 'إكسبوكس' },
  { re: /\bsteam\b/i, ar: 'ستيم' },
  { re: /\brazer\s*gold\b|\brazer\b/i, ar: 'ريزر جولد' },
  { re: /\bamazon\b/i, ar: 'أمازون' },
  { re: /\bnetflix\b/i, ar: 'نتفليكس' },
  { re: /\bshahid\b/i, ar: 'شاهد' },
  { re: /\bspotify\b/i, ar: 'سبوتيفاي' },
  { re: /\bcanva\b/i, ar: 'كانفا' },
  { re: /\bchatgpt\b|\bopenai\b/i, ar: 'شات جي بي تي' },
  { re: /\binstagram\b/i, ar: 'إنستغرام' },
  { re: /\byoutube\b/i, ar: 'يوتيوب' },
  { re: /\btelegram\b/i, ar: 'تيليجرام' },
  { re: /\bfacebook\b/i, ar: 'فيسبوك' },
  { re: /\bsnapchat\b/i, ar: 'سناب شات' },
  { re: /\btango\b/i, ar: 'تانجو' },
  { re: /\bpoppo\b/i, ar: 'بوبو لايف' },
  { re: /\blikee\b/i, ar: 'لايكي' }
];

function extractRegionAr(text) {
  const s = String(text || '');
  for (const r of FOX_REGION_MAP) {
    if (r.re.test(s)) return r.ar;
  }
  const parenMatch = s.match(/\(([^)]+)\)/);
  if (parenMatch && parenMatch[1]) {
    const inside = parenMatch[1].trim();
    for (const r of FOX_REGION_MAP) {
      if (r.re.test(inside)) return r.ar;
    }
    return inside;
  }
  return '';
}

function localizeFoxTitleAr(rawTitle, productTitle = '') {
  const clean = String(rawTitle || '').trim();
  if (!clean) return '';

  const regionAr = extractRegionAr(clean) || extractRegionAr(productTitle);
  const qtyMatch = clean.match(/(\d[\d,.]*)\s*(diamonds?|robux|uc|coins?|gems?|tokens?|followers?|views?|likes?|months?|days?|points?)/i);

  let brandAr = '';
  const combinedForBrand = `${clean} ${productTitle}`;
  for (const b of FOX_BRAND_AR_MAP) {
    if (b.re.test(combinedForBrand)) {
      brandAr = b.ar;
      break;
    }
  }

  if (brandAr && qtyMatch) {
    const numVal = Number(String(qtyMatch[1]).replace(/,/g, ''));
    const qtyFormatted = Number.isFinite(numVal) ? numVal.toLocaleString('en-US') : qtyMatch[1];
    const unitRaw = String(qtyMatch[2] || '').toLowerCase();
    let unitAr = 'وحدة';
    if (unitRaw.startsWith('diamond')) unitAr = 'ألماسة';
    else if (unitRaw.startsWith('robux')) unitAr = 'روبوكس';
    else if (unitRaw === 'uc') unitAr = 'شدة (UC)';
    else if (unitRaw.startsWith('coin')) unitAr = 'عملة';
    else if (unitRaw.startsWith('gem')) unitAr = 'جوهرة';
    else if (unitRaw.startsWith('token')) unitAr = 'توكن';
    else if (unitRaw.startsWith('follower')) unitAr = 'متابع';
    else if (unitRaw.startsWith('view')) unitAr = 'مشاهدة';
    else if (unitRaw.startsWith('like')) unitAr = 'إعجاب';
    else if (unitRaw.startsWith('month')) unitAr = 'شهر';
    else if (unitRaw.startsWith('day')) unitAr = 'يوم';
    else if (unitRaw.startsWith('point')) unitAr = 'نقطة';

    const prefix = unitAr === 'روبوكس' ? 'شحن ' : (unitAr === 'ألماسة' ? 'ألماس ' : '');
    const baseLabel = `${prefix}${brandAr} — ${qtyFormatted} ${unitAr}`.trim();
    return regionAr ? `${baseLabel} (${regionAr})` : baseLabel;
  }

  const remainder = clean
    .replace(/\([^)]*\)/g, ' ')
    .replace(/\b(global|worldwide|intl|international|taiwan|tw|mena|usa|us|saudi|ksa|uae|egypt|turkey|tr|indonesia|id|brazil|br|europe|eu|japan|jp|korea|kr|malaysia|my|philippines|ph|vietnam|vn|russia|ru|top\s*up|topup|direct|recharge|gift\s*card|voucher|code|account)\b/gi, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();

  if (brandAr) {
    const restClean = remainder
      .replace(new RegExp(brandAr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), '')
      .replace(/^[\s\-—:|]+|[\s\-—:|]+$/g, '')
      .trim();
    const baseLabel = restClean ? `${brandAr} — ${restClean}` : brandAr;
    return regionAr && !baseLabel.includes(regionAr) ? `${baseLabel} (${regionAr})` : baseLabel;
  }

  return regionAr && !remainder.includes(regionAr) ? `${remainder || clean} (${regionAr})` : (remainder || clean);
}

// ============================================================================
// Mailer Setup
// ============================================================================
function createMailer() {
  if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    return nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: String(process.env.SMTP_SECURE || 'false') === 'true',
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
      }
    });
  }
  if (process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
    return nodemailer.createTransport({
      service: 'gmail',
      auth: {
        user: process.env.GMAIL_USER,
        pass: process.env.GMAIL_APP_PASSWORD
      }
    });
  }
  return null;
}

const mailer = createMailer();

function signOtpCode(email, code, expiresAt) {
  return crypto
    .createHmac('sha256', ADMIN_OTP_SECRET)
    .update(`${email}:${code}:${expiresAt}`)
    .digest('hex');
}

function createAdminSession(email) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  adminSessions.set(token, { email, expiresAt });
  return { token, expiresAt };
}

function isValidAdminToken(token) {
  if (!token) return false;
  const sess = adminSessions.get(String(token));
  if (!sess) return false;
  if (Date.now() > sess.expiresAt) {
    adminSessions.delete(String(token));
    return false;
  }
  return true;
}

function requireAdminAuth(req, res, next) {
  const token = req.headers['x-admin-token'] || req.query.adminToken;
  if (!isValidAdminToken(token)) {
    return res.status(401).json({ ok: false, error: 'غير مصرح. يرجى تسجيل الدخول للوحة التحكم أولاً.' });
  }
  next();
}

// ============================================================================
// FoxReload Client Helpers
// ============================================================================
function buildFoxHeaders(extra = {}) {
  const headers = {
    'Accept': 'application/json',
    'Content-Type': 'application/json',
    ...extra
  };
  if (FOXRELOAD_API_KEY) {
    headers['Authorization'] = `Bearer ${FOXRELOAD_API_KEY}`;
    headers['X-API-Key'] = FOXRELOAD_API_KEY;
    headers['api-key'] = FOXRELOAD_API_KEY;
  }
  if (FOXRELOAD_SECRET_KEY) {
    headers['X-Secret-Key'] = FOXRELOAD_SECRET_KEY;
  }
  return headers;
}

async function callFoxEndpoint(pathOrList, method = 'GET', bodyObj = null) {
  const paths = Array.isArray(pathOrList) ? pathOrList : [pathOrList];
  let lastErr = null;

  for (const p of paths) {
    const cleanPath = p.startsWith('/') ? p : `/${p}`;
    const url = `${FOXRELOAD_BASE_URL}${cleanPath}`;
    try {
      const opts = { method, headers: buildFoxHeaders() };
      if (bodyObj && method !== 'GET') opts.body = JSON.stringify(bodyObj);
      const resp = await fetch(url, opts);
      const text = await resp.text();
      let json = null;
      try { json = JSON.parse(text); } catch (_) { json = { raw: text }; }

      if (resp.ok) {
        return { ok: true, status: resp.status, data: json, url };
      }
      lastErr = new Error(json?.error || json?.message || `FoxReload HTTP ${resp.status}`);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error('تعذر الاتصال بمزوّد FoxReload');
}

function normalizeFoxProductItem(raw, fallbackCategory = '') {
  const id = String(raw?.id ?? raw?.product_id ?? raw?.code ?? raw?.slug ?? '').trim();
  const title = String(raw?.title ?? raw?.name ?? raw?.product_name ?? '').trim();
  const category = String(raw?.category ?? raw?.type ?? fallbackCategory ?? '').trim();
  const image = String(raw?.image ?? raw?.icon ?? raw?.logo ?? raw?.thumbnail ?? '').trim();

  const rawPackages = Array.isArray(raw?.items)
    ? raw.items
    : (Array.isArray(raw?.packages) ? raw.packages : (Array.isArray(raw?.variants) ? raw.variants : []));

  const items = rawPackages.map((pkg, idx) => {
    const pkgId = String(pkg?.id ?? pkg?.item_id ?? pkg?.variant_id ?? pkg?.code ?? `${id}_${idx}`).trim();
    const pkgTitle = String(pkg?.title ?? pkg?.name ?? pkg?.label ?? `${title} - باقة ${idx + 1}`).trim();
    const basePrice = Number(pkg?.price ?? pkg?.cost ?? pkg?.amount ?? pkg?.rate ?? raw?.price ?? 0);
    return {
      id: pkgId,
      title: localizeFoxTitleAr(pkgTitle, title),
      rawTitle: pkgTitle,
      basePrice: Number.isFinite(basePrice) ? basePrice : 0,
      requiresPlayerId: Boolean(pkg?.requires_player_id ?? pkg?.need_id ?? raw?.requires_player_id ?? raw?.need_id ?? true),
      inputLabel: String(pkg?.input_label ?? raw?.input_label ?? 'معرّف اللاعب / الحساب (ID):')
    };
  });

  if (!items.length && title) {
    const singlePrice = Number(raw?.price ?? raw?.cost ?? raw?.amount ?? 0);
    items.push({
      id: id || title,
      title: localizeFoxTitleAr(title, title),
      rawTitle: title,
      basePrice: Number.isFinite(singlePrice) ? singlePrice : 0,
      requiresPlayerId: Boolean(raw?.requires_player_id ?? raw?.need_id ?? true),
      inputLabel: String(raw?.input_label ?? 'معرّف اللاعب / الحساب (ID):')
    });
  }

  return {
    id: id || title,
    title: localizeFoxTitleAr(title || id, title || id),
    rawTitle: title || id,
    category,
    image,
    requiresPlayerId: Boolean(raw?.requires_player_id ?? raw?.need_id ?? true),
    inputLabel: String(raw?.input_label ?? 'معرّف اللاعب / الحساب (ID):'),
    items
  };
}

// ============================================================================
// Admin OTP & Session Routes
// ============================================================================
app.post('/admin/request-otp', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ ok: false, error: 'البريد الإلكتروني مطلوب.' });
    if (ADMIN_ALLOWED_EMAILS.length > 0 && !ADMIN_ALLOWED_EMAILS.includes(email)) {
      return res.status(403).json({ ok: false, error: 'هذا البريد غير مصرّح له بدخول لوحة التحكم.' });
    }

    const code = String(crypto.randomInt(100000, 999999));
    const expiresAt = Date.now() + OTP_TTL_MS;
    const signature = signOtpCode(email, code, expiresAt);
    otpStore.set(email, { code, expiresAt, signature, attempts: 0 });

    if (mailer) {
      await mailer.sendMail({
        from: process.env.SMTP_FROM || process.env.SMTP_USER || process.env.GMAIL_USER,
        to: email,
        subject: 'رمز التحقق للدخول إلى لوحة تحكم HAYA STORY',
        text: `رمز التحقق الخاص بك هو: ${code}\nصالح لمدة 10 دقائق.`
      });
    } else {
      console.log(`[DEV OTP] Admin OTP for ${email}: ${code}`);
    }

    return res.json({ ok: true, message: 'تم إرسال رمز التحقق.' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر إرسال رمز التحقق.' });
  }
});

app.post('/admin/verify-otp', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').trim();
  const entry = otpStore.get(email);

  if (!entry) return res.status(400).json({ ok: false, error: 'لم يتم طلب رمز تحقق لهذا البريد.' });
  if (Date.now() > entry.expiresAt) {
    otpStore.delete(email);
    return res.status(400).json({ ok: false, error: 'انتهت صلاحية رمز التحقق.' });
  }
  if (entry.attempts >= 5) {
    otpStore.delete(email);
    return res.status(429).json({ ok: false, error: 'تم تجاوز الحد المسموح للمحاولات.' });
  }

  entry.attempts += 1;
  const expectedSig = signOtpCode(email, entry.code, entry.expiresAt);
  if (code !== entry.code || entry.signature !== expectedSig) {
    return res.status(400).json({ ok: false, error: 'رمز التحقق غير صحيح.' });
  }

  otpStore.delete(email);
  const session = createAdminSession(email);
  return res.json({ ok: true, token: session.token, expiresAt: session.expiresAt });
});

// ============================================================================
// 5sim Balance Route
// ============================================================================
app.get('/5sim/balance', requireAdminAuth, async (req, res) => {
  try {
    if (!FIVE_SIM_API_KEY) {
      return res.status(500).json({ ok: false, error: 'مفتاح 5sim غير مضبوط في السيرفر.' });
    }
    const resp = await fetch('https://5sim.net/v1/user/profile', {
      headers: {
        'Authorization': `Bearer ${FIVE_SIM_API_KEY}`,
        'Accept': 'application/json'
      }
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return res.status(resp.status).json({ ok: false, error: data?.message || 'تعذر جلب رصيد 5sim.' });
    }
    return res.json({ ok: true, data });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'خطأ في الاتصال بـ 5sim.' });
  }
});

// ============================================================================
// FoxReload Integration Routes
// ============================================================================
app.get('/api/foxreload/balance', requireAdminAuth, async (req, res) => {
  try {
    const result = await callFoxEndpoint(['/balance', '/user/balance', '/profile', '/account'], 'GET');
    const root = result.data?.data || result.data || {};
    const rawBal = root.balance ?? root.usd_balance ?? root.amount ?? root.credit ?? null;
    const balance = rawBal !== null && rawBal !== undefined && Number.isFinite(Number(rawBal))
      ? Number(Number(rawBal).toFixed(2))
      : null;
    const currency = String(root.currency || root.curr || 'USD').toUpperCase();

    return res.json({
      ok: true,
      connected: true,
      statusText: balance !== null ? `متصل - تم الاتصال بحساب FoxReload | الرصيد: ${balance.toFixed(2)}$` : 'متصل - تم الاتصال بحساب FoxReload',
      balance,
      formattedBalance: balance !== null ? `${balance.toFixed(2)}$` : null,
      currency,
      data: result.data
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر جلب رصيد FoxReload.' });
  }
});

app.get('/api/foxreload/catalog', async (req, res) => {
  try {
    const result = await callFoxEndpoint(['/products', '/catalog', '/services', '/games'], 'GET');
    const rawList = Array.isArray(result.data)
      ? result.data
      : (Array.isArray(result.data?.data) ? result.data.data : (Array.isArray(result.data?.products) ? result.data.products : []));

    const products = rawList
      .map((item) => normalizeFoxProductItem(item))
      .filter((p) => p.title || p.id);

    return res.json({ ok: true, products });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر جلب منتجات FoxReload.' });
  }
});

app.get('/api/foxreload/product/:productId/items', async (req, res) => {
  const { productId } = req.params;
  try {
    const result = await callFoxEndpoint([
      `/products/${encodeURIComponent(productId)}/items`,
      `/products/${encodeURIComponent(productId)}`,
      `/product/${encodeURIComponent(productId)}`
    ], 'GET');

    const container = result.data?.data || result.data || {};
    const rawItems = Array.isArray(container)
      ? container
      : (Array.isArray(container.items) ? container.items : (Array.isArray(container.packages) ? container.packages : []));

    const normalized = normalizeFoxProductItem({
      id: productId,
      title: container.title || container.name || '',
      items: rawItems
    });

    return res.json({ ok: true, items: normalized.items });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر جلب باقات المنتج من FoxReload.' });
  }
});

app.post('/api/foxreload/order', async (req, res) => {
  try {
    const { productId, itemId, playerId, expectedPrice } = req.body || {};
    if (!productId || !itemId) {
      return res.status(400).json({ ok: false, error: 'معرّف المنتج والباقة مطلوبان.' });
    }

    const result = await callFoxEndpoint(['/orders', '/order', '/topup', '/purchase'], 'POST', {
      product_id: productId,
      item_id: itemId,
      player_id: playerId || '',
      account_id: playerId || ''
    });

    const data = result.data?.data || result.data || {};
    const providerOrderId = String(data.order_id ?? data.id ?? data.trx_id ?? '').trim();
    const deliveryInfo = String(data.serial ?? data.code ?? data.pin ?? data.message ?? 'تم التنفيذ تلقائياً').trim();

    return res.json({
      ok: true,
      providerOrderId,
      deliveryInfo,
      expectedPrice: Number(expectedPrice || 0),
      data: result.data
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'تعذر تنفيذ الطلب عبر FoxReload.' });
  }
});

app.listen(PORT, () => {
  console.log(`HAYA STORY API server running on port ${PORT}`);
});
