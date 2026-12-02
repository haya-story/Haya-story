const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();

// ترويسات أمان أساسية وتحديد حجم الطلبات
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(cors());
app.use(express.json({ limit: '1mb' }));

const EXCLUSIVE_ADMIN_EMAIL = 'easyxx1111999@gmail.com';
const SESSION_TTL_MS = 4 * 60 * 60 * 1000; // 4 ساعات
const OTP_TTL_MS = 10 * 60 * 1000; // 10 دقائق
const MAX_OTP_ATTEMPTS = 5;

const otpStore = new Map();
const adminSessions = new Map();
const rateLimitStore = new Map();

function getClientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || req.ip || 'unknown';
}

function checkRateLimit(key, maxRequests, windowMs) {
  const now = Date.now();
  const entry = rateLimitStore.get(key);
  if (!entry || now > entry.resetAt) {
    rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxRequests) {
    return false;
  }
  entry.count += 1;
  return true;
}

function cleanupExpired() {
  const now = Date.now();
  for (const [k, v] of otpStore.entries()) {
    if (now > v.expires) otpStore.delete(k);
  }
  for (const [k, v] of adminSessions.entries()) {
    if (now > v.expiresAt) adminSessions.delete(k);
  }
  for (const [k, v] of rateLimitStore.entries()) {
    if (now > v.resetAt) rateLimitStore.delete(k);
  }
}
setInterval(cleanupExpired, 5 * 60 * 1000);

function isValidAdminSession(req) {
  const authHeader = String(req.headers['authorization'] || '').trim();
  if (!authHeader.startsWith('Bearer ')) {
    return false;
  }
  const token = String(req.headers['x-admin-session'] || '').trim();
  if (!token || token.length < 32) return false;

  const session = adminSessions.get(token);
  if (!session) return false;
  if (Date.now() > session.expiresAt) {
    adminSessions.delete(token);
    return false;
  }
  return session.email === EXCLUSIVE_ADMIN_EMAIL;
}

async function sendOtpEmail(targetEmail, code) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: 'Haya Story <onboarding@resend.dev>',
      to: [targetEmail],
      subject: 'رمز التحقق الخاص بمتجر HAYA STORY',
      html: `<div dir="rtl" style="font-family: Arial, sans-serif; padding: 20px;">
              <h2>مرحباً بك في متجر HAYA STORY</h2>
              <p>رمز التحقق للدخول إلى لوحة الإدارة هو:</p>
              <h1 style="color: #2563eb; letter-spacing: 5px;">${code}</h1>
              <p>هذا الرمز صالح لمدة 10 دقائق.</p>
             </div>`
    })
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || 'فشل إرسال البريد من Resend');
  }
  return data;
}

app.post('/admin/request-otp', async (req, res) => {
  try {
    const ip = getClientIp(req);
    if (!checkRateLimit(`otp-req:${ip}`, 6, 15 * 60 * 1000)) {
      return res.status(429).json({ message: 'تم تجاوز الحد المسموح لطلبات رمز التحقق، حاول لاحقاً.' });
    }

    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email || email !== EXCLUSIVE_ADMIN_EMAIL) {
      return res.status(403).json({ message: 'هذا البريد غير مخوّل للدخول إلى لوحة التحكم.' });
    }
    if (!process.env.RESEND_API_KEY) {
      return res.status(500).json({ message: 'مفتاح RESEND_API_KEY غير مضبوط في إعدادات الخادم.' });
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    otpStore.set(email, {
      code,
      attempts: 0,
      expires: Date.now() + OTP_TTL_MS
    });

    await sendOtpEmail(email, code);
    return res.json({ message: 'تم إرسال رمز التحقق إلى بريدك الإلكتروني.' });
  } catch (err) {
    return res.status(400).json({ message: err.message || 'فشل تنفيذ الطلب من الخادم.' });
  }
});

app.post('/admin/verify-otp', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`otp-ver:${ip}`, 10, 15 * 60 * 1000)) {
    return res.status(429).json({ message: 'محاولات كثيرة، يرجى الانتظار قليلاً.' });
  }

  const email = String(req.body?.email || '').trim().toLowerCase();
  const otp = String(req.body?.otp || '').trim();

  if (!email || email !== EXCLUSIVE_ADMIN_EMAIL) {
    return res.status(403).json({ message: 'البريد الإلكتروني غير مخوّل.' });
  }

  const record = otpStore.get(email);
  if (!record) {
    return res.status(400).json({ message: 'لم يتم طلب رمز تحقق أو انتهت صلاحيته.' });
  }
  if (Date.now() > record.expires) {
    otpStore.delete(email);
    return res.status(400).json({ message: 'انتهت صلاحية رمز التحقق، اطلب رمزاً جديداً.' });
  }
  if (record.attempts >= MAX_OTP_ATTEMPTS) {
    otpStore.delete(email);
    return res.status(429).json({ message: 'تم استنفاد محاولات التحقق، اطلب رمزاً جديداً.' });
  }

  const isMatch =
    record.code.length === otp.length &&
    crypto.timingSafeEqual(Buffer.from(record.code), Buffer.from(otp));

  if (!isMatch) {
    record.attempts += 1;
    return res.status(400).json({ message: 'رمز التحقق غير صحيح.' });
  }

  otpStore.delete(email);
  const adminToken = crypto.randomBytes(32).toString('hex');
  adminSessions.set(adminToken, {
    email: EXCLUSIVE_ADMIN_EMAIL,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  return res.json({
    message: 'تم التحقق بنجاح.',
    adminToken
  });
});

app.post('/topup', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`topup:${ip}`, 20, 10 * 60 * 1000)) {
    return res.status(429).json({ message: 'طلبات كثيرة جداً، يرجى الانتظار قليلاً.' });
  }

  const method = String(req.body?.method || '').trim();
  const refCode = String(req.body?.refCode || '').trim();
  const amount = Number(req.body?.amount);
  const fingerprint = String(req.body?.fingerprint || '').trim();

  const allowedMethods = new Set(['sham_cash', 'usdt', 'other']);
  if (!allowedMethods.has(method) || !refCode || refCode.length > 120) {
    return res.status(400).json({ message: 'وسيلة التحويل أو رقم العملية غير صحيح.' });
  }
  if (!Number.isFinite(amount) || amount <= 0 || amount > 50000) {
    return res.status(400).json({ message: 'المبلغ غير صالح.' });
  }
  if (!/^[a-f0-9]{16,128}$/i.test(fingerprint)) {
    return res.status(400).json({ message: 'بصمة الإشعار غير صالحة.' });
  }

  return res.json({ message: 'تم التحقق من بيانات الإشعار وحفظه للمراجعة.' });
});

app.post('/order', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`order:${ip}`, 30, 10 * 60 * 1000)) {
    return res.status(429).json({ message: 'طلبات كثيرة جداً، يرجى الانتظار قليلاً.' });
  }

  const brandId = String(req.body?.brandId || '').trim();
  const brandName = String(req.body?.brandName || '').trim();
  const packageTitle = String(req.body?.packageTitle || '').trim();
  const price = Number(req.body?.price);

  if (!brandId || !brandName || !packageTitle || brandName.length > 100 || packageTitle.length > 120) {
    return res.status(400).json({ message: 'بيانات الباقة والقسم غير مكتملة.' });
  }
  if (!Number.isFinite(price) || price <= 0 || price > 50000) {
    return res.status(400).json({ message: 'سعر الباقة غير صحيح.' });
  }

  return res.json({ message: 'تم التحقق من بيانات الطلب بنجاح.' });
});

app.post('/admin/overview', (req, res) => {
  if (!isValidAdminSession(req)) {
    return res.status(401).json({ message: 'جلسة الإدارة غير موثقة أو منتهية.' });
  }
  return res.json({ ok: true, recentReceipts: [] });
});

app.post('/admin/set-balance', (req, res) => {
  if (!isValidAdminSession(req)) {
    return res.status(401).json({ message: 'جلسة الإدارة غير موثقة أو منتهية.' });
  }
  const targetUid = String(req.body?.targetUid || '').trim();
  const balance = Number(req.body?.balance);

  if (!targetUid || targetUid.length < 10 || targetUid.length > 128 || !Number.isFinite(balance) || balance < 0 || balance > 1000000) {
    return res.status(400).json({ message: 'بيانات تحديث الرصيد غير صحيحة.' });
  }

  return res.json({ message: 'تم التحقق من تحديث الرصيد من قِبل الإدارة.' });
});

app.get('/', (req, res) => {
  res.send('Haya Story Backend is running!');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
