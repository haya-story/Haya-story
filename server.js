const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const FIVE_SIM_API_KEY = process.env.FIVE_SIM_API_KEY || process.env.FIVESIM_API_KEY || '';
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const RESEND_FROM = process.env.RESEND_FROM || 'onboarding@resend.dev';
const ALLOWED_ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'easyxx1111999@gmail.com').trim().toLowerCase();

const BASE_URL = 'https://5sim.net/v1';

// تخزين مؤقت لرموز التحقق (صلاحية 10 دقائق) وجلسات الإدارة (صلاحية 12 ساعة)
const otpStore = new Map();
const sessionStore = new Map();

app.use(cors());
app.use(express.json());

function generateOtpCode() {
  return String(crypto.randomInt(100000, 999999));
}

function cleanExpiredData() {
  const now = Date.now();
  for (const [email, entry] of otpStore.entries()) {
    if (entry.expiresAt <= now) {
      otpStore.delete(email);
    }
  }
  for (const [token, session] of sessionStore.entries()) {
    if (session.expiresAt <= now) {
      sessionStore.delete(token);
    }
  }
}

function extractToken(req) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return String(req.headers['x-admin-token'] || req.body?.token || req.query?.token || '').trim();
}

function requireAdminAuth(req, res, next) {
  cleanExpiredData();
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({
      ok: false,
      error: 'يرجى تسجيل الدخول والتحقق من الرمز أولاً',
    });
  }

  const session = sessionStore.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    sessionStore.delete(token);
    return res.status(401).json({
      ok: false,
      error: 'انتهت صلاحية الجلسة، يرجى إعادة التحقق بالرمز',
    });
  }

  req.adminSession = session;
  next();
}

async function sendOtpEmailViaResend(toEmail, code) {
  if (!RESEND_API_KEY) {
    throw new Error('مفتاح RESEND_API_KEY غير مضبوط في إعدادات الخادم');
  }

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: RESEND_FROM,
      to: [toEmail],
      subject: 'رمز التحقق للدخول إلى لوحة تحكم HAYA STORY',
      html: `
        <div dir="rtl" style="font-family: Tahoma, Arial, sans-serif; line-height: 1.7; color: #111;">
          <h2>رمز التحقق - HAYA STORY</h2>
          <p>رمز التحقق الخاص بك للدخول إلى لوحة التحكم هو:</p>
          <div style="font-size: 28px; font-weight: bold; letter-spacing: 6px; padding: 12px 20px; background: #f3f4f6; display: inline-block; border-radius: 8px;">
            ${code}
          </div>
          <p style="margin-top: 14px; color: #555;">الرمز صالح لمدة 10 دقائق فقط. إذا لم تطلب هذا الرمز فتجاهل الرسالة.</p>
        </div>
      `,
    }),
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const errMsg = data.message || data.error?.message || 'فشل إرسال البريد عبر Resend';
    const error = new Error(errMsg);
    error.status = response.status;
    error.details = data;
    throw error;
  }

  return data;
}

async function callFiveSim(endpoint, method = 'GET') {
  if (!FIVE_SIM_API_KEY) {
    const error = new Error('مفتاح FIVE_SIM_API_KEY غير مضبوط في إعدادات الخادم');
    error.status = 500;
    throw error;
  }

  const response = await fetch(`${BASE_URL}${endpoint}`, {
    method,
    headers: {
      Authorization: `Bearer ${FIVE_SIM_API_KEY}`,
      Accept: 'application/json',
    },
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || 'فشل الاتصال بخدمة 5sim');
    error.status = response.status;
    error.details = data;
    throw error;
  }
  return data;
}

// فحص عمل السيرفر
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'Haya Story Backend is running!' });
});

// طلب إرسال رمز التحقق إلى البريد الإلكتروني
async function handleRequestOtp(req, res) {
  try {
    cleanExpiredData();
    const rawEmail = (req.body?.email || '').trim().toLowerCase();

    if (!rawEmail) {
      return res.status(400).json({
        ok: false,
        error: 'يرجى إدخال البريد الإلكتروني',
      });
    }

    if (ALLOWED_ADMIN_EMAIL && rawEmail !== ALLOWED_ADMIN_EMAIL) {
      return res.status(403).json({
        ok: false,
        error: 'هذا البريد غير مصرح له بالدخول إلى لوحة التحكم',
      });
    }

    const code = generateOtpCode();
    const expiresAt = Date.now() + 10 * 60 * 1000;

    await sendOtpEmailViaResend(rawEmail, code);

    otpStore.set(rawEmail, {
      code,
      expiresAt,
      attempts: 0,
    });

    res.json({
      ok: true,
      message: 'تم إرسال رمز التحقق إلى بريدك الإلكتروني',
    });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message || 'فشل إرسال رمز التحقق',
      details: err.details,
    });
  }
}

// التحقق من رمز OTP وتأكيد الدخول
async function handleVerifyOtp(req, res) {
  try {
    cleanExpiredData();
    const rawEmail = (req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || req.body?.otp || '').trim();

    if (!rawEmail || !code) {
      return res.status(400).json({
        ok: false,
        error: 'يرجى إدخال البريد الإلكتروني ورمز التحقق',
      });
    }

    const record = otpStore.get(rawEmail);
    if (!record) {
      return res.status(400).json({
        ok: false,
        error: 'الرمز غير موجود أو منتهي الصلاحية، اطلب رمزاً جديداً',
      });
    }

    if (record.expiresAt <= Date.now()) {
      otpStore.delete(rawEmail);
      return res.status(400).json({
        ok: false,
        error: 'انتهت صلاحية رمز التحقق، اطلب رمزاً جديداً',
      });
    }

    if (record.attempts >= 5) {
      otpStore.delete(rawEmail);
      return res.status(429).json({
        ok: false,
        error: 'تم تجاوز عدد المحاولات المسموحة، اطلب رمزاً جديداً',
      });
    }

    if (record.code !== code) {
      record.attempts += 1;
      return res.status(400).json({
        ok: false,
        error: 'رمز التحقق غير صحيح',
      });
    }

    otpStore.delete(rawEmail);
    const sessionToken = crypto.randomBytes(24).toString('hex');
    sessionStore.set(sessionToken, {
      email: rawEmail,
      expiresAt: Date.now() + 12 * 60 * 60 * 1000,
    });

    res.json({
      ok: true,
      message: 'تم التحقق بنجاح',
      token: sessionToken,
      email: rawEmail,
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      error: err.message || 'فشل التحقق من الرمز',
    });
  }
}

// دعم أسماء المسارات الشائعة لإرسال وتأكيد الرمز
app.post('/request-otp', handleRequestOtp);
app.post('/api/request-otp', handleRequestOtp);
app.post('/auth/request-otp', handleRequestOtp);
app.post('/send-otp', handleRequestOtp);
app.post('/api/send-otp', handleRequestOtp);

app.post('/verify-otp', handleVerifyOtp);
app.post('/api/verify-otp', handleVerifyOtp);
app.post('/auth/verify-otp', handleVerifyOtp);

// 1. جلب بيانات الحساب والرصيد
app.get('/api/5sim/profile', requireAdminAuth, async (req, res) => {
  try {
    const profile = await callFiveSim('/user/profile');
    res.json({ ok: true, data: profile });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message,
      details: err.details,
    });
  }
});

// 2. جلب الدول والخدمات والأسعار
app.get('/api/5sim/prices', requireAdminAuth, async (req, res) => {
  try {
    const { country, product } = req.query;
    let endpoint = '/guest/prices';

    if (country && product) {
      endpoint = `/guest/prices?country=${encodeURIComponent(country)}&product=${encodeURIComponent(product)}`;
    } else if (country) {
      endpoint = `/guest/prices?country=${encodeURIComponent(country)}`;
    } else if (product) {
      endpoint = `/guest/prices?product=${encodeURIComponent(product)}`;
    }

    const prices = await callFiveSim(endpoint);
    res.json({ ok: true, data: prices });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message,
      details: err.details,
    });
  }
});

// 3. شراء رقم جديد
app.post('/api/5sim/buy', requireAdminAuth, async (req, res) => {
  try {
    const { country, operator = 'any', product } = req.body;
    if (!country || !product) {
      return res.status(400).json({
        ok: false,
        error: 'يجب تحديد country و product',
      });
    }

    const endpoint = `/user/buy/activation/${encodeURIComponent(country)}/${encodeURIComponent(operator)}/${encodeURIComponent(product)}`;
    const order = await callFiveSim(endpoint);
    res.json({ ok: true, data: order });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message,
      details: err.details,
    });
  }
});

// 4. فحص حالة الطلب واستلام كود الرسالة
app.get('/api/5sim/check/:orderId', requireAdminAuth, async (req, res) => {
  try {
    const { orderId } = req.params;
    const order = await callFiveSim(`/user/check/${encodeURIComponent(orderId)}`);
    res.json({ ok: true, data: order });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message,
      details: err.details,
    });
  }
});

// 5. إلغاء الطلب
app.post('/api/5sim/cancel/:orderId', requireAdminAuth, async (req, res) => {
  try {
    const { orderId } = req.params;
    const result = await callFiveSim(`/user/cancel/${encodeURIComponent(orderId)}`);
    res.json({ ok: true, data: result });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err.message,
      details: err.details,
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
