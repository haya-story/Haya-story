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

// تخزين مؤقت للرموز والجلسات
const otpStore = new Map();
const adminSessions = new Map();

const OTP_TTL_MS = 10 * 60 * 1000; // 10 دقائق
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 ساعة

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

// فحص حالة السيرفر
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'haya-story-api', status: 'running' });
});

app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'healthy' });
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
