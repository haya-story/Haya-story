const express = require('express');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

const otpStore = new Map();
const EXCLUSIVE_ADMIN_EMAIL = 'easyxx1111999@gmail.com';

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
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email || email !== EXCLUSIVE_ADMIN_EMAIL) {
      return res.status(403).json({ message: 'هذا البريد غير مخوّل للدخول إلى لوحة التحكم.' });
    }
    if (!process.env.RESEND_API_KEY) {
      return res.status(500).json({ message: 'مفتاح RESEND_API_KEY غير مضبوط في إعدادات الخادم.' });
    }

    const code = Math.floor(100000 + Math.random() * 900000).toString();
    otpStore.set(email, {
      code,
      expires: Date.now() + 10 * 60 * 1000
    });

    await sendOtpEmail(email, code);
    return res.json({ message: 'تم إرسال رمز التحقق إلى بريدك الإلكتروني.' });
  } catch (err) {
    return res.status(400).json({ message: err.message || 'فشل تنفيذ الطلب من الخادم.' });
  }
});

app.post('/admin/verify-otp', (req, res) => {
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
  if (record.code !== otp) {
    return res.status(400).json({ message: 'رمز التحقق غير صحيح.' });
  }

  otpStore.delete(email);
  return res.json({
    message: 'تم التحقق بنجاح.',
    adminToken: 'haya-admin-session-verified'
  });
});

app.post('/topup', (req, res) => {
  return res.json({ message: 'تم استلام إشعار الشحن بنجاح وسيتم مراجعته.' });
});

app.post('/order', (req, res) => {
  return res.json({ message: 'تم تسجيل طلبك بنجاح.' });
});

app.post('/admin/overview', (req, res) => {
  return res.json({ recentReceipts: [] });
});

app.post('/admin/set-balance', (req, res) => {
  return res.json({ message: 'تم استلام طلب تحديث الرصيد.' });
});

app.get('/', (req, res) => {
  res.send('Haya Story Backend is running!');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
