const express = require('express');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());

// تخزين الأكواد المؤقت في الذاكرة
const otpStore = new Map();

app.post('/', async (req, res) => {
  const { action, email, code } = req.body;
  const targetEmail = (email || 'easyxx1111999@gmail.com').trim().toLowerCase();

  // 1. إرسال الكود عبر Resend
  if (action === 'send' || !action) {
    const generatedCode = Math.floor(100000 + Math.random() * 900000).toString();
    otpStore.set(targetEmail, {
      code: generatedCode,
      expires: Date.now() + 10 * 60 * 1000 // صالح لمدة 10 دقائق
    });

    try {
      const response = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          from: 'Haya Story <onboarding@resend.dev>',
          to: [targetEmail],
          subject: 'رمز التحقق الخاص بمتجر Haya Story',
          html: `<div dir="rtl" style="font-family: Arial, sans-serif; padding: 20px;">
                  <h2>مرحباً بك في متجر Haya Story</h2>
                  <p>رمز التحقق للدخول إلى لوحة الإدارة هو:</p>
                  <h1 style="color: #2563eb; letter-spacing: 5px;">${generatedCode}</h1>
                  <p>هذا الرمز صالح لمدة 10 دقائق.</p>
                 </div>`
        })
      });

      const data = await response.json();
      if (!response.ok) {
        return res.status(400).json({ success: false, error: data.message || 'فشل إرسال البريد' });
      }
      return res.json({ success: true, message: 'تم إرسال الكود بنجاح' });
    } catch (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
  }

  // 2. التحقق من الكود المدخل
  if (action === 'verify') {
    const record = otpStore.get(targetEmail);
    if (!record) {
      return res.status(400).json({ success: false, error: 'لم يتم طلب رمز لهذا البريد' });
    }
    if (Date.now() > record.expires) {
      otpStore.delete(targetEmail);
      return res.status(400).json({ success: false, error: 'انتهت صلاحية الرمز' });
    }
    if (record.code === String(code).trim()) {
      otpStore.delete(targetEmail);
      return res.json({ success: true, message: 'تم التحقق بنجاح' });
    }
    return res.status(400).json({ success: false, error: 'الرمز غير صحيح' });
  }

  res.status(400).json({ success: false, error: 'طلب غير معروف' });
});

app.get('/', (req, res) => {
  res.send('Haya Story Backend is running!');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
