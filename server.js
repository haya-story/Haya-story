const express = require('express');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

// مفتاح الربط الخاص بحسابك في 5sim
const FIVESIM_API_KEY =
  process.env.FIVESIM_API_KEY ||
  'eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE4MDI1MzI4NDcsImlhdCI6MTc3MDk5Njg0NywicmF5IjoiNGU0MmQxNDUxNDk4NzNlZmUzMTdhOTI2MTRkY2Q1NjciLCJzdWIiOjIwMzU1ODd9.2mk6nE7qYCC7Yvn1a7Rf9G98My58SZM_HfjIlvQYLrTAxrCDQyGGI-b7pcaV_9KpqBTiNfF3mY5ZHVBed7SDrnRyIUwdi4-0exRQ_3X1tAsgffBuYcwwN9PNxx50CO2ARh-uiYdP1i9kZuTBQy8MHhElYtlvDt_iQXZAb8_nfECjoSgSbareFpfyMmMw5FafnW_2zx3zK7LillTBohhjoy3sBMF3J0FJ99DY3iKLLvgv3z8heni73oXSkR6Lm493peOUVsQ4rp_pskMbLziMKkEQV8ktXK5KjeUtKpvIGj4gxw5yE1WX1dfOuAc6SkTxnvsMCLTZFI7IW6z1mR_pQw';

const BASE_URL = 'https://5sim.net/v1';

app.use(cors());
app.use(express.json());

async function callFiveSim(endpoint, method = 'GET') {
  const response = await fetch(`${BASE_URL}${endpoint}`, {
    method,
    headers: {
      Authorization: `Bearer ${FIVESIM_API_KEY}`,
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

// 1. جلب بيانات الحساب والرصيد
app.get('/api/5sim/profile', async (req, res) => {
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
app.get('/api/5sim/prices', async (req, res) => {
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
app.post('/api/5sim/buy', async (req, res) => {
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
app.get('/api/5sim/check/:orderId', async (req, res) => {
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
app.post('/api/5sim/cancel/:orderId', async (req, res) => {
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
