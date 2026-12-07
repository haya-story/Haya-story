const express = require('express');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

const FOXRELOAD_BASE_URL = 'https://public-api.foxreload.com';
const FOXRELOAD_API_KEY = process.env.RELOADFOX_API_KEY || '';

app.use(cors());
app.use(express.json());

function buildFoxHeaders(extra = {}) {
  return {
    'X-API-Key': FOXRELOAD_API_KEY,
    'X-Language': 'en',
    'X-Currency': 'usd',
    'Accept': 'application/json',
    ...extra
  };
}

function getMarginMultiplier() {
  const rawMargin = Number(process.env.PROFIT_MARGIN_PERCENT ?? 0);
  const safeMargin = Number.isFinite(rawMargin) && rawMargin >= 0 ? rawMargin : 0;
  return 1 + safeMargin / 100;
}

function computeFinalPrice(basePrice) {
  const num = Number(basePrice);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Number((num * getMarginMultiplier()).toFixed(2));
}

function extractImage(obj) {
  if (!obj || typeof obj !== 'object') return '';
  return (
    obj.image ||
    obj.imageUrl ||
    obj.image_url ||
    obj.thumbnail ||
    obj.icon ||
    obj.logo ||
    obj.cover ||
    ''
  );
}

function extractQuantity(obj) {
  if (!obj || typeof obj !== 'object') return 0;
  const raw =
    obj.quantity ??
    obj.stock ??
    obj.available ??
    obj.availableCount ??
    obj.count ??
    obj.qty ??
    0;
  const num = Number(raw);
  return Number.isFinite(num) && num >= 0 ? num : 0;
}

function normalizeProduct(item) {
  const basePrice = Number(
    item?.price ?? item?.amount ?? item?.cost ?? item?.retailPrice ?? item?.unitPrice ?? 0
  );
  return {
    id: String(item?.id ?? item?.productId ?? item?.sku ?? item?.code ?? ''),
    name: String(item?.name ?? item?.title ?? ''),
    categoryId: String(item?.categoryId ?? item?.category_id ?? item?.category ?? ''),
    image: extractImage(item),
    quantity: extractQuantity(item),
    basePrice,
    finalPrice: computeFinalPrice(basePrice)
  };
}

async function foxRequest(path, options = {}) {
  if (!FOXRELOAD_API_KEY) {
    const err = new Error('RELOADFOX_API_KEY غير مضبوط في متغيرات البيئة');
    err.status = 500;
    throw err;
  }

  const url = `${FOXRELOAD_BASE_URL}${path}`;
  const response = await fetch(url, {
    method: options.method || 'GET',
    headers: buildFoxHeaders(options.headers || {}),
    body: options.body ? JSON.stringify(options.body) : undefined
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(data?.message || data?.error || `فشل طلب المزوّد (${response.status})`);
    err.status = response.status;
    err.details = data;
    throw err;
  }
  return data;
}

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'haya-story-foxreload-server' });
});

// 1) الأقسام
app.get('/api/categories', async (req, res) => {
  try {
    const limit = Number(req.query.limit || 20);
    const data = await foxRequest(`/api/categories/?limit=${encodeURIComponent(limit)}`);
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray(data?.data)
        ? data.data
        : Array.isArray(data?.categories)
          ? data.categories
          : Array.isArray(data?.items)
            ? data.items
            : [];

    const categories = rawList.map((cat) => ({
      id: String(cat?.id ?? cat?.slug ?? cat?.code ?? ''),
      name: String(cat?.name ?? cat?.title ?? ''),
      image: extractImage(cat),
      quantity: extractQuantity(cat)
    }));

    res.json({ ok: true, categories });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 2) البحث عن المنتجات
app.get('/api/products/search', async (req, res) => {
  try {
    const queryStr = String(req.query.query || '').trim();
    const limit = Number(req.query.limit || 10);
    const qs = new URLSearchParams({
      query: queryStr,
      limit: String(limit)
    });

    const data = await foxRequest(`/api/products/search?${qs.toString()}`);
    const rawList = Array.isArray(data)
      ? data
      : Array.isArray(data?.data)
        ? data.data
        : Array.isArray(data?.products)
          ? data.products
          : Array.isArray(data?.items)
            ? data.items
            : [];

    const products = rawList.map(normalizeProduct);
    res.json({ ok: true, products });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 3) تفاصيل منتج مع فحص السعر اللحظي والكمية
app.get('/api/products/:productId', async (req, res) => {
  try {
    const productId = encodeURIComponent(String(req.params.productId || '').trim());
    const data = await foxRequest(`/api/products/${productId}`);
    const rawItem = data?.data && typeof data.data === 'object' && !Array.isArray(data.data)
      ? data.data
      : data?.product && typeof data.product === 'object'
        ? data.product
        : data;

    const product = normalizeProduct(rawItem);
    res.json({ ok: true, product });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 4) إنشاء طلب بعد التحقق من السعر اللحظي والكمية
app.post('/api/orders', async (req, res) => {
  try {
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (!items.length) {
      return res.status(400).json({ ok: false, error: 'قائمة العناصر مطلوبة لإنشاء الطلب' });
    }

    const verifiedItems = [];
    let totalFinalPrice = 0;

    for (const entry of items) {
      const itemId = String(entry?.itemId || entry?.productId || '').trim();
      const quantity = Math.max(1, Number(entry?.quantity || 1));
      if (!itemId) {
        return res.status(400).json({ ok: false, error: 'معرّف المنتج مطلوب' });
      }

      const prodData = await foxRequest(`/api/products/${encodeURIComponent(itemId)}`);
      const rawItem = prodData?.data && typeof prodData.data === 'object' ? prodData.data : prodData;
      const product = normalizeProduct(rawItem);

      if (product.quantity > 0 && quantity > product.quantity) {
        return res.status(400).json({
          ok: false,
          error: 'الكمية المطلوبة غير متوفرة حالياً',
          availableQuantity: product.quantity
        });
      }

      const lineFinalPrice = Number((product.finalPrice * quantity).toFixed(2));
      totalFinalPrice = Number((totalFinalPrice + lineFinalPrice).toFixed(2));

      verifiedItems.push({
        itemId,
        quantity,
        name: product.name,
        image: product.image,
        availableQuantity: product.quantity,
        unitFinalPrice: product.finalPrice,
        lineFinalPrice
      });
    }

    const orderPayload = {
      items: verifiedItems.map((i) => ({
        itemId: i.itemId,
        quantity: i.quantity
      }))
    };

    const created = await foxRequest('/api/orders/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: orderPayload
    });

    const orderObj = created?.data && typeof created.data === 'object' ? created.data : created;

    res.json({
      ok: true,
      orderId: String(orderObj?.id ?? orderObj?.orderId ?? ''),
      finalPrice: totalFinalPrice,
      items: verifiedItems,
      order: orderObj
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 5) دفع طلب
app.post('/api/orders/:orderId/pay', async (req, res) => {
  try {
    const orderId = encodeURIComponent(String(req.params.orderId || '').trim());
    const paymentProvider = req.body?.paymentProvider ?? null;

    const paid = await foxRequest(`/api/orders/${orderId}/pay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { paymentProvider }
    });

    const payObj = paid?.data && typeof paid.data === 'object' ? paid.data : paid;
    res.json({
      ok: true,
      orderId: String(req.params.orderId || ''),
      status: String(payObj?.status ?? 'paid'),
      payment: payObj
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 6) حالة أو تفاصيل طلب
app.get('/api/orders/:orderId', async (req, res) => {
  try {
    const orderId = encodeURIComponent(String(req.params.orderId || '').trim());
    const data = await foxRequest(`/api/orders/${orderId}`);
    const orderObj = data?.data && typeof data.data === 'object' ? data.data : data;

    res.json({
      ok: true,
      orderId: String(req.params.orderId || ''),
      status: String(orderObj?.status ?? ''),
      order: orderObj
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

// 7) رصيد الحساب لدى المزوّد
app.get('/api/access/me/balances', async (_req, res) => {
  try {
    const data = await foxRequest('/api/access/me/balances/');
    const balObj = data?.data && typeof data.data === 'object' ? data.data : data;
    res.json({
      ok: true,
      balances: balObj
    });
  } catch (err) {
    res.status(err.status || 500).json({ ok: false, error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
