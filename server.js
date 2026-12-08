// server_2.js
// ملف السيرفر الكامل والجاهز للرفع (Haya Story / FoxReload Catalog & Storefront Backend)
// يتضمن:
// - حجب العناصر الاختبارية (مثل TEST ORDERS)
// - منع توليد الباقات الوهمية ذات السعر 1.00$ واللاحقة (_pkg_1 / - باقة)
// - نقطة نهاية /api/foxreload/catalog جاهزة للعمل مع Express أو كوحدة مستقلة

const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

function isTestOrPlaceholderItem(name = "") {
  const clean = String(name).trim().toLowerCase();
  if (!clean) return true;
  return (
    clean.includes("test orders") ||
    clean.includes("test order") ||
    clean === "test" ||
    clean.startsWith("test ")
  );
}

function isSyntheticFallbackPackage(pkgId = "", pkgName = "", rawPrice = 0) {
  const idStr = String(pkgId).trim().toLowerCase();
  const nameStr = String(pkgName).trim();
  const priceNum = Number(rawPrice);

  if (idStr.endsWith("_pkg_1")) return true;
  if (nameStr.endsWith("- باقة") && (!Number.isFinite(priceNum) || priceNum <= 1)) {
    return true;
  }
  return false;
}

function normalizeFoxProductsList(rawList) {
  const list = Array.isArray(rawList) ? rawList : [];
  const normalized = [];

  for (const raw of list) {
    if (!raw || typeof raw !== "object") continue;

    const id = String(
      raw.id ?? raw.product_id ?? raw.category_id ?? raw.code ?? ""
    ).trim();
    const name = String(
      raw.name ?? raw.title ?? raw.product_name ?? raw.category_name ?? ""
    ).trim();

    if (!id || !name || isTestOrPlaceholderItem(name)) {
      continue;
    }

    const image = String(
      raw.image ?? raw.icon ?? raw.thumbnail ?? raw.logo ?? ""
    ).trim();

    const rawSubItems = Array.isArray(raw.items)
      ? raw.items
      : Array.isArray(raw.packages)
      ? raw.packages
      : Array.isArray(raw.denominations)
      ? raw.denominations
      : Array.isArray(raw.products)
      ? raw.products
      : [];

    const validItems = [];

    for (const sub of rawSubItems) {
      if (!sub || typeof sub !== "object") continue;

      const subId = String(sub.id ?? sub.sku ?? sub.code ?? "").trim();
      const subName = String(sub.name ?? sub.title ?? sub.label ?? "").trim();
      const rawPrice = Number(
        sub.price ?? sub.amount ?? sub.cost ?? sub.denomination ?? 0
      );

      if (isSyntheticFallbackPackage(subId, subName, rawPrice)) {
        continue;
      }

      if (subId && subName && Number.isFinite(rawPrice) && rawPrice > 0) {
        validItems.push({
          id: subId,
          name: subName,
          price: rawPrice,
          currency: String(sub.currency || "USD").trim() || "USD",
          isReal: true
        });
      }
    }

    normalized.push({
      id,
      name,
      category: String(raw.category || "digital").trim() || "digital",
      image,
      hasRealPackages: validItems.length > 0,
      packagesCount: validItems.length,
      items: validItems,
      packages: validItems
    });
  }

  return normalized;
}

async function fetchUpstreamFoxCatalog() {
  const upstreamUrl =
    process.env.FOXRELOAD_CATALOG_URL ||
    "https://haya-story-api.onrender.com/api/foxreload/catalog";

  const response = await fetch(upstreamUrl, {
    method: "GET",
    headers: {
      Accept: "application/json",
      "User-Agent": "HayaStory-Server/2.0"
    }
  });

  if (!response.ok) {
    throw new Error(`Upstream status: ${response.status}`);
  }

  const data = await response.json();
  const rawProducts = Array.isArray(data)
    ? data
    : Array.isArray(data?.products)
    ? data.products
    : Array.isArray(data?.data)
    ? data.data
    : [];

  return normalizeFoxProductsList(rawProducts);
}

app.get("/health", (req, res) => {
  res.json({ ok: true, service: "haya-story-server", status: "healthy" });
});

app.get("/api/foxreload/catalog", async (req, res) => {
  try {
    const products = await fetchUpstreamFoxCatalog();
    return res.json({
      ok: true,
      products,
      total: products.length
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: "تعذر جلب الكتالوج من المزود حالياً",
      details: String(err?.message || err),
      products: [],
      total: 0
    });
  }
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Haya Story Server running on port ${PORT}`);
  });
}

module.exports = {
  app,
  isTestOrPlaceholderItem,
  isSyntheticFallbackPackage,
  normalizeFoxProductsList,
  fetchUpstreamFoxCatalog
};
