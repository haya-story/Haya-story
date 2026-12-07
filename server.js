// server_5.js - Updated server endpoints & helpers for HAYA STORY
const express = require('express');
const router = express.Router();

// 1. FoxReload Balance & Connection Status Endpoint
router.get('/api/foxreload/balance', async (req, res) => {
  try {
    // Replace with actual FoxReload API client call
    const balanceData = await getFoxReloadAccountBalance();
    res.json({
      connected: true,
      status: 'connected',
      balance: balanceData.balance ?? 0,
      currency: balanceData.currency ?? 'USD',
      updatedAt: new Date().toISOString()
    });
  } catch (err) {
    res.status(500).json({
      connected: false,
      status: 'disconnected',
      balance: 0,
      error: err.message || 'Failed to fetch FoxReload balance'
    });
  }
});

// 2. Independent Profit Margins per Section (activation numbers stay in their own section)
const SECTION_MARGINS = {
  game: 0.12,         // الألعاب
  app: 0.15,          // التطبيقات واللايف
  card: 0.10,         // البطاقات
  boost: 0.20,        // رشق المواقع
  subscription: 0.15, // الاشتراكات الرقمية
  activation: 0.10    // أرقام التفعيل في قسمها الخاص
};

function applySectionMargin(basePrice, sectionKey) {
  const numericPrice = Number(basePrice) || 0;
  const margin = SECTION_MARGINS[sectionKey] ?? 0.12;
  return Number((numericPrice * (1 + margin)).toFixed(2));
}

// 3. Arabic Localization & Formatting Helpers
function localizeFoxTitleAr(rawTitle = '', region = '') {
  const cleanTitle = String(rawTitle).trim();
  const cleanRegion = String(region).trim();
  return cleanRegion ? `${cleanTitle} (${cleanRegion})` : cleanTitle;
}

function formatArabicPackageTitle(packageName = '', quantity = '', unit = '') {
  const parts = [packageName, quantity, unit].map(s => String(s).trim()).filter(Boolean);
  return parts.join(' - ');
}

module.exports = {
  router,
  SECTION_MARGINS,
  applySectionMargin,
  localizeFoxTitleAr,
  formatArabicPackageTitle
};
