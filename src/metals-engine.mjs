// Shovel Bundle v1 — Precious Metals & Goldback Dealer Calculation Engine
// Hybridizes: Goldback Valuator + Metals Buy Sheet Maker + Gold Arbitrage Insight +
// Precious Metals Dealer Tool + MetalsMind Pro + Precious Metals Shockwave App.
// Enforces DreamNet spot-data contract: provider + observedAt + staleness fail-closed gate.

export const DEFAULT_MAX_SPOT_AGE_SECONDS = 900; // 15 min freshness gate for live quotes
export const GOLDBACK_TROY_OZ_PER_GB = 0.001; // 1 Goldback = 1/1000 troy oz 24k gold

export const STANDARD_PRODUCTS = Object.freeze([
  { sku: 'GB-1', label: '1 Goldback (1/1000 oz)', metal: 'gold', oz: 0.001, defaultBuyPct: 0.92, defaultSellMult: 2.0 },
  { sku: 'GB-5', label: '5 Goldbacks (5/1000 oz)', metal: 'gold', oz: 0.005, defaultBuyPct: 0.93, defaultSellMult: 2.0 },
  { sku: 'GB-10', label: '10 Goldbacks (1/100 oz)', metal: 'gold', oz: 0.01, defaultBuyPct: 0.94, defaultSellMult: 2.0 },
  { sku: 'GB-25', label: '25 Goldbacks (1/40 oz)', metal: 'gold', oz: 0.025, defaultBuyPct: 0.945, defaultSellMult: 2.0 },
  { sku: 'GB-50', label: '50 Goldbacks (1/20 oz)', metal: 'gold', oz: 0.05, defaultBuyPct: 0.95, defaultSellMult: 2.0 },
  { sku: 'AGE-1OZ', label: '1 oz American Gold Eagle', metal: 'gold', oz: 1.0, defaultBuyPct: 0.985, defaultSellMult: 1.045 },
  { sku: 'ASE-1OZ', label: '1 oz American Silver Eagle', metal: 'silver', oz: 1.0, defaultBuyPct: 0.96, defaultSellMult: 1.12 },
  { sku: 'BAR-10OZ-AG', label: '10 oz Fine Silver Bar (.999)', metal: 'silver', oz: 10.0, defaultBuyPct: 0.95, defaultSellMult: 1.05 },
  { sku: 'PT-1OZ', label: '1 oz Platinum Bullion Coin', metal: 'platinum', oz: 1.0, defaultBuyPct: 0.94, defaultSellMult: 1.08 },
]);

export function validateSpotFeed(feed, { nowMs = Date.now(), maxAgeSeconds = DEFAULT_MAX_SPOT_AGE_SECONDS } = {}) {
  if (!feed || typeof feed !== 'object') {
    return { ok: false, status: 'MISSING_FEED', reason: 'Spot feed object is required' };
  }
  const { provider, mode, observedAt, goldUsdPerOz, silverUsdPerOz, platinumUsdPerOz } = feed;
  if (typeof provider !== 'string' || !provider.trim()) {
    return { ok: false, status: 'INVALID_PROVIDER', reason: 'Feed must name its provider' };
  }
  if (!['LIVE_FEED', 'MANUAL_DEALER_OVERRIDE'].includes(mode)) {
    return { ok: false, status: 'INVALID_MODE', reason: 'Mode must be LIVE_FEED or MANUAL_DEALER_OVERRIDE' };
  }
  const nums = [goldUsdPerOz, silverUsdPerOz, platinumUsdPerOz];
  if (!nums.every((n) => typeof n === 'number' && Number.isFinite(n) && n > 0)) {
    return { ok: false, status: 'INVALID_PRICES', reason: 'Gold, silver, and platinum spot prices must be positive finite numbers' };
  }
  const obsMs = Date.parse(observedAt);
  if (!Number.isFinite(obsMs)) {
    return { ok: false, status: 'INVALID_TIMESTAMP', reason: 'observedAt must be a valid ISO-8601 timestamp' };
  }
  const ageSeconds = Math.max(0, Math.round((nowMs - obsMs) / 1000));
  if (mode === 'LIVE_FEED' && ageSeconds > maxAgeSeconds) {
    return {
      ok: false,
      status: 'STALE_SPOT_BLOCKED',
      ageSeconds,
      maxAgeSeconds,
      reason: `Spot quote is ${ageSeconds}s old (limit ${maxAgeSeconds}s); refresh or enter an explicit MANUAL_DEALER_OVERRIDE`,
    };
  }
  return {
    ok: true,
    status: mode === 'LIVE_FEED' ? 'FRESH_LIVE' : 'MANUAL_OVERRIDE_LABELED',
    provider: provider.trim(),
    mode,
    observedAt,
    ageSeconds,
    goldUsdPerOz,
    silverUsdPerOz,
    platinumUsdPerOz,
  };
}

export function generateDealerBuySheet(feed, opts = {}) {
  const checked = validateSpotFeed(feed, opts);
  if (!checked.ok) return { ok: false, error: checked };

  const goldbackExchangeRateUsd =
    typeof opts.goldbackExchangeRateUsd === 'number' && opts.goldbackExchangeRateUsd > 0
      ? opts.goldbackExchangeRateUsd
      : Number((checked.goldUsdPerOz * GOLDBACK_TROY_OZ_PER_GB * 2).toFixed(2));

  const shockPct = Number.isFinite(opts.shockPct) ? opts.shockPct : 0;
  const shockMult = 1 + shockPct / 100;
  const metalSpot = {
    gold: checked.goldUsdPerOz * shockMult,
    silver: checked.silverUsdPerOz * shockMult,
    platinum: checked.platinumUsdPerOz * shockMult,
  };

  const rows = STANDARD_PRODUCTS.map((p) => {
    const meltUsd = Number((metalSpot[p.metal] * p.oz).toFixed(2));
    const isGb = p.sku.startsWith('GB-');
    const referenceRetailUsd = isGb
      ? Number((goldbackExchangeRateUsd * (p.oz / GOLDBACK_TROY_OZ_PER_GB) * shockMult).toFixed(2))
      : Number((meltUsd * p.defaultSellMult).toFixed(2));
    const dealerBuyUsd = isGb
      ? Number((referenceRetailUsd * p.defaultBuyPct).toFixed(2))
      : Number((meltUsd * p.defaultBuyPct).toFixed(2));
    const spreadUsd = Number((referenceRetailUsd - dealerBuyUsd).toFixed(2));
    const spreadPct = referenceRetailUsd > 0 ? Number(((spreadUsd / referenceRetailUsd) * 100).toFixed(2)) : 0;
    const premiumOverMeltPct = meltUsd > 0 ? Number((((referenceRetailUsd - meltUsd) / meltUsd) * 100).toFixed(2)) : 0;
    return {
      sku: p.sku,
      label: p.label,
      metal: p.metal,
      oz: p.oz,
      meltUsd,
      dealerBuyUsd,
      referenceRetailUsd,
      spreadUsd,
      spreadPct,
      premiumOverMeltPct,
    };
  });

  return {
    ok: true,
    feedStatus: checked.status,
    provider: checked.provider,
    observedAt: checked.observedAt,
    ageSeconds: checked.ageSeconds,
    shockPct,
    goldbackExchangeRateUsd,
    rows,
  };
}

export function exportBuySheetCsv(sheet) {
  if (!sheet?.ok) throw new Error('CANNOT_EXPORT_INVALID_SHEET');
  const sanitize = (v) => {
    const s = String(v ?? '');
    const guarded = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n]/.test(guarded) ? `"${guarded.replace(/"/g, '""')}"` : guarded;
  };
  const header = ['SKU', 'Product', 'Metal', 'TroyOz', 'MeltUSD', 'DealerBuyUSD', 'RetailUSD', 'SpreadUSD', 'SpreadPct', 'PremiumOverMeltPct'];
  const lines = [
    `# Provider: ${sheet.provider} | Status: ${sheet.feedStatus} | ObservedAt: ${sheet.observedAt} | ShockPct: ${sheet.shockPct}%`,
    header.join(','),
    ...sheet.rows.map((r) =>
      [r.sku, r.label, r.metal, r.oz, r.meltUsd, r.dealerBuyUsd, r.referenceRetailUsd, r.spreadUsd, r.spreadPct, r.premiumOverMeltPct]
        .map(sanitize)
        .join(','),
    ),
  ];
  return lines.join('\n');
}
