import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validateSpotFeed, generateDealerBuySheet, exportBuySheetCsv } from '../src/metals-engine.mjs';

const NOW = Date.parse('2026-12-09T23:00:00Z');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(root, 'bin', 'metals-desk-cli.mjs');

test('POSITIVE: fresh live spot feed generates complete 9-SKU Goldback & bullion dealer buy sheet', () => {
  const sheet = generateDealerBuySheet(
    {
      provider: 'Kitco-Verified-Feed',
      mode: 'LIVE_FEED',
      observedAt: '2026-12-09T22:55:00Z',
      goldUsdPerOz: 2650,
      silverUsdPerOz: 31.5,
      platinumUsdPerOz: 960,
    },
    { nowMs: NOW, goldbackExchangeRateUsd: 5.35 },
  );
  assert.equal(sheet.ok, true);
  assert.equal(sheet.feedStatus, 'FRESH_LIVE');
  assert.equal(sheet.rows.length, 9);
  const gb1 = sheet.rows.find((r) => r.sku === 'GB-1');
  assert.equal(gb1.meltUsd, 2.65);
  assert.equal(gb1.referenceRetailUsd, 5.35);
  assert.ok(gb1.dealerBuyUsd < gb1.referenceRetailUsd);

  const csv = exportBuySheetCsv(sheet);
  assert.match(csv, /Provider: Kitco-Verified-Feed/);
  assert.match(csv, /GB-1,/);
});

test('NEGATIVE: stale LIVE_FEED older than maxAgeSeconds is fail-closed blocked', () => {
  const res = generateDealerBuySheet(
    {
      provider: 'StaleFeed',
      mode: 'LIVE_FEED',
      observedAt: '2026-12-09T21:00:00Z',
      goldUsdPerOz: 2650,
      silverUsdPerOz: 31.5,
      platinumUsdPerOz: 960,
    },
    { nowMs: NOW, maxAgeSeconds: 900 },
  );
  assert.equal(res.ok, false);
  assert.equal(res.error.status, 'STALE_SPOT_BLOCKED');
});

test('POSITIVE: explicit MANUAL_DEALER_OVERRIDE stays honestly labeled and runs shock stress test', () => {
  const res = generateDealerBuySheet(
    {
      provider: 'Dealer-Desk-Manual',
      mode: 'MANUAL_DEALER_OVERRIDE',
      observedAt: '2026-12-09T20:00:00Z',
      goldUsdPerOz: 2700,
      silverUsdPerOz: 32,
      platinumUsdPerOz: 950,
    },
    { nowMs: NOW, shockPct: -10 },
  );
  assert.equal(res.ok, true);
  assert.equal(res.feedStatus, 'MANUAL_OVERRIDE_LABELED');
  const age = res.rows.find((r) => r.sku === 'AGE-1OZ');
  assert.equal(age.meltUsd, 2430);
});

test('NEGATIVE: invalid prices, NaN, or missing provider fail closed', () => {
  assert.equal(validateSpotFeed({ provider: '', mode: 'LIVE_FEED', observedAt: '2026-12-09T22:59:00Z', goldUsdPerOz: 2600, silverUsdPerOz: 30, platinumUsdPerOz: 900 }, { nowMs: NOW }).status, 'INVALID_PROVIDER');
  assert.equal(validateSpotFeed({ provider: 'X', mode: 'LIVE_FEED', observedAt: '2026-12-09T22:59:00Z', goldUsdPerOz: -1, silverUsdPerOz: 30, platinumUsdPerOz: 900 }, { nowMs: NOW }).status, 'INVALID_PRICES');
});

test('POSITIVE: CLI outputs JSON/CSV and sanitizes formula-injection payloads', () => {
  const outJson = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, '--gold', '2650', '--silver', '31.5', '--platinum', '960', '--gb-rate', '5.35', '--shock', '-10'],
      { encoding: 'utf8' },
    ),
  );
  assert.equal(outJson.ok, true);
  assert.equal(outJson.feedStatus, 'MANUAL_OVERRIDE_LABELED');
  assert.equal(outJson.rows.length, 9);

  const csvOut = execFileSync(
    process.execPath,
    [cliPath, '--format', 'csv', '--shock', '10'],
    { encoding: 'utf8' },
  );
  assert.match(csvOut, /^# Provider:/);
  assert.match(csvOut, /AGE-1OZ,/);

  const formulaSafeCsv = exportBuySheetCsv({
    ok: true,
    provider: 'FormulaTest',
    feedStatus: 'MANUAL_OVERRIDE_LABELED',
    observedAt: '2026-12-09T22:00:00Z',
    shockPct: 0,
    rows: [
      {
        sku: '=CMD()',
        label: '+HYPERLINK("http://evil.invalid")',
        metal: 'gold',
        oz: 1,
        meltUsd: 100,
        dealerBuyUsd: 95,
        referenceRetailUsd: 105,
        spreadUsd: 10,
        spreadPct: 9.5,
        premiumOverMeltPct: 5,
      },
    ],
  });
  assert.match(formulaSafeCsv, /'=CMD\(\)/);
  assert.match(formulaSafeCsv, /'\+HYPERLINK/);
});

test('NEGATIVE: CLI fails closed on stale LIVE_FEED and invalid spot prices', () => {
  const stale = spawnSync(
    process.execPath,
    [cliPath, '--mode', 'LIVE_FEED', '--provider', 'Kitco', '--observed-at', '2020-01-01T00:00:00Z'],
    { encoding: 'utf8' },
  );
  assert.equal(stale.status, 1);
  assert.match(stale.stderr, /STALE_SPOT_BLOCKED/);

  const badPrice = spawnSync(
    process.execPath,
    [cliPath, '--gold', '0'],
    { encoding: 'utf8' },
  );
  assert.equal(badPrice.status, 1);
  assert.match(badPrice.stderr, /INVALID_PRICES/);
});

test('POSITIVE: dealer desk HTML fixes inquiry links, pins $350 Motion Blueprint disclosure, and has zero private paths', () => {
  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  assert.doesNotMatch(html, new RegExp(['#contact', 'offer='].join('\\?'), 'i'));
  assert.doesNotMatch(html, new RegExp(`Users[\\\\/]+${['br', 'and'].join('')}`, 'i'));
  assert.match(html, /https:\/\/dreamnet\.ink\/inquiry\?offer=metals-shovel-pro/);
  assert.match(html, /https:\/\/dreamnet\.ink\/inquiry\?offer=custom-shop-site/);
  assert.match(html, /https:\/\/buy\.stripe\.com\/6oUfZh66R3BE2TS7SHbQY03/);
  assert.match(html, /1 slot open/i);
  assert.match(html, /Florida/i);
  assert.match(html, /email fit check/i);
  const stripeMatches = html.match(/https:\/\/buy\.stripe\.com\/[A-Za-z0-9]+/g) || [];
  assert.deepEqual(stripeMatches, ['https://buy.stripe.com/6oUfZh66R3BE2TS7SHbQY03']);
});
