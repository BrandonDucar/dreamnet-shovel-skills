// Metals & Goldback Dealer Desk CLI (v1.0.0)
// Zero-dependency runner for Goldback valuation, dealer buy-sheet generation,
// spot-shock simulation, and formula-safe CSV export with fail-closed staleness checks.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateDealerBuySheet, exportBuySheetCsv } from '../src/metals-engine.mjs';

function parseArgs(argv) {
  const opts = {
    mode: 'MANUAL_DEALER_OVERRIDE',
    provider: 'Manual-Dealer-Desk',
    observedAt: new Date().toISOString(),
    gold: 2650,
    silver: 31.5,
    platinum: 960,
    gbRate: undefined,
    shock: 0,
    maxAge: 900,
    format: 'json',
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => argv[++i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--mode') opts.mode = next();
    else if (arg === '--provider') opts.provider = next();
    else if (arg === '--observed-at') opts.observedAt = next();
    else if (arg === '--gold') opts.gold = Number(next());
    else if (arg === '--silver') opts.silver = Number(next());
    else if (arg === '--platinum') opts.platinum = Number(next());
    else if (arg === '--gb-rate') opts.gbRate = Number(next());
    else if (arg === '--shock') opts.shock = Number(next());
    else if (arg === '--max-age') opts.maxAge = Number(next());
    else if (arg === '--format') opts.format = next();
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

function printHelp() {
  console.log([
    'Usage: node bin/metals-desk-cli.mjs [options]',
    '',
    'Options:',
    '  --mode <MANUAL_DEALER_OVERRIDE|LIVE_FEED>  Spot mode (default: MANUAL_DEALER_OVERRIDE)',
    '  --provider <name>                          Spot provider label',
    '  --observed-at <ISO-8601>                   Observation timestamp (required for LIVE_FEED)',
    '  --gold <usd/oz>                            Gold spot price (default: 2650)',
    '  --silver <usd/oz>                          Silver spot price (default: 31.5)',
    '  --platinum <usd/oz>                        Platinum spot price (default: 960)',
    '  --gb-rate <usd>                            Optional 1-Goldback retail exchange rate',
    '  --shock <pct>                              Spot shock percentage (default: 0)',
    '  --max-age <seconds>                        Freshness limit for LIVE_FEED (default: 900)',
    '  --format <json|csv>                        Output format (default: json)',
    '  --help                                     Show this help message',
  ].join('\n'));
}

export function runMetalsCli(argv) {
  const opts = parseArgs(argv);
  if (opts.help) {
    printHelp();
    return 0;
  }
  const sheet = generateDealerBuySheet(
    {
      provider: opts.provider,
      mode: opts.mode,
      observedAt: opts.observedAt,
      goldUsdPerOz: opts.gold,
      silverUsdPerOz: opts.silver,
      platinumUsdPerOz: opts.platinum,
    },
    {
      goldbackExchangeRateUsd: opts.gbRate,
      shockPct: opts.shock,
      maxAgeSeconds: opts.maxAge,
    },
  );
  if (!sheet.ok) {
    console.error(JSON.stringify(sheet, null, 2));
    return 1;
  }
  if (opts.format === 'csv') {
    console.log(exportBuySheetCsv(sheet));
  } else if (opts.format === 'json') {
    console.log(JSON.stringify(sheet, null, 2));
  } else {
    console.error(JSON.stringify({ ok: false, error: { status: 'INVALID_FORMAT', reason: `Unsupported format: ${opts.format}` } }));
    return 2;
  }
  return 0;
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  try {
    process.exit(runMetalsCli(process.argv.slice(2)));
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: { status: 'CLI_ERROR', reason: err.message } }));
    process.exit(2);
  }
}
