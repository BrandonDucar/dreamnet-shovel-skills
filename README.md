# Metals & Goldback Dealer Desk (`dreamnet-shovel-bundle-v1`)

Offline-first 6-in-1 precious-metals & Goldback valuation suite: fractional Goldback calculator, premium-over-melt check, dealer buy-sheet generator, ±spot shockwave simulator, and formula-safe CSV exporter.

## Quickstart

Requires Node.js `>= 20` (zero npm dependencies).

```sh
# Run unit + negative + CLI tests
node --test test/*.test.mjs

# Emit a labeled manual override buy sheet as JSON
node bin/metals-desk-cli.mjs --gold 2650 --silver 31.5 --platinum 960 --gb-rate 5.35

# Stress-test at -10% and export formula-safe CSV
node bin/metals-desk-cli.mjs --shock -10 --format csv

# Verify stale LIVE_FEED fails closed (exits 1)
node bin/metals-desk-cli.mjs --mode LIVE_FEED --provider Kitco --observed-at 2020-01-01T00:00:00Z
```

## License

MIT — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
