# DreamNet Shovel Skills Pack (`dreamnet-shovel-skills` `v1.1.0`)

Zero-dependency Proof Gate CLI, **`workflow_acceptance.v1`** Evidence Pack & Buyer Sign-Off Verifier, **`MemFile <-> Hydrology / GitLake`** tenant-isolated pin CLI, Goose YAML recipes, portable verification skills, and the **Metals & Goldback Dealer Desk**.

Runs offline on **Node.js `>= 20`** (`0` npm dependencies, `$0.00` API spend, `0` outbound network calls).

---

## Quickstart

### 1. Run the Full Test Suite & Hygiene Audit

```sh
# Run all unit, negative, CLI, bundle, workflow_acceptance, and MemFile GitLake tests
node --test test/*.test.mjs

# Audit the repository for private home paths, secrets, or broken inquiry anchors
node bin/proof-gate-cli.mjs --audit .

# Emit a sample Proof Gate self-check receipt
node bin/proof-gate-cli.mjs
```

### 2. Workflow Acceptance Sprint (`workflow_acceptance.v1`)

Package redacted n8n cutover verification runs into tamper-evident SHA-256 evidence packs (`dreamnet.proofdrop.workflow_acceptance.v1`) and verify two-sided buyer sign-off receipts (`dreamnet.workflow_acceptance.buyer_receipt.v1`) without DocuSign seats or PII leaks:

```sh
# Build & verify a redacted Sprint evidence pack
node bin/proof-gate-cli.mjs --build-sprint-pack examples/lead-check-sprint-run.json --out examples/lead-check-pack.json
node bin/proof-gate-cli.mjs --verify-sprint-pack examples/lead-check-pack.json --now 2026-12-12T12:00:00.000Z

# Issue & verify a buyer acceptance receipt + DreamClose build/handover payloads
node bin/proof-gate-cli.mjs --buyer-accept examples/lead-check-pack.json --acceptance examples/lead-check-acceptance-input.json --out examples/lead-check-buyer-receipt.json
node bin/proof-gate-cli.mjs --verify-buyer-receipt examples/lead-check-buyer-receipt.json --pack examples/lead-check-pack.json --now 2026-12-12T12:00:00.000Z
```

### 3. MemFile <-> Hydrology / GitLake Bridge (`memfile-lake-pin`)

Preserve **100% tenant isolation**: the agency keeps raw client workflows and MemFile check records inside its own local `.memfile/` GitLake repository, and emits only a **strictly redacted, zero-PII, hash-only** `dreamnet.hydrology.memfile-lake-receipt.v1` snapshot bound to exact Git `HEAD` commit + blob hashes:

```sh
# Pin a clean .memfile/ GitLake commit + MemFile check + workflow/pack into a redacted receipt
node bin/proof-gate-cli.mjs --pin-memfile-lake \
  --lake-dir /path/to/tenant/.memfile \
  --check /path/to/tenant/.memfile/result-reference.json \
  --target /path/to/tenant/.memfile/sample-workflow.json \
  --tenant agency-tenant-01 \
  --lake-id primary-memfile-lake \
  --out ./memfile-lake-receipt.json

# Independently verify receipt digest, Proof Drop projection, Law-6 redaction, and live GitLake HEAD/files
node bin/proof-gate-cli.mjs --verify-memfile-lake ./memfile-lake-receipt.json \
  --lake-dir /path/to/tenant/.memfile
```

Fail-closed `HOLD` triggers automatically (exit `1`) if:
- `memfile.check.v1` `status === "HOLD"` (`MEMFILE_STATUS_HOLD`)
- `recordMatchesPin !== true` or `fileMatches !== true`
- Real email/phone/private path/secret appears in metadata (`PII_OR_SECRET_DETECTED`)
- The `.memfile/` GitLake tree has uncommitted or untracked changes without `--allow-dirty-staging` (`DIRTY_LAKE_TREE`)
- The target workflow or `workflow_acceptance.v1` pack fails digest parity or verification

### 4. Metals & Goldback Dealer Desk CLI

```sh
# Emit a labeled manual override buy sheet as JSON
node bin/metals-desk-cli.mjs --gold 2650 --silver 31.5 --platinum 960 --gb-rate 5.35

# Stress-test at -10% and export formula-safe CSV
node bin/metals-desk-cli.mjs --shock -10 --format csv
```

---

## Repository Contents

- `bin/proof-gate-cli.mjs` — Zero-dependency Proof Gate, Hygiene Audit, `workflow_acceptance.v1`, and `--pin-memfile-lake` / `--verify-memfile-lake` CLI.
- `src/workflow-acceptance.mjs` — Canonical `workflow_acceptance.v1` pack builder & verifier, `patch-receipt.v1` integrity check, Law-6 PII/secret scanner, Proof Drop projection, and `DreamClose` checklist adapter.
- `src/memfile-lake-pin.mjs` — Zero-dependency MemFile (`dreamnet.memfile.check.v1`) <-> Hydrology / GitLake (`dreamnet.hydrology.memfile-lake-receipt.v1`) pin builder & verifier.
- `src/metals-engine.mjs` & `bin/metals-desk-cli.mjs` — Offline 6-in-1 Metals & Goldback Dealer Desk with fail-closed `STALE_SPOT_BLOCKED` guard.
- `docs/MEMFILE_HYDROLOGY_GITLAKE_BRIDGE.md` — Tenant-isolated `.memfile/` GitLake architecture & CLI reference.
- `docs/DREAMCLOSE_CHECKLIST_HANDOVER_ADAPTER_SPEC.md` — `DreamClose` `T5->6` & `T7->8` checklist adapter schema spec.
- `recipes/` & `skills/` — Goose 1.37+ YAML recipes & portable `SKILL.md` contracts.
- `scripts/package-cross-runtime-bundle.mjs` — Builds & verifies SHA-256 cross-runtime `agentskills.io` + Goose bundle (`node --test test/*.test.mjs`).
- `examples/` — Synthetic zero-PII `lead-check` Sprint fixtures.
- `public/` — Storefront preview (`index.html`) and Metals Desk UI (`metals-desk.html`).
- `test/` — Positive and negative counterexample test suites (`skills-pack.test.mjs`, `cross-runtime-bundle.test.mjs`, `workflow-acceptance.test.mjs`, `memfile-lake-pin.test.mjs`, `metals-engine.test.mjs`).

## License

MIT — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
