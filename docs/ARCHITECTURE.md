# Architecture

A zero-dependency pack of proof-gated agent skills and CLIs. The design rule
throughout: a claim ships with a receipt a third party can re-verify offline,
and every verifier fails closed on tampered or incomplete evidence.

```mermaid
flowchart LR
  A[Agent work / sprint] --> B[Evidence pack builder]
  B --> C[Canonical JSON + SHA-256 pins]
  C --> D[Independent verifier]
  D -->|valid| E[Buyer acceptance receipt]
  D -->|tampered / PII / broken anchor| F[Fail-closed rejection]
```

## Components

- `bin/proof-gate-cli.mjs` — Proof Gate CLI: hygiene audit,
  `workflow_acceptance.v1` pack build/verify, and MemFile/GitLake pin and
  verify commands.
- `src/workflow-acceptance.mjs` — canonical `workflow_acceptance.v1` pack
  builder and verifier, `patch-receipt.v1` integrity check, PII/secret
  scanner, Proof Drop projection, DreamClose checklist adapter.
- `src/memfile-lake-pin.mjs` — MemFile to Hydrology/GitLake pin builder and
  verifier with redacted receipts.
- `src/metals-engine.mjs` + `bin/metals-desk-cli.mjs` — offline metals dealer
  desk with a fail-closed stale-spot guard and formula-safe CSV export.
- `skills/` and `recipes/` — portable `SKILL.md` contracts and Goose YAML
  recipes that wrap the same CLIs for other agent runtimes.
- `scripts/package-cross-runtime-bundle.mjs` — builds and verifies the
  SHA-256 cross-runtime bundle.
- `examples/` — synthetic, zero-PII sprint fixtures used by the tests.

## Verification

`npm test` runs the positive and negative counterexample suites in `test/`
(skills pack, cross-runtime bundle, workflow acceptance, MemFile lake pin,
metals engine) with Node's built-in test runner. No npm dependencies.
CI runs the same suite on every push and pull request.

## Boundaries

Offline and deterministic by design: no network calls, no credentials, no
private data in fixtures or receipts. Redaction is applied before any
receipt is emitted, and the hygiene audit scans the repository itself for
private paths, secrets, or broken anchors.
