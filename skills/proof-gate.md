---
name: proof-gate
version: 1.0.0
license: MIT
description: Refuses PASS until real tests, at least one fail-closed negative test, and SHA-256 digests pass cleanly.
---

# Proof Gate Skill

Never report a task as complete from static inspection or happy-path output alone.

## Mandatory Gates

1. **Real Command Execution**: Run the actual test suite and record exact pass/fail/skip counts and exit codes.
2. **Negative Counterexample Required**: Include at least one negative test proving invalid, stale, unauthorized, or tampered input **fails closed**.
3. **Evidence Grading**: Label claims strictly using `ALLOWED_EVIDENCE_LEVELS`:
   - `DECLARED` — documented in code/config only
   - `CODE-VERIFIED` — unit/mock tests executed
   - `RUNTIME-VERIFIED` — full runtime or clean-room execution observed
   - `EXTERNALLY-VERIFIED` — third-party or live target verified
   - `PROPOSED` / `UNKNOWN` — unverified or planned
4. **Tamper-Evident Receipt**: Run `node bin/proof-gate-cli.mjs --audit .` and verify receipts with `--verify <receipt.json>`.
5. **Visual Eye-Check**: For UI changes, capture desktop (`1440x900`) and mobile (`390x844`) screenshots before marking `visualCheckedByEye: true`.
