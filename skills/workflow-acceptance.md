---
name: workflow-acceptance
version: 1.0.0
license: MIT
description: Packages redacted n8n Workflow Acceptance Sprint runs into SHA-256-pinned Proof Drop packs, blocks PII/stale approvals, and emits buyer-signable acceptance receipts for DreamClose.
---

# Workflow Acceptance Sprint Pack & Buyer Verifier

Use this contract when closing a `$2,500` Workflow Acceptance Sprint without manual screenshot review or PII leaks.

## Mandatory Gates

1. **Redacted Input & Policy Pin**: Every pack (`dreamnet.proofdrop.workflow_acceptance.v1`) must include `redactionPolicy` (`piiScrubbed: true`, bounded `retentionDays`, `policySha256`) and pass recursive PII/secret scanning (emails outside `*.example.invalid`, phone numbers, private paths, LAN/VPN IPs, API keys).
2. **Sub-Artifact SHA-256 Binding**: Pin `inputsSha256`, `diffSha256` (optionally linked to a verified `patch-receipt.v1` `receipt_id`), `testResultsSha256`, `redactionPolicySha256`, `packDigest`, and `proofDropProjection.receiptHash` (`dreamnet.proofdrop.local.v1`).
3. **Fail-Closed Stale / Hold Enforcement**: Expired approvals (`now > expiresAt`), unbounded windows (`> 30d`), failing tests, or missing negative counterexamples force `HOLD` and block buyer acceptance issuance.
4. **Two-Sided Buyer Sign-Off**: `issueBuyerAcceptanceReceipt` requires `evidencePackSha256 === pack.hashes.packDigest`, a valid `confirmationChannel` (`email | signed_pdf | in_person`), and a 64-hex `confirmationRefDigest`, emitting exact `build` and `handover` checklist payloads (`409 EVIDENCE_DIGEST_MISMATCH` on drift).
