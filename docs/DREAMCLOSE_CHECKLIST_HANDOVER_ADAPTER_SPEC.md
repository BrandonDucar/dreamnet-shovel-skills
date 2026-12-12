# DreamClose Checklist & Handover Schema Adapter Specification (`T5->6` & `T7->8`)

- **Adapter Schema**: `dreamclose.workflow_acceptance_adapter.v1`
- **Target Organ**: `D:/DreamNet/repos/unlock-services/dreamclose/src/index.ts` (current `main` commit `d57b3cdd879703eb5588f7654a7f42b7851ff41d`; complementary to Option A provenance in `DN-PRODUCTION-TRUTH-02`)
- **Upstream Producer**: `dreamnet-skills-pack-v1` (`src/workflow-acceptance.mjs`, schemas `dreamnet.proofdrop.workflow_acceptance.v1` + `dreamnet.workflow_acceptance.buyer_receipt.v1`)
- **Purpose**: Close transitions **`T5->6` (`DreamClose -> Delivery Evidence`)**, **`T6->7` (`Delivery Evidence -> Independent Verification`)**, and **`T7->8` (`Verification -> Customer Acceptance`)** identified in `D:/DreamNet/scratch/prod-truth-02/REVENUE_INFRA_TRACE.md` without introducing a new CRM, customer login portal, or payment processor.

---

## 1. Existing `DreamClose` Gaps Closed by This Adapter

1. **`T5->6` Missing Artifact Digest on `build` (`src/index.ts:1280-1310`)**:
   - Current behavior: `POST /closes/:id/checklist` accepts only `{ step, note }`, leaving zero cryptographic link between the `build` checklist step and the delivered Sprint evidence pack.
   - Required extension: Accept optional `evidence` on `step === 'build'`:
     ```ts
     evidence?: {
       sha256: string;      // 64 lowercase hex (pack.hashes.packDigest)
       schema: string;      // "dreamnet.proofdrop.workflow_acceptance.v1"
       artifactRef: string; // e.g. "proofdrop:<proofDropReceiptHash>"
     }
     ```
   - Fail closed `HTTP 400` (`INVALID_BUILD_EVIDENCE`) if `evidence` is provided with malformed `sha256` or missing `schema`/`artifactRef`. Persist onto `CloseState.evidence` and inside the `close.checklist` envelope payload.

2. **`T7->8` Unilateral Seller `handover` (`src/index.ts:1322-1343`)**:
   - Current behavior: `POST /closes/:id/checklist { step: "handover" }` sets `state.status = 'complete'` using only `INBOUND_API_KEY`, with zero proof that the buyer accepted the delivered artifact hash.
   - Required extension: Accept `buyerAcceptance` on `step === 'handover'` (enforced when `state.evidence !== null`, preserving backward compatibility for legacy closes without `evidence`):
     ```ts
     buyerAcceptance?: {
       acceptedByName: string;
       acceptedAt: string; // ISO-8601 UTC
       evidencePackSha256: string; // 64 lowercase hex
       confirmationChannel: 'email' | 'signed_pdf' | 'in_person';
       confirmationRefDigest: string; // 64 lowercase hex SHA-256 of signed PDF/email ref
       acceptanceReceiptId?: string;  // 64 lowercase hex from dreamnet.workflow_acceptance.buyer_receipt.v1
     }
     ```
   - Fail closed:
     - `HTTP 409` (`MISSING_BUILD_EVIDENCE_ON_CLOSE`) if `buyerAcceptance` is supplied when `state.evidence` is missing.
     - `HTTP 409` (`EVIDENCE_DIGEST_MISMATCH`) if `buyerAcceptance.evidencePackSha256 !== state.evidence.sha256`.
     - `HTTP 400` (`INVALID_BUYER_CONFIRMATION_REF` / `INVALID_BUYER_ACCEPTANCE_METADATA`) if channel, digest, timestamp, or name is invalid.
   - Persist onto `CloseState.buyerAcceptance` and inside the `close.checklist` (`handover`) receipt envelope.

3. **Single-Payment `$2,500` Sprint Schedule (`src/index.ts:974-975, 769-780`)**:
   - Current behavior: `POST /handoff` hardcodes `deposit1Amount = price / 2` and `deposit2Amount = price / 2`, which rejects `$2,500` single-payment Sprint sessions (`400 amount-mismatch`) and blocks `handover` on missing `deposit_2`.
   - Required extension: Support `paymentSchedule: 'single' | 'split_50_50'` (default `'split_50_50'`). When `'single'`, set `deposit1Amount = price`, `deposit2Amount = 0`, and skip `deposit_2` / `deposits['2']` checks in `checklistMissing()` and `semanticChecks()`.

---

## 2. Deterministic Validation Reference

`src/workflow-acceptance.mjs` exports `validateDreamCloseChecklistTransition(closeState, checklistBody)` and `issueBuyerAcceptanceReceipt(...)` which emits exact `dreamClosePayloads.buildChecklistRequest` and `dreamClosePayloads.handoverChecklistRequest` objects ready to `POST` to `/closes/:id/checklist` after Option A provenance lands.
