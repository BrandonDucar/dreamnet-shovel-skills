---
name: memfile-gitlake-pin
version: 1.1.0
license: MIT
description: Pins local dreamnet.memfile.check.v1 records and workflow_acceptance.v1 packs inside a tenant's .memfile/ GitLake repo into strictly redacted, hash-only receipts.
---

# MemFile <-> Hydrology / GitLake Pin Skill

Preserve 100% tenant isolation for agency retainers: keep raw client workflow exports, MemFile review notes, and credentials inside the tenant's local `.memfile/` GitLake repository, and emit only a strictly redacted, hash-only `dreamnet.hydrology.memfile-lake-receipt.v1` snapshot.

## Mandatory Gates

1. **Tenant Repo Binding**: Inspect the tenant `.memfile/` Git repository (`git rev-parse HEAD`, `HEAD^{tree}`, blob SHA-1, and file SHA-256) without modifying client files or making network calls.
2. **Fail-Closed MemFile Checks**: Refuse `PASS` (`HOLD`) if `check.status === 'HOLD'`, `recordMatchesPin !== true`, `fileMatches !== true`, or target file SHA-256 does not match `check.incomingSha256`.
3. **Zero-PII Redaction**: Reject real emails (outside `*.example.invalid`), phone numbers, private host paths, or credentials (`PII_OR_SECRET_DETECTED`) and never echo leaked strings into emitted receipts.
4. **Clean Tree Gate**: Refuse dirty GitLake trees (`DIRTY_LAKE_TREE`) unless `--allow-dirty-staging` is explicitly requested and recorded.
5. **Independent Verification**: Verify the emitted receipt via `node bin/proof-gate-cli.mjs --verify-memfile-lake <receipt.json> --lake-dir <dir>`.
