# MemFile <-> Hydrology / GitLake Bridge (`v1.1.0`)

- **Receipt Schema:** `dreamnet.hydrology.memfile-lake-receipt.v1`
- **Upstream Inputs:**
  - Reed's MemFile Wizard check export: `dreamnet.memfile.check.v1`
  - Optional Sprint evidence pack: `dreamnet.proofdrop.workflow_acceptance.v1` (or standalone local workflow file)
  - Tenant-owned local `.memfile/` GitLake repository (`git rev-parse HEAD` + blob SHA-256)
- **Downstream Projection:** Strictly redacted, hash-only `dreamnet.proofdrop.local.v1` + `GIT_RIVERS` receipt ready for cross-session Proof Drop / GitRiver indexing.

---

## 1. Why Tenant Isolation Matters ($1,500–$3,000/mo Agency Retainer Tier)

Agencies running client lead routing, CRM cutovers, and webhook automations cannot upload customer payloads, API credentials, or proprietary workflow JSONs into a shared multi-tenant cloud.

The MemFile <-> Hydrology / GitLake Bridge enforces **100% tenant isolation**:

1. **Tenant owns its own `.memfile/` GitLake repository (`GIT_LAKES`):**
   - Raw client workflow exports, MemFile review notes, rollback copies, and local check exports remain inside the agency/client's isolated `.memfile/` Git repository (`EXTERNAL_OBJECT_STORAGE` / `PRIVATE_LOCAL_EVIDENCE`).
2. **Only redacted, hash-only receipts cross out (`GIT_RIVERS`):**
   - `src/memfile-lake-pin.mjs` binds the local `dreamnet.memfile.check.v1` result and pinned workflow artifact (or `workflow_acceptance.v1` pack) to the exact GitLake commit SHA (`git rev-parse HEAD`), Git tree SHA, blob SHA-1 OID (`git hash-object` / `git ls-tree HEAD`), and file SHA-256 digests.
   - The emitted `dreamnet.hydrology.memfile-lake-receipt.v1` contains **zero** client payloads, **zero** emails/phones, **zero** private host paths, and **zero** credentials—only hashes, non-authority boundaries, and deterministic pass/hold status.
3. **Fail-Closed Verification Gates:**
   - `MEMFILE_STATUS_HOLD`: Refuses `PASS` if `check.status === 'HOLD'`.
   - `MEMFILE_RECORD_PIN_MISMATCH` / `MEMFILE_RECORD_UNPINNED`: Refuses `PASS` if `check.recordMatchesPin !== true`.
   - `MEMFILE_FILE_MISMATCH`: Refuses `PASS` if `check.fileMatches !== true`.
   - `WORKFLOW_DIGEST_MISMATCH` / `MEMFILE_PACK_DIGEST_UNLINKED`: Refuses `PASS` if the local target artifact does not match `check.incomingSha256`.
   - `PII_OR_SECRET_DETECTED`: Recursively scans metadata, check fields, identifiers, and commit subjects for real emails (outside `*.example.invalid`), phone numbers, private user home paths, private network hosts, connection strings, and API tokens/keys—never echoing leaked values into the emitted receipt.
   - `DIRTY_LAKE_TREE`: Refuses `PASS` if the GitLake repository has uncommitted changes or untracked files unless `--allow-dirty-staging` is explicitly supplied (and honestly recorded).

---

## 2. CLI Quickstart

Pin a clean tenant `.memfile/` GitLake commit and check result:

```sh
node bin/proof-gate-cli.mjs --pin-memfile-lake \
  --lake-dir /path/to/tenant-repo/.memfile \
  --check /path/to/tenant-repo/.memfile/result-reference.json \
  --target /path/to/tenant-repo/.memfile/sample-workflow.json \
  --tenant agency-client-01 \
  --lake-id primary-memfile-lake \
  --out ./memfile-lake-receipt.json
```

Independently verify the redacted receipt (offline, or against the live GitLake repository):

```sh
# Offline receipt digest + Proof Drop parity + Law-6 redaction verification
node bin/proof-gate-cli.mjs --verify-memfile-lake ./memfile-lake-receipt.json

# Also verify HEAD commit SHA and on-disk SHA-256 digests against the GitLake repo
node bin/proof-gate-cli.mjs --verify-memfile-lake ./memfile-lake-receipt.json \
  --lake-dir /path/to/tenant-repo/.memfile
```

Pin a `workflow_acceptance.v1` Sprint pack alongside a matching workflow file:

```sh
node bin/proof-gate-cli.mjs --pin-memfile-lake \
  --lake-dir /path/to/tenant-repo/.memfile \
  --check /path/to/tenant-repo/.memfile/result-reference.json \
  --workflow /path/to/tenant-repo/.memfile/sample-workflow.json \
  --pack /path/to/tenant-repo/.memfile/sprint-pack.json \
  --out ./memfile-lake-receipt.json
```

---

## 3. Honest Non-Authority Boundaries

Every emitted `dreamnet.hydrology.memfile-lake-receipt.v1` pins:

- `authorityGranted: false`
- `executionAllowed: false`
- `identityVerified: false`
- `executionVerified: false`
- `liveCrmExecution: false`
- `liveProductionTrafficModified: false`
- `tenantIsolation: "local_gitlake_hash_only"`
- `networkCallsMade: 0`
- `spendUsd: 0`
- `signature: null`

A passing `memfile-lake-receipt.v1` proves cryptographic byte-and-commit binding in a clean local GitLake repository; it never signs a release, authenticates a reviewer, modifies production traffic, or asserts live CRM execution.
