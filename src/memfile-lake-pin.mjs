// DreamNet MemFile <-> Hydrology / GitLake Bridge Adapter (v1.1.0)
// Zero external dependencies. $0.00 spend. Zero network calls.
//
// Connects Reed's MemFile Wizard (`dreamnet.memfile.check.v1`) and `workflow_acceptance.v1`
// inside a tenant-isolated `.memfile/` GitLake repo to a strictly redacted, hash-only
// `dreamnet.hydrology.memfile-lake-receipt.v1` JSON snapshot for GitRiver / Proof Drop indexing.
//
// Honest boundary:
// - Never mutates client data, never makes network calls, never claims `authorityGranted: true`
//   or live CRM execution.
// - Fails closed (`HOLD`) on MemFile HOLD, pin/file mismatch, PII/secrets, or dirty GitLake tree.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  HEX64_RE,
  PROOF_DROP_LOCAL_SCHEMA,
  WORKFLOW_ACCEPTANCE_SCHEMA,
  canonicalJson,
  scanRedactionSafety,
  sha256File,
  sha256Hex,
  stableProofDropStringify,
  verifyWorkflowAcceptancePack,
} from './workflow-acceptance.mjs';

export const MEMFILE_CHECK_SCHEMA = 'dreamnet.memfile.check.v1';
export const MEMFILE_LAKE_RECEIPT_SCHEMA = 'dreamnet.hydrology.memfile-lake-receipt.v1';

export const MEMFILE_CHECK_FIELDS = Object.freeze([
  'schema',
  'syntheticDeclared',
  'checkedAt',
  'status',
  'reasons',
  'fileMatches',
  'recordSha256',
  'expectedRecordSha256',
  'recordMatchesPin',
  'incomingSha256',
  'reviewedSha256',
  'authorityGranted',
  'identityVerified',
  'signature',
  'executionVerified',
  'source',
]);

const GIT_SHA40_RE = /^[a-f0-9]{40}$/;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/;
const SHORT_SECRET_RE = new RegExp(
  [
    '(?:',
    '(?<![A-Za-z0-9_])sk_(?:live|test)_[A-Za-z0-9]{6,}',
    '|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{6,}',
    '|(?<![A-Za-z0-9_])whsec_[A-Za-z0-9_-]{8,}',
    ')',
  ].join(''),
  'i',
);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseIsoMs(iso) {
  if (typeof iso !== 'string' || !iso.trim()) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Scan any metadata, check, or receipt object for Law-6 PII, private paths, or secrets.
 * Never embeds raw matched values in returned findings.
 */
export function scanLakeRedactionSafety(value, { allowSyntheticInvalidEmails = true } = {}) {
  const base = scanRedactionSafety(value, { allowSyntheticInvalidEmails });
  const extra = [];

  function walkShortSecrets(node, pathLabel, ancestors) {
    if (typeof node === 'string') {
      if (SHORT_SECRET_RE.test(node)) {
        extra.push({ rule: 'SECRET_OR_CREDENTIAL', path: pathLabel });
      }
      return;
    }
    if (!node || typeof node !== 'object') return;
    if (ancestors.has(node)) return;
    ancestors.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walkShortSecrets(node[i], `${pathLabel}[${i}]`, ancestors);
      }
    } else {
      for (const k of Object.getOwnPropertyNames(node)) {
        const desc = Object.getOwnPropertyDescriptor(node, k);
        if (desc && Object.hasOwn(desc, 'value')) {
          walkShortSecrets(desc.value, `${pathLabel}.${k}`, ancestors);
        }
      }
    }
    ancestors.delete(node);
  }

  walkShortSecrets(value, '$', new Set());

  const merged = [...base];
  const seen = new Set(base.map((f) => `${f.rule}@${f.path}`));
  for (const f of extra) {
    const key = `${f.rule}@${f.path}`;
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(f);
    }
  }
  return merged;
}

/**
 * Validate `dreamnet.memfile.check.v1` against Reed's exact 16-field schema and
 * fail-closed consistency invariants.
 */
export function validateMemFileCheckRecord(check) {
  const blockers = [];
  if (!isPlainObject(check)) {
    return { ok: false, blockers: ['INVALID_MEMFILE_CHECK_OBJECT'], check: null };
  }

  const keys = Object.keys(check);
  const exactKeys =
    keys.length === MEMFILE_CHECK_FIELDS.length &&
    MEMFILE_CHECK_FIELDS.every((k) => Object.hasOwn(check, k));
  if (!exactKeys) {
    blockers.push('INVALID_MEMFILE_CHECK_FIELDS');
  }
  if (check.schema !== MEMFILE_CHECK_SCHEMA) {
    blockers.push('INVALID_MEMFILE_CHECK_SCHEMA');
  }
  if (typeof check.syntheticDeclared !== 'boolean') {
    blockers.push('INVALID_MEMFILE_SYNTHETIC_FLAG');
  }
  if (parseIsoMs(check.checkedAt) === null) {
    blockers.push('INVALID_MEMFILE_CHECKED_AT');
  }
  if (check.status !== 'REFERENCE_ONLY' && check.status !== 'HOLD') {
    blockers.push('INVALID_MEMFILE_STATUS');
  } else if (check.status === 'HOLD') {
    blockers.push('MEMFILE_STATUS_HOLD');
  }

  if (!Array.isArray(check.reasons) || !check.reasons.every((r) => typeof r === 'string' && r.trim().length > 0)) {
    blockers.push('INVALID_MEMFILE_REASONS');
  }
  if (typeof check.fileMatches !== 'boolean') {
    blockers.push('INVALID_MEMFILE_FILE_MATCHES');
  } else if (check.fileMatches !== true) {
    blockers.push('MEMFILE_FILE_MISMATCH');
  }

  for (const field of ['recordSha256', 'incomingSha256', 'reviewedSha256']) {
    if (typeof check[field] !== 'string' || !HEX64_RE.test(check[field])) {
      blockers.push(`INVALID_MEMFILE_${field.toUpperCase()}`);
    }
  }
  if (
    check.expectedRecordSha256 !== null &&
    (typeof check.expectedRecordSha256 !== 'string' || !HEX64_RE.test(check.expectedRecordSha256))
  ) {
    blockers.push('INVALID_MEMFILE_EXPECTED_RECORD_SHA256');
  }
  if (check.recordMatchesPin !== null && typeof check.recordMatchesPin !== 'boolean') {
    blockers.push('INVALID_MEMFILE_RECORD_MATCHES_PIN');
  } else if (check.recordMatchesPin !== true) {
    blockers.push(check.expectedRecordSha256 === null ? 'MEMFILE_RECORD_UNPINNED' : 'MEMFILE_RECORD_PIN_MISMATCH');
  }

  if (
    check.authorityGranted !== false ||
    check.identityVerified !== false ||
    check.signature !== null ||
    check.executionVerified !== false ||
    check.source !== 'local_unsigned_comparison'
  ) {
    blockers.push('MEMFILE_AUTHORITY_INVARIANT_VIOLATION');
  }

  // Internal cross-field consistency checks (catch tampered check payloads)
  if (
    typeof check.fileMatches === 'boolean' &&
    HEX64_RE.test(String(check.incomingSha256 || '')) &&
    HEX64_RE.test(String(check.reviewedSha256 || ''))
  ) {
    const expectedFileMatch = check.incomingSha256 === check.reviewedSha256;
    if (check.fileMatches !== expectedFileMatch) {
      blockers.push('MEMFILE_CHECK_INCONSISTENT');
    }
  }

  if (check.expectedRecordSha256 === null) {
    if (check.recordMatchesPin === true) {
      blockers.push('MEMFILE_CHECK_INCONSISTENT');
    }
  } else if (
    HEX64_RE.test(String(check.expectedRecordSha256 || '')) &&
    HEX64_RE.test(String(check.recordSha256 || ''))
  ) {
    const expectedPinMatch = check.expectedRecordSha256 === check.recordSha256;
    if (check.recordMatchesPin !== expectedPinMatch) {
      blockers.push('MEMFILE_CHECK_INCONSISTENT');
    }
  }

  if (
    check.status === 'REFERENCE_ONLY' &&
    (check.reasons?.length > 0 || check.fileMatches !== true || check.recordMatchesPin !== true)
  ) {
    blockers.push('MEMFILE_CHECK_STATUS_INCONSISTENT');
  }

  const uniqueBlockers = Array.from(new Set(blockers));
  return {
    ok: uniqueBlockers.length === 0,
    blockers: uniqueBlockers,
    check,
  };
}

function runGit(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trimEnd();
}

/**
 * Inspect a local tenant `.memfile/` GitLake git repository without mutating it.
 */
export function inspectGitLakeRepo(lakeDir) {
  if (typeof lakeDir !== 'string' || !lakeDir.trim()) {
    return { ok: false, blockers: ['MISSING_LAKE_DIR'] };
  }
  const absLake = path.resolve(lakeDir);
  if (!fs.existsSync(absLake) || !fs.statSync(absLake).isDirectory()) {
    return { ok: false, blockers: ['LAKE_DIR_NOT_FOUND'] };
  }

  let inside;
  try {
    inside = runGit(absLake, ['rev-parse', '--is-inside-work-tree']).trim();
  } catch {
    return { ok: false, blockers: ['NOT_A_GITLAKE_REPO'] };
  }
  if (inside !== 'true') {
    return { ok: false, blockers: ['NOT_A_GITLAKE_REPO'] };
  }

  const gitRoot = fs.realpathSync.native(runGit(absLake, ['rev-parse', '--show-toplevel']).trim());
  const realLake = fs.realpathSync.native(absLake);
  const lakeDirRel = (path.relative(gitRoot, realLake) || '.').replace(/\\/g, '/');

  let commitSha = '';
  let treeSha = '';
  try {
    commitSha = runGit(gitRoot, ['rev-parse', 'HEAD']).trim();
    treeSha = runGit(gitRoot, ['rev-parse', 'HEAD^{tree}']).trim();
  } catch {
    return { ok: false, blockers: ['GITLAKE_NO_HEAD_COMMIT'], gitRoot, lakeDirRel };
  }

  if (!GIT_SHA40_RE.test(commitSha) || !GIT_SHA40_RE.test(treeSha)) {
    return { ok: false, blockers: ['GITLAKE_INVALID_HEAD_SHA'], gitRoot, lakeDirRel };
  }

  let headRef = 'DETACHED';
  try {
    const refOut = runGit(gitRoot, ['symbolic-ref', '--quiet', '--short', 'HEAD']).trim();
    if (refOut) headRef = refOut;
  } catch {
    headRef = 'DETACHED';
  }

  let commitSubject = '';
  try {
    commitSubject = runGit(gitRoot, ['log', '-1', '--format=%s']).trim();
  } catch {
    commitSubject = '';
  }

  const porcelain = runGit(gitRoot, ['status', '--porcelain', '--untracked-files=all']);
  const dirtyEntries = porcelain
    ? porcelain
        .split(/\r?\n/)
        .map((line) => line.trimEnd())
        .filter(Boolean)
    : [];

  return {
    ok: true,
    blockers: [],
    gitRoot,
    lakeDirRel,
    commitSha,
    treeSha,
    headRef,
    commitSubject,
    dirtyTree: dirtyEntries.length > 0,
    dirtyFileCount: dirtyEntries.length,
  };
}

function inspectLakeFile(filePath, gitRoot) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
    throw new Error(`LAKE_FILE_MISSING:${path.basename(abs)}`);
  }
  const realFile = fs.realpathSync.native(abs);
  const sha256 = sha256File(realFile);
  const byteLength = fs.statSync(realFile).size;

  const rel = path.relative(gitRoot, realFile).replace(/\\/g, '/');
  const inGitLake = Boolean(rel && !rel.startsWith('..') && !path.isAbsolute(rel));

  let gitBlobSha = null;
  let committedAtHead = false;
  if (inGitLake) {
    try {
      gitBlobSha = runGit(gitRoot, ['hash-object', realFile]).trim();
      const lsTree = runGit(gitRoot, ['ls-tree', 'HEAD', '--', rel]).trim();
      const match = /\bblob\s+([a-f0-9]{40})\b/.exec(lsTree);
      committedAtHead = Boolean(match && match[1] === gitBlobSha);
    } catch {
      gitBlobSha = null;
      committedAtHead = false;
    }
  }

  return {
    absPath: realFile,
    inGitLake,
    relPath: inGitLake ? rel : null,
    sha256,
    byteLength,
    gitBlobSha: GIT_SHA40_RE.test(String(gitBlobSha || '')) ? gitBlobSha : null,
    committedAtHead,
  };
}

function computeReceiptDigest(receipt) {
  const body = { ...receipt };
  delete body.receiptDigest;
  return sha256Hex(canonicalJson(body));
}

function buildProofDropProjection({ tenantId, lakeId, operator, evaluatedAt, status, commitSha, incomingSha256, recordSha256, packDigest }) {
  const core = {
    app: 'Proof Drop',
    proofKind: 'delivery',
    title: `MemFile GitLake Pin: ${tenantId}/${lakeId}`,
    detail: `status=${status}; commit=${commitSha ? commitSha.slice(0, 12) : 'none'}; incoming=${incomingSha256 ? incomingSha256.slice(0, 16) : 'none'}`,
    operator,
    createdAt: evaluatedAt,
    networkTargets: ['base', 'pi-network'],
    schema: PROOF_DROP_LOCAL_SCHEMA,
    profile: {
      scope: 'memfile-gitlake-pin',
      tenantId,
      lakeId,
      gitCommitSha: commitSha || null,
      incomingSha256: incomingSha256 || null,
      recordSha256: recordSha256 || null,
      packDigest: packDigest || null,
    },
  };
  return {
    ...core,
    receiptHash: sha256Hex(stableProofDropStringify(core)),
  };
}

/**
 * Pin a local `dreamnet.memfile.check.v1` and `workflow_acceptance.v1` pack (or standalone workflow file)
 * inside a tenant's `.memfile/` GitLake repository and emit a strictly redacted, hash-only
 * `dreamnet.hydrology.memfile-lake-receipt.v1` receipt ready for GitRiver / Proof Drop indexing.
 *
 * Refuses fail-closed (`status: 'HOLD'`) on:
 *   - MemFile status === 'HOLD' (`MEMFILE_STATUS_HOLD`)
 *   - `recordMatchesPin !== true` (`MEMFILE_RECORD_PIN_MISMATCH` / `MEMFILE_RECORD_UNPINNED`)
 *   - `fileMatches !== true` (`MEMFILE_FILE_MISMATCH`)
 *   - Raw PII or secrets in metadata/check/pack/commit subject (`PII_OR_SECRET_DETECTED`)
 *   - Dirty GitLake repo without `allowDirtyStaging: true` (`DIRTY_LAKE_TREE`)
 *   - Target/pack digest mismatch or failed `workflow_acceptance.v1` verification
 */
export function pinMemFileToGitLake({
  lakeDir,
  checkPath = null,
  checkData = null,
  targetPath = null,
  packPath = null,
  workflowPath = null,
  tenantId = 'tenant-redacted',
  lakeId = 'memfile-gitlake',
  operator = 'hydrology-memfile-pin',
  metadata = null,
  allowDirtyStaging = false,
  nowIso = null,
} = {}) {
  const evaluatedAt = nowIso || new Date().toISOString();
  if (parseIsoMs(evaluatedAt) === null) {
    throw new Error('INVALID_NOW_ISO');
  }

  const blockers = [];
  const addBlocker = (code) => {
    if (code && !blockers.includes(code)) blockers.push(code);
  };

  // 1. Inspect GitLake repo first (no mutations)
  const lakeInfo = inspectGitLakeRepo(lakeDir);
  if (!lakeInfo.ok) {
    for (const b of lakeInfo.blockers) addBlocker(b);
  } else if (lakeInfo.dirtyTree && !allowDirtyStaging) {
    addBlocker('DIRTY_LAKE_TREE');
  }

  // 2. Load MemFile check JSON
  let checkObj = checkData;
  let checkFileInfo = null;
  if (checkPath) {
    const absCheck = path.resolve(checkPath);
    if (!fs.existsSync(absCheck) || !fs.statSync(absCheck).isFile()) {
      addBlocker('MEMFILE_CHECK_FILE_MISSING');
    } else {
      if (lakeInfo.ok) {
        checkFileInfo = inspectLakeFile(absCheck, lakeInfo.gitRoot);
      } else {
        checkFileInfo = {
          absPath: absCheck,
          inGitLake: false,
          relPath: null,
          sha256: sha256File(absCheck),
          byteLength: fs.statSync(absCheck).size,
          gitBlobSha: null,
          committedAtHead: false,
        };
      }
      try {
        checkObj = JSON.parse(fs.readFileSync(absCheck, 'utf8'));
      } catch {
        addBlocker('INVALID_MEMFILE_CHECK_JSON');
      }
    }
  } else if (!checkObj) {
    addBlocker('MISSING_MEMFILE_CHECK');
  }

  // 3. Load target workflow artifact and/or workflow_acceptance.v1 pack
  const resolvedPackInputPath = packPath || null;
  const resolvedWorkflowInputPath = workflowPath || null;
  let effectivePackPath = resolvedPackInputPath;
  let effectiveWorkflowPath = resolvedWorkflowInputPath;

  if (targetPath && !effectivePackPath && !effectiveWorkflowPath) {
    const absTarget = path.resolve(targetPath);
    if (!fs.existsSync(absTarget) || !fs.statSync(absTarget).isFile()) {
      addBlocker('TARGET_FILE_MISSING');
    } else {
      let maybeJson = null;
      try {
        maybeJson = JSON.parse(fs.readFileSync(absTarget, 'utf8'));
      } catch {
        maybeJson = null;
      }
      if (maybeJson && typeof maybeJson === 'object' && maybeJson.schema === WORKFLOW_ACCEPTANCE_SCHEMA) {
        effectivePackPath = absTarget;
      } else {
        effectiveWorkflowPath = absTarget;
      }
    }
  } else if (targetPath && effectivePackPath && !effectiveWorkflowPath) {
    effectiveWorkflowPath = targetPath;
  } else if (targetPath && effectiveWorkflowPath && !effectivePackPath) {
    effectivePackPath = targetPath;
  }

  if (!effectivePackPath && !effectiveWorkflowPath && !blockers.includes('TARGET_FILE_MISSING')) {
    addBlocker('MISSING_TARGET_ARTIFACT');
  }

  let workflowFileInfo = null;
  if (effectiveWorkflowPath) {
    const absWf = path.resolve(effectiveWorkflowPath);
    if (!fs.existsSync(absWf) || !fs.statSync(absWf).isFile()) {
      addBlocker('WORKFLOW_FILE_MISSING');
    } else if (lakeInfo.ok) {
      workflowFileInfo = inspectLakeFile(absWf, lakeInfo.gitRoot);
    } else {
      workflowFileInfo = {
        absPath: absWf,
        inGitLake: false,
        relPath: null,
        sha256: sha256File(absWf),
        byteLength: fs.statSync(absWf).size,
        gitBlobSha: null,
        committedAtHead: false,
      };
    }
  }

  let packObj = null;
  let packFileInfo = null;
  let packVerify = null;
  if (effectivePackPath) {
    const absPack = path.resolve(effectivePackPath);
    if (!fs.existsSync(absPack) || !fs.statSync(absPack).isFile()) {
      addBlocker('WORKFLOW_PACK_FILE_MISSING');
    } else {
      if (lakeInfo.ok) {
        packFileInfo = inspectLakeFile(absPack, lakeInfo.gitRoot);
      } else {
        packFileInfo = {
          absPath: absPack,
          inGitLake: false,
          relPath: null,
          sha256: sha256File(absPack),
          byteLength: fs.statSync(absPack).size,
          gitBlobSha: null,
          committedAtHead: false,
        };
      }
      try {
        packObj = JSON.parse(fs.readFileSync(absPack, 'utf8'));
      } catch {
        addBlocker('INVALID_WORKFLOW_PACK_JSON');
      }
    }
  }

  // 4. Law-6 redaction & PII/secret check across metadata, identifiers, check, pack, and commit subject
  const piiInputs = {
    tenantId,
    lakeId,
    operator,
    metadata: metadata ?? null,
    check: checkObj ?? null,
    pack: packObj ?? null,
    commitSubject: lakeInfo.ok ? lakeInfo.commitSubject : '',
    headRef: lakeInfo.ok ? lakeInfo.headRef : '',
  };
  const piiFindings = scanLakeRedactionSafety(piiInputs);
  if (piiFindings.length > 0) {
    addBlocker('PII_OR_SECRET_DETECTED');
  }

  const safeTenantId =
    typeof tenantId === 'string' && SAFE_ID_RE.test(tenantId) && !scanLakeRedactionSafety(tenantId).length
      ? tenantId
      : 'REDACTED_TENANT_ID';
  const safeLakeId =
    typeof lakeId === 'string' && SAFE_ID_RE.test(lakeId) && !scanLakeRedactionSafety(lakeId).length
      ? lakeId
      : 'REDACTED_LAKE_ID';
  const safeOperator =
    typeof operator === 'string' && SAFE_ID_RE.test(operator) && !scanLakeRedactionSafety(operator).length
      ? operator
      : 'hydrology-memfile-pin';
  if (safeTenantId === 'REDACTED_TENANT_ID' && piiFindings.length === 0) addBlocker('INVALID_TENANT_ID');
  if (safeLakeId === 'REDACTED_LAKE_ID' && piiFindings.length === 0) addBlocker('INVALID_LAKE_ID');

  // 5. Validate MemFile check schema & invariants
  const checkVal = checkObj ? validateMemFileCheckRecord(checkObj) : { ok: false, blockers: [], check: null };
  for (const b of checkVal.blockers) addBlocker(b);

  // 6. Verify workflow_acceptance.v1 pack if supplied
  if (packObj) {
    packVerify = verifyWorkflowAcceptancePack(packObj, {
      baseDir: path.dirname(packFileInfo.absPath),
      nowIso: evaluatedAt,
      requireSignable: true,
    });
    if (!packVerify.ok) {
      addBlocker('WORKFLOW_PACK_INVALID');
      for (const b of packVerify.blockers) {
        addBlocker(`PACK_${b}`);
      }
    }
  }

  // 7. Cross-bind MemFile incomingSha256 against target workflow / pack
  const incomingHex = HEX64_RE.test(String(checkObj?.incomingSha256 || '')) ? checkObj.incomingSha256 : null;
  let matchesMemFileIncoming = false;
  if (incomingHex) {
    if (workflowFileInfo) {
      matchesMemFileIncoming = workflowFileInfo.sha256 === incomingHex;
      if (!matchesMemFileIncoming) {
        addBlocker('WORKFLOW_DIGEST_MISMATCH');
      }
    } else if (packFileInfo && packObj) {
      const pinnedDigests = Object.values(packObj.pinnedFiles || {});
      matchesMemFileIncoming =
        packFileInfo.sha256 === incomingHex ||
        pinnedDigests.includes(incomingHex) ||
        packObj.inputs?.rawInputsDigest === incomingHex ||
        packObj.inputs?.expectedSpecDigest === incomingHex;
      if (!matchesMemFileIncoming) {
        addBlocker('MEMFILE_PACK_DIGEST_UNLINKED');
      }
    }
  }

  const primaryInfo = workflowFileInfo || packFileInfo || null;
  const checkSha = checkFileInfo ? checkFileInfo.sha256 : sha256Hex(canonicalJson(checkObj || {}));
  const status = blockers.length === 0 ? 'PASS' : 'HOLD';

  const safeHeadRef =
    lakeInfo.ok && !scanLakeRedactionSafety(lakeInfo.headRef).length ? lakeInfo.headRef : 'REDACTED_REF';

  const metadataSha256 =
    metadata !== null && metadata !== undefined && piiFindings.length === 0
      ? sha256Hex(canonicalJson(metadata))
      : null;

  const packDigest =
    packObj && HEX64_RE.test(String(packObj?.hashes?.packDigest || ''))
      ? packObj.hashes.packDigest
      : null;

  const receiptBody = {
    schema: MEMFILE_LAKE_RECEIPT_SCHEMA,
    version: '1.1.0',
    layer: 'GIT_LAKES',
    riverTarget: 'GIT_RIVERS',
    tenantId: safeTenantId,
    lakeId: safeLakeId,
    status,
    blockers,
    evaluatedAt,
    redaction: {
      policyVersion: 'law6-redaction.v1',
      hashOnly: true,
      piiScrubbed: piiFindings.length === 0,
      piiFindingsCount: piiFindings.length,
      rawClientDataOmitted: true,
      metadataSha256,
    },
    gitLake: {
      lakeDirRel: lakeInfo.ok ? lakeInfo.lakeDirRel : null,
      commitSha: lakeInfo.ok ? lakeInfo.commitSha : null,
      treeSha: lakeInfo.ok ? lakeInfo.treeSha : null,
      headRef: lakeInfo.ok ? safeHeadRef : null,
      dirtyTree: lakeInfo.ok ? lakeInfo.dirtyTree : null,
      dirtyStagingAllowed: Boolean(allowDirtyStaging),
      checkRelPath: checkFileInfo?.relPath ?? null,
      checkGitBlobSha: checkFileInfo?.gitBlobSha ?? null,
      checkCommittedAtHead: checkFileInfo?.committedAtHead ?? false,
      targetRelPath: primaryInfo?.relPath ?? null,
      targetGitBlobSha: primaryInfo?.gitBlobSha ?? null,
      targetCommittedAtHead: primaryInfo?.committedAtHead ?? false,
    },
    memfileCheck: {
      schema: checkObj?.schema ?? null,
      status: checkObj?.status ?? null,
      checkedAt: checkObj?.checkedAt ?? null,
      syntheticDeclared: typeof checkObj?.syntheticDeclared === 'boolean' ? checkObj.syntheticDeclared : null,
      fileMatches: typeof checkObj?.fileMatches === 'boolean' ? checkObj.fileMatches : null,
      recordMatchesPin: checkObj?.recordMatchesPin ?? null,
      recordSha256: HEX64_RE.test(String(checkObj?.recordSha256 || '')) ? checkObj.recordSha256 : null,
      expectedRecordSha256: HEX64_RE.test(String(checkObj?.expectedRecordSha256 || ''))
        ? checkObj.expectedRecordSha256
        : null,
      incomingSha256: incomingHex,
      reviewedSha256: HEX64_RE.test(String(checkObj?.reviewedSha256 || '')) ? checkObj.reviewedSha256 : null,
      checkFileSha256: checkSha,
      source: checkObj?.source === 'local_unsigned_comparison' ? checkObj.source : null,
    },
    targetArtifact: {
      kind: workflowFileInfo && packFileInfo ? 'workflow_file_and_pack' : packFileInfo ? 'workflow_acceptance_pack' : 'workflow_file',
      sha256: primaryInfo?.sha256 ?? null,
      byteLength: primaryInfo?.byteLength ?? null,
      matchesMemFileIncoming,
      workflowAcceptance: packFileInfo
        ? {
            schema: WORKFLOW_ACCEPTANCE_SCHEMA,
            packFileSha256: packFileInfo.sha256,
            packDigest,
            proofDropReceiptHash: packVerify?.proofDropReceiptHash ?? null,
            verifiedOk: Boolean(packVerify?.ok),
          }
        : null,
    },
    proofDropProjection: buildProofDropProjection({
      tenantId: safeTenantId,
      lakeId: safeLakeId,
      operator: safeOperator,
      evaluatedAt,
      status,
      commitSha: lakeInfo.ok ? lakeInfo.commitSha : null,
      incomingSha256: incomingHex,
      recordSha256: HEX64_RE.test(String(checkObj?.recordSha256 || '')) ? checkObj.recordSha256 : null,
      packDigest,
    }),
    evidenceBoundary: {
      authorityGranted: false,
      executionAllowed: false,
      identityVerified: false,
      executionVerified: false,
      liveCrmExecution: false,
      liveProductionTrafficModified: false,
      tenantIsolation: 'local_gitlake_hash_only',
      networkCallsMade: 0,
      spendUsd: 0,
      signature: null,
    },
  };

  return {
    ...receiptBody,
    receiptDigest: computeReceiptDigest(receiptBody),
  };
}

/**
 * Independently verify a `dreamnet.hydrology.memfile-lake-receipt.v1` JSON snapshot.
 * Optionally cross-checks live disk digests & GitLake `HEAD` when `lakeDir` is provided.
 */
export function verifyMemFileLakeReceipt(receiptOrPath, { lakeDir = null, nowIso = null } = {}) {
  let receipt = receiptOrPath;
  if (typeof receiptOrPath === 'string') {
    const abs = path.resolve(receiptOrPath);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      return { ok: false, verify: false, status: 'HOLD', blockers: ['RECEIPT_FILE_MISSING'] };
    }
    try {
      receipt = JSON.parse(fs.readFileSync(abs, 'utf8'));
    } catch {
      return { ok: false, verify: false, status: 'HOLD', blockers: ['INVALID_RECEIPT_JSON'] };
    }
  }

  if (!isPlainObject(receipt)) {
    return { ok: false, verify: false, status: 'HOLD', blockers: ['INVALID_RECEIPT_OBJECT'] };
  }

  const blockers = [];
  const addBlocker = (code) => {
    if (code && !blockers.includes(code)) blockers.push(code);
  };

  if (receipt.schema !== MEMFILE_LAKE_RECEIPT_SCHEMA) addBlocker('INVALID_RECEIPT_SCHEMA');
  if (receipt.layer !== 'GIT_LAKES') addBlocker('INVALID_HYDROLOGY_LAYER');

  const piiFindings = scanLakeRedactionSafety(receipt);
  if (piiFindings.length > 0 || receipt.redaction?.piiScrubbed !== true || receipt.redaction?.hashOnly !== true) {
    addBlocker('PII_OR_SECRET_DETECTED');
  }

  const expectedDigest = computeReceiptDigest(receipt);
  const receiptDigestMatch =
    typeof receipt.receiptDigest === 'string' &&
    HEX64_RE.test(receipt.receiptDigest) &&
    receipt.receiptDigest === expectedDigest;
  if (!receiptDigestMatch) {
    addBlocker('RECEIPT_DIGEST_MISMATCH');
  }

  // Verify Proof Drop projection parity
  let proofDropOk = false;
  if (isPlainObject(receipt.proofDropProjection)) {
    const { receiptHash, ...pdCore } = receipt.proofDropProjection;
    const recomputedPdHash = sha256Hex(stableProofDropStringify(pdCore));
    proofDropOk =
      pdCore.schema === PROOF_DROP_LOCAL_SCHEMA &&
      pdCore.profile?.gitCommitSha === receipt.gitLake?.commitSha &&
      pdCore.profile?.incomingSha256 === receipt.memfileCheck?.incomingSha256 &&
      pdCore.profile?.recordSha256 === receipt.memfileCheck?.recordSha256 &&
      receiptHash === recomputedPdHash;
  }
  if (!proofDropOk) {
    addBlocker('PROOF_DROP_PROJECTION_MISMATCH');
  }

  // Enforce strict non-authority boundaries
  const eb = receipt.evidenceBoundary || {};
  if (
    eb.authorityGranted !== false ||
    eb.executionAllowed !== false ||
    eb.identityVerified !== false ||
    eb.executionVerified !== false ||
    eb.liveCrmExecution !== false ||
    eb.liveProductionTrafficModified !== false ||
    eb.networkCallsMade !== 0 ||
    eb.spendUsd !== 0 ||
    eb.signature !== null
  ) {
    addBlocker('NON_AUTHORITY_BOUNDARY_VIOLATION');
  }

  if (receipt.status !== 'PASS') {
    addBlocker('RECEIPT_STATUS_NOT_PASS');
    if (Array.isArray(receipt.blockers)) {
      for (const b of receipt.blockers) addBlocker(b);
    }
  } else if (Array.isArray(receipt.blockers) && receipt.blockers.length > 0) {
    addBlocker('NON_EMPTY_BLOCKERS_ON_PASS');
  }

  const mc = receipt.memfileCheck || {};
  if (mc.status !== 'REFERENCE_ONLY') addBlocker('MEMFILE_STATUS_HOLD');
  if (mc.fileMatches !== true) addBlocker('MEMFILE_FILE_MISMATCH');
  if (mc.recordMatchesPin !== true) addBlocker('MEMFILE_RECORD_PIN_MISMATCH');
  if (receipt.targetArtifact?.matchesMemFileIncoming !== true) {
    addBlocker('TARGET_MEMFILE_INCOMING_MISMATCH');
  }

  if (!GIT_SHA40_RE.test(String(receipt.gitLake?.commitSha || ''))) {
    addBlocker('MISSING_GITLAKE_COMMIT_SHA');
  }

  // Optional live GitLake repo verification
  if (lakeDir) {
    const lakeInfo = inspectGitLakeRepo(lakeDir);
    if (!lakeInfo.ok) {
      for (const b of lakeInfo.blockers) addBlocker(b);
    } else {
      if (lakeInfo.commitSha !== receipt.gitLake?.commitSha) {
        addBlocker('GITLAKE_HEAD_MOVED');
      }
      if (lakeInfo.dirtyTree && !receipt.gitLake?.dirtyStagingAllowed) {
        addBlocker('DIRTY_LAKE_TREE');
      }
      if (receipt.gitLake?.targetRelPath) {
        const targetDisk = path.resolve(lakeInfo.gitRoot, receipt.gitLake.targetRelPath);
        const relCheck = path.relative(lakeInfo.gitRoot, targetDisk);
        if (relCheck.startsWith('..') || path.isAbsolute(relCheck) || !fs.existsSync(targetDisk)) {
          addBlocker('TARGET_LAKE_FILE_MISSING');
        } else if (sha256File(targetDisk) !== receipt.targetArtifact?.sha256) {
          addBlocker('TARGET_DISK_SHA256_MISMATCH');
        }
      }
      if (receipt.gitLake?.checkRelPath) {
        const checkDisk = path.resolve(lakeInfo.gitRoot, receipt.gitLake.checkRelPath);
        const relCheck = path.relative(lakeInfo.gitRoot, checkDisk);
        if (relCheck.startsWith('..') || path.isAbsolute(relCheck) || !fs.existsSync(checkDisk)) {
          addBlocker('CHECK_LAKE_FILE_MISSING');
        } else if (sha256File(checkDisk) !== receipt.memfileCheck?.checkFileSha256) {
          addBlocker('CHECK_DISK_SHA256_MISMATCH');
        }
      }
    }
  }

  const evaluatedAt = nowIso || new Date().toISOString();
  const ok = blockers.length === 0;
  return {
    ok,
    verify: ok,
    status: ok ? 'PASS' : 'HOLD',
    blockers,
    receiptDigestMatch,
    proofDropOk,
    receiptDigest: receipt.receiptDigest || null,
    gitCommitSha: receipt.gitLake?.commitSha || null,
    evaluatedAt,
  };
}
