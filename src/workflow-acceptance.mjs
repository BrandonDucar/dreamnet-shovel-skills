// DreamNet Workflow Acceptance Evidence Pack & Buyer Sign-Off Verifier (v1.0.0)
// Crosses:
//   - Ducar $2,500 Workflow Acceptance Sprint (`lead-check` / n8n cutover / receiving-path-workbench)
//   - Proof Drop (`dreamnet.proofdrop.local.v1`) + Proof Gate (`dreamnet.proof-gate.v1`)
//   - Patch Receipt (`patch-receipt.v1`)
//   - DreamClose (`dreamclose.workflow_acceptance_adapter.v1` T5->6 build / T7->8 handover gates)
// Zero external dependencies. $0.00 spend. Fail-closed on tampering, missing redaction, PII, or stale expiry.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function canonicalValue(val) {
  if (Array.isArray(val)) return val.map(canonicalValue);
  if (val && typeof val === 'object') {
    const out = {};
    for (const k of Object.keys(val).sort()) {
      if (val[k] !== undefined) out[k] = canonicalValue(val[k]);
    }
    return out;
  }
  return val;
}

export function canonicalJson(obj) {
  return JSON.stringify(canonicalValue(obj));
}

export function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export const WORKFLOW_ACCEPTANCE_SCHEMA = 'dreamnet.proofdrop.workflow_acceptance.v1';
export const BUYER_ACCEPTANCE_SCHEMA = 'dreamnet.workflow_acceptance.buyer_receipt.v1';
export const PROOF_DROP_LOCAL_SCHEMA = 'dreamnet.proofdrop.local.v1';
export const PATCH_RECEIPT_SCHEMA = 'patch-receipt.v1';
export const DREAMCLOSE_ADAPTER_SCHEMA = 'dreamclose.workflow_acceptance_adapter.v1';

export const MAX_APPROVAL_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
export const CLOCK_BACKWARDS_TOLERANCE_MS = 60 * 1000;
export const CONFIRMATION_CHANNELS = new Set(['email', 'signed_pdf', 'in_person']);
export const HEX64_RE = /^[a-f0-9]{64}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const PRIVATE_WIN_USER_RE = new RegExp(`(?:[A-Za-z]:[\\\\/]+Users[\\\\/]+(?!example\\b)[A-Za-z0-9._-]+|file:\\/\\/)`, 'i');
const PRIVATE_POSIX_USER_RE = /(?<![A-Za-z0-9_])(?:\/Users\/|\/home\/)(?!example\b)[A-Za-z0-9._-]+/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SYNTHETIC_EMAIL_HOST_RE = /@(?:[A-Za-z0-9-]+\.)*example\.invalid$/i;
const E164_PHONE_RE = /\+\d{10,15}\b/;
const US_PHONE_RE = /(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/;
const PRIVATE_HOST_RE = /\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b/i;
const CONN_STR_RE = /(?:postgres(?:ql)?:\/\/|redis:\/\/|nats:\/\/|mongodb(?:\+srv)?:\/\/)/i;
const ENV_FILE_RE = /(?:^|[\\/\s])\.env(?:\.|$|[\\/\s])/i;
const SECRET_RE = new RegExp(
  [
    '(?:',
    '(?<![A-Za-z0-9_])sk_(?:live|test)_[A-Za-z0-9]{16,}',
    '|(?<![A-Za-z0-9_])sk-(?:proj-|ant-api\\d+-)[A-Za-z0-9_-]{20,}',
    '|(?<![A-Za-z0-9_])whsec_[A-Za-z0-9_-]{16,}',
    '|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}',
    '|(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}',
    '|(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{16,}',
    '|(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}',
    '|-----BEGIN [A-Z ]*PRIVATE KEY-----',
    '|\\bBearer\\s+[A-Za-z0-9._-]{24,}',
    '|(?:api[_-]?key|secret|password|private[_-]?key|access[_-]?token|refresh[_-]?token)\\s*[:=]\\s*[^\\s,;]{6,}',
    ')',
  ].join(''),
  'i',
);

export function sha256Hex(value) {
  const bytes = typeof value === 'string' || Buffer.isBuffer(value) ? value : canonicalJson(value);
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function stableProofDropStringify(value) {
  if (Array.isArray(value)) return `[${value.map(stableProofDropStringify).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .filter((key) => value[key] !== undefined)
      .map((key) => `${JSON.stringify(key)}:${stableProofDropStringify(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

export function computePatchReceiptId(receipt) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    throw new TypeError('patchReceipt must be a plain object');
  }
  const body = {};
  for (const k of Object.keys(receipt)) {
    if (k !== 'receipt_id' && k !== 'signature') {
      body[k] = receipt[k];
    }
  }
  return sha256Hex(canonicalJson(body));
}

export function verifyPatchReceiptIntegrity(patchReceipt) {
  const blockers = [];
  if (!patchReceipt || typeof patchReceipt !== 'object' || Array.isArray(patchReceipt)) {
    return { ok: false, blockers: ['INVALID_PATCH_RECEIPT_OBJECT'] };
  }
  if (patchReceipt.schema !== PATCH_RECEIPT_SCHEMA) blockers.push('INVALID_PATCH_RECEIPT_SCHEMA');
  if (patchReceipt.status !== 'issued') blockers.push('PATCH_RECEIPT_NOT_ISSUED');
  if (!HEX64_RE.test(String(patchReceipt.diff_sha256 || ''))) blockers.push('INVALID_PATCH_DIFF_SHA256');
  if (!HEX64_RE.test(String(patchReceipt.receipt_id || ''))) {
    blockers.push('INVALID_PATCH_RECEIPT_ID');
  } else {
    const recomputed = computePatchReceiptId(patchReceipt);
    if (recomputed !== patchReceipt.receipt_id) {
      blockers.push('PATCH_RECEIPT_ID_MISMATCH');
    }
  }
  return {
    ok: blockers.length === 0,
    blockers,
    receiptId: patchReceipt.receipt_id || null,
    diffSha256: patchReceipt.diff_sha256 || null,
  };
}

export function scanRedactionSafety(value, { allowSyntheticInvalidEmails = true } = {}) {
  const findings = [];

  function inspectString(str, pathLabel) {
    EMAIL_RE.lastIndex = 0;
    let m;
    while ((m = EMAIL_RE.exec(str)) !== null) {
      if (allowSyntheticInvalidEmails && SYNTHETIC_EMAIL_HOST_RE.test(m[0])) continue;
      findings.push({ rule: 'PII_EMAIL_ADDRESS', path: pathLabel });
      break;
    }
    if (E164_PHONE_RE.test(str) || US_PHONE_RE.test(str)) {
      findings.push({ rule: 'PII_PHONE_NUMBER', path: pathLabel });
    }
    if (PRIVATE_WIN_USER_RE.test(str) || PRIVATE_POSIX_USER_RE.test(str)) {
      findings.push({ rule: 'PRIVATE_HOME_PATH', path: pathLabel });
    }
    if (PRIVATE_HOST_RE.test(str)) {
      findings.push({ rule: 'PRIVATE_NETWORK_HOST', path: pathLabel });
    }
    if (CONN_STR_RE.test(str)) {
      findings.push({ rule: 'CONNECTION_STRING', path: pathLabel });
    }
    if (ENV_FILE_RE.test(str)) {
      findings.push({ rule: 'ENVIRONMENT_FILE_REF', path: pathLabel });
    }
    if (SECRET_RE.test(str)) {
      findings.push({ rule: 'SECRET_OR_CREDENTIAL', path: pathLabel });
    }
  }

  function walk(node, pathLabel, ancestors) {
    if (typeof node === 'string') {
      inspectString(node, pathLabel);
      return;
    }
    if (node === null || node === undefined || typeof node === 'boolean') return;
    if (typeof node === 'number') {
      if (!Number.isFinite(node)) {
        findings.push({ rule: 'NON_FINITE_NUMBER', path: pathLabel });
      }
      return;
    }
    if (typeof node !== 'object') {
      findings.push({ rule: 'UNSUPPORTED_VALUE_TYPE', path: pathLabel });
      return;
    }
    if (ancestors.has(node)) {
      findings.push({ rule: 'CYCLIC_OBJECT', path: pathLabel });
      return;
    }
    if (Object.getOwnPropertySymbols(node).length > 0) {
      findings.push({ rule: 'SYMBOL_KEYS_FORBIDDEN', path: pathLabel });
      return;
    }
    const isArr = Array.isArray(node);
    if (!isArr && ![Object.prototype, null].includes(Object.getPrototypeOf(node))) {
      findings.push({ rule: 'UNSAFE_PROTOTYPE', path: pathLabel });
      return;
    }
    ancestors.add(node);
    if (isArr) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${pathLabel}[${i}]`, ancestors);
      }
    } else {
      for (const k of Object.getOwnPropertyNames(node)) {
        if (FORBIDDEN_KEYS.has(k)) {
          findings.push({ rule: 'FORBIDDEN_PROTO_KEY', path: `${pathLabel}.${k}` });
          continue;
        }
        const desc = Object.getOwnPropertyDescriptor(node, k);
        if (!desc || !Object.hasOwn(desc, 'value')) {
          findings.push({ rule: 'ACCESSOR_PROPERTY_FORBIDDEN', path: `${pathLabel}.${k}` });
          continue;
        }
        walk(desc.value, `${pathLabel}.${k}`, ancestors);
      }
    }
    ancestors.delete(node);
  }

  walk(value, '$', new Set());
  return findings;
}

function assertCleanObjectInput(obj, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`INVALID_${label.toUpperCase()}_OBJECT`);
  }
  const findings = scanRedactionSafety(obj);
  if (findings.length > 0) {
    const codes = Array.from(new Set(findings.map((f) => f.rule))).join(',');
    throw new Error(`REDACTION_SAFETY_VIOLATION:${label}:${codes}`);
  }
}

function requireNonEmptyString(value, code) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(code);
  }
  return value.trim();
}

function parseIsoMs(iso) {
  if (typeof iso !== 'string' || !iso.trim()) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

function normalizeRedactionPolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('MISSING_REDACTION_POLICY');
  }
  if (policy.piiScrubbed !== true) {
    throw new Error('REDACTION_PII_NOT_SCRUBBED');
  }
  const policyVersion = requireNonEmptyString(policy.policyVersion, 'MISSING_REDACTION_POLICY_VERSION');
  const scrubbedFieldClasses = Array.isArray(policy.scrubbedFieldClasses)
    ? policy.scrubbedFieldClasses.map((x) => requireNonEmptyString(x, 'INVALID_SCRUBBED_FIELD_CLASS')).sort()
    : [];
  if (scrubbedFieldClasses.length === 0) {
    throw new Error('EMPTY_SCRUBBED_FIELD_CLASSES');
  }
  const retentionDays = policy.retentionDays ?? 30;
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 90) {
    throw new Error('INVALID_REDACTION_RETENTION_DAYS');
  }
  const core = {
    policyVersion,
    piiScrubbed: true,
    allowSyntheticInvalidDomainsOnly: policy.allowSyntheticInvalidDomainsOnly !== false,
    scrubbedFieldClasses,
    retentionDays,
  };
  const policySha256 = sha256Hex(core);
  if (policy.policySha256 !== undefined && policy.policySha256 !== policySha256) {
    throw new Error('REDACTION_POLICY_DIGEST_MISMATCH');
  }
  return { ...core, policySha256 };
}

function pinBaseDirFiles(filePaths, baseDir) {
  if (!Array.isArray(filePaths) || filePaths.length === 0) return {};
  if (!baseDir) throw new Error('BASE_DIR_REQUIRED_FOR_PINNED_FILES');
  const absBase = path.resolve(baseDir);
  const pinned = {};
  for (const rel of [...filePaths].sort()) {
    const cleanRel = requireNonEmptyString(rel, 'INVALID_PINNED_FILE_PATH').replace(/\\/g, '/');
    const resolved = path.resolve(absBase, cleanRel);
    const relativeBack = path.relative(absBase, resolved);
    if (relativeBack.startsWith('..') || path.isAbsolute(relativeBack)) {
      throw new Error(`FILE_PATH_ESCAPES_BASE:${cleanRel}`);
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      throw new Error(`PINNED_FILE_MISSING:${cleanRel}`);
    }
    pinned[cleanRel] = sha256File(resolved);
  }
  return pinned;
}

export function buildWorkflowAcceptancePack(input, { baseDir = null, nowIso = null } = {}) {
  assertCleanObjectInput(input, 'sprintInput');

  const sprintId = requireNonEmptyString(input.sprintId, 'MISSING_SPRINT_ID');
  const workflowName = requireNonEmptyString(input.workflowName, 'MISSING_WORKFLOW_NAME');
  const offerUrl = requireNonEmptyString(input.offerUrl || 'https://ducar-decision-audit.pages.dev/workflow-acceptance/lead-check/', 'MISSING_OFFER_URL');
  const environment = input.environment || 'synthetic_rehearsal';
  if (!['synthetic_rehearsal', 'client_staging_redacted'].includes(environment)) {
    throw new Error('INVALID_ENVIRONMENT');
  }

  const issuedAt = input.issuedAt || nowIso || new Date().toISOString();
  const issuedMs = parseIsoMs(issuedAt);
  if (issuedMs === null) throw new Error('INVALID_ISSUED_AT');
  const expiresAt = input.expiresAt || new Date(issuedMs + 14 * 24 * 60 * 60 * 1000).toISOString();
  const expiresMs = parseIsoMs(expiresAt);
  if (expiresMs === null || expiresMs <= issuedMs || expiresMs - issuedMs > MAX_APPROVAL_WINDOW_MS) {
    throw new Error('INVALID_EXPIRY_WINDOW');
  }

  const redactionPolicy = normalizeRedactionPolicy(input.redactionPolicy);

  if (!input.inputs || typeof input.inputs !== 'object' || Array.isArray(input.inputs)) {
    throw new Error('MISSING_INPUTS_BLOCK');
  }
  const inputsBlock = {
    workflowId: requireNonEmptyString(input.inputs.workflowId, 'MISSING_WORKFLOW_ID'),
    baselineVersion: requireNonEmptyString(input.inputs.baselineVersion, 'MISSING_BASELINE_VERSION'),
    targetVersion: requireNonEmptyString(input.inputs.targetVersion, 'MISSING_TARGET_VERSION'),
    expectedSpecDigest: HEX64_RE.test(String(input.inputs.expectedSpecDigest || ''))
      ? input.inputs.expectedSpecDigest
      : sha256Hex(input.inputs.expectedSpec ?? input.inputs),
    leadCheckReports: Array.isArray(input.inputs.leadCheckReports) ? input.inputs.leadCheckReports : [],
    rawInputsDigest: HEX64_RE.test(String(input.inputs.rawInputsDigest || ''))
      ? input.inputs.rawInputsDigest
      : sha256Hex(input.inputs),
  };

  if (!input.diff || typeof input.diff !== 'object' || Array.isArray(input.diff)) {
    throw new Error('MISSING_DIFF_BLOCK');
  }
  let patchReceiptRef = null;
  if (input.diff.patchReceipt) {
    const prCheck = verifyPatchReceiptIntegrity(input.diff.patchReceipt);
    if (!prCheck.ok) {
      throw new Error(`INVALID_PATCH_RECEIPT:${prCheck.blockers.join(',')}`);
    }
    patchReceiptRef = {
      schema: PATCH_RECEIPT_SCHEMA,
      receiptId: input.diff.patchReceipt.receipt_id,
      baseSha: input.diff.patchReceipt.base_sha,
      headSha: input.diff.patchReceipt.head_sha,
      diffSha256: input.diff.patchReceipt.diff_sha256,
      signed: Boolean(input.diff.patchReceipt.signed),
    };
  }

  const diffSha256Value = input.diff.diffSha256 || patchReceiptRef?.diffSha256;
  if (!HEX64_RE.test(String(diffSha256Value || ''))) {
    throw new Error('INVALID_DIFF_SHA256');
  }
  const diffBlock = {
    summary: requireNonEmptyString(input.diff.summary, 'MISSING_DIFF_SUMMARY'),
    baseRef: requireNonEmptyString(input.diff.baseRef || patchReceiptRef?.baseSha || 'baseline', 'MISSING_DIFF_BASE_REF'),
    headRef: requireNonEmptyString(input.diff.headRef || patchReceiptRef?.headSha || 'target', 'MISSING_DIFF_HEAD_REF'),
    diffSha256: diffSha256Value,
    filesChangedCount: Number.isInteger(input.diff.filesChangedCount) ? input.diff.filesChangedCount : (input.diff.patchReceipt?.files_changed?.length ?? 1),
    patchReceipt: patchReceiptRef,
  };

  if (!input.testResults || typeof input.testResults !== 'object' || Array.isArray(input.testResults)) {
    throw new Error('MISSING_TEST_RESULTS');
  }
  const tr = input.testResults;
  const passed = tr.passed;
  const failed = tr.failed;
  const negativeCount = tr.negativeCount;
  if (!Number.isInteger(passed) || passed < 0 || !Number.isInteger(failed) || failed < 0 || !Number.isInteger(negativeCount) || negativeCount < 0) {
    throw new Error('INVALID_TEST_COUNTS');
  }
  const outcome = tr.outcome === 'Pass' || tr.outcome === 'Hold' ? tr.outcome : (failed === 0 && passed > 0 && negativeCount > 0 ? 'Pass' : 'Hold');
  const testResultsBlock = {
    command: requireNonEmptyString(tr.command, 'MISSING_TEST_COMMAND'),
    outcome,
    passed,
    failed,
    negativeCount,
    outputSha256: HEX64_RE.test(String(tr.outputSha256 || '')) ? tr.outputSha256 : sha256Hex(tr),
    cases: Array.isArray(tr.cases) ? tr.cases : [],
  };

  const allowHoldPack = Boolean(input.allowHoldPack);
  const signableForDelivery =
    testResultsBlock.outcome === 'Pass' &&
    testResultsBlock.failed === 0 &&
    testResultsBlock.passed >= 1 &&
    testResultsBlock.negativeCount >= 1;
  if (!signableForDelivery && !allowHoldPack) {
    throw new Error('TEST_RESULTS_NOT_PASSING_OR_MISSING_NEGATIVE_TEST');
  }

  const pinnedFiles = pinBaseDirFiles(input.pinnedFiles, baseDir);

  const hashes = {
    inputsSha256: sha256Hex(inputsBlock),
    diffSha256: sha256Hex(diffBlock),
    testResultsSha256: sha256Hex(testResultsBlock),
    redactionPolicySha256: redactionPolicy.policySha256,
    pinnedFilesSha256: sha256Hex(pinnedFiles),
  };

  const packWithoutDigestAndProjection = {
    schema: WORKFLOW_ACCEPTANCE_SCHEMA,
    sprintId,
    workflowName,
    offerUrl,
    offerPriceUsd: 2500,
    environment,
    synthetic: input.synthetic !== false,
    issuedAt,
    expiresAt,
    customerAcceptance: false,
    signableForDelivery,
    redactionPolicy,
    inputs: inputsBlock,
    diff: diffBlock,
    testResults: testResultsBlock,
    pinnedFiles,
    hashes,
    evidenceBoundary: {
      authorityGranted: false,
      executionAllowed: false,
      liveProductionTrafficModified: false,
      spendUsd: 0,
      unsignedHashOnly: true,
    },
  };

  const packDigest = sha256Hex(packWithoutDigestAndProjection);

  const proofDropCore = {
    app: 'Proof Drop',
    proofKind: 'delivery',
    title: `Workflow Acceptance Pack: ${workflowName}`,
    detail: `sprintId=${sprintId}; env=${environment}; outcome=${outcome}; packDigest=${packDigest.slice(0, 16)}`,
    operator: requireNonEmptyString(input.operator || 'ducar-acceptance-verifier', 'MISSING_OPERATOR'),
    createdAt: issuedAt,
    networkTargets: ['base', 'pi-network'],
    schema: PROOF_DROP_LOCAL_SCHEMA,
    profile: {
      scope: 'workflow-acceptance',
      sprintId,
      packDigest,
      signableForDelivery,
    },
  };
  const proofDropReceiptHash = sha256Hex(stableProofDropStringify(proofDropCore));

  return {
    ...packWithoutDigestAndProjection,
    hashes: {
      ...hashes,
      packDigest,
    },
    proofDropProjection: {
      ...proofDropCore,
      receiptHash: proofDropReceiptHash,
    },
  };
}

export function verifyWorkflowAcceptancePack(packOrPath, { baseDir = null, nowIso = null, requireSignable = true } = {}) {
  let pack = packOrPath;
  let resolvedBase = baseDir ? path.resolve(baseDir) : null;
  if (typeof packOrPath === 'string') {
    const abs = path.resolve(packOrPath);
    if (!fs.existsSync(abs)) {
      return { ok: false, status: 'HOLD', blockers: ['PACK_FILE_MISSING'], checks: [] };
    }
    pack = JSON.parse(fs.readFileSync(abs, 'utf8'));
    if (!resolvedBase) resolvedBase = path.dirname(abs);
  }

  const blockers = [];
  const checks = [];
  const addCheck = (name, ok, detail) => {
    checks.push({ name, ok, detail });
    if (!ok) blockers.push(name);
  };

  if (!pack || typeof pack !== 'object' || Array.isArray(pack)) {
    return { ok: false, status: 'HOLD', blockers: ['INVALID_PACK_OBJECT'], checks: [] };
  }

  // 1. Schema & fail-closed redaction/PII safety
  addCheck(
    'SCHEMA_MATCH',
    pack.schema === WORKFLOW_ACCEPTANCE_SCHEMA,
    pack.schema === WORKFLOW_ACCEPTANCE_SCHEMA ? WORKFLOW_ACCEPTANCE_SCHEMA : `Unexpected schema: ${pack.schema}`,
  );

  const piiFindings = scanRedactionSafety(pack);
  addCheck(
    'ZERO_PII_AND_SECRETS',
    piiFindings.length === 0,
    piiFindings.length === 0 ? 'Zero PII, private paths, or secret patterns detected' : `Findings: ${piiFindings.map((f) => f.rule).join(', ')}`,
  );

  let policyValid = false;
  try {
    const normPolicy = normalizeRedactionPolicy(pack.redactionPolicy);
    policyValid = Boolean(
      pack.hashes &&
      normPolicy.policySha256 === pack.hashes.redactionPolicySha256 &&
      pack.redactionPolicy.policySha256 === normPolicy.policySha256,
    );
  } catch {
    policyValid = false;
  }
  addCheck(
    'REDACTION_POLICY_VALID',
    policyValid,
    policyValid ? 'Redaction policy piiScrubbed=true & policySha256 verified' : 'Missing/invalid redaction policy or policySha256 mismatch',
  );

  // 2. Approval freshness & bounded expiry
  const issuedMs = parseIsoMs(pack.issuedAt);
  const expiresMs = parseIsoMs(pack.expiresAt);
  const nowStr = nowIso || new Date().toISOString();
  const nowMs = parseIsoMs(nowStr);
  const windowOk =
    issuedMs !== null &&
    expiresMs !== null &&
    nowMs !== null &&
    expiresMs > issuedMs &&
    expiresMs - issuedMs <= MAX_APPROVAL_WINDOW_MS;
  addCheck(
    'EXPIRY_WINDOW_BOUNDED',
    windowOk,
    windowOk ? `Window ${pack.issuedAt} .. ${pack.expiresAt} within 30d cap` : 'Invalid or unbounded issuedAt/expiresAt window',
  );
  const notExpired = windowOk && nowMs <= expiresMs && nowMs >= issuedMs - CLOCK_BACKWARDS_TOLERANCE_MS;
  addCheck(
    'APPROVAL_NOT_STALE',
    notExpired,
    notExpired ? `Verified at ${nowStr} before ${pack.expiresAt}` : `Stale/expired or pre-issue evaluation (${nowStr} vs ${pack.expiresAt})`,
  );

  // 3. Sub-digest & master packDigest verification
  const hashes = pack.hashes || {};
  const recomputedInputs = pack.inputs ? sha256Hex(pack.inputs) : null;
  const recomputedDiff = pack.diff ? sha256Hex(pack.diff) : null;
  const recomputedTests = pack.testResults ? sha256Hex(pack.testResults) : null;
  const recomputedPinned = pack.pinnedFiles ? sha256Hex(pack.pinnedFiles) : null;

  addCheck('INPUTS_SHA256_MATCH', recomputedInputs === hashes.inputsSha256, 'inputsSha256 recomputed');
  addCheck('DIFF_SHA256_MATCH', recomputedDiff === hashes.diffSha256, 'diffSha256 recomputed');
  addCheck('TEST_RESULTS_SHA256_MATCH', recomputedTests === hashes.testResultsSha256, 'testResultsSha256 recomputed');
  addCheck('PINNED_FILES_DIGEST_MATCH', recomputedPinned === hashes.pinnedFilesSha256, 'pinnedFilesSha256 recomputed');

  const bodyForPackDigest = {
    schema: pack.schema,
    sprintId: pack.sprintId,
    workflowName: pack.workflowName,
    offerUrl: pack.offerUrl,
    offerPriceUsd: pack.offerPriceUsd,
    environment: pack.environment,
    synthetic: pack.synthetic,
    issuedAt: pack.issuedAt,
    expiresAt: pack.expiresAt,
    customerAcceptance: pack.customerAcceptance,
    signableForDelivery: pack.signableForDelivery,
    redactionPolicy: pack.redactionPolicy,
    inputs: pack.inputs,
    diff: pack.diff,
    testResults: pack.testResults,
    pinnedFiles: pack.pinnedFiles,
    hashes: {
      inputsSha256: hashes.inputsSha256,
      diffSha256: hashes.diffSha256,
      testResultsSha256: hashes.testResultsSha256,
      redactionPolicySha256: hashes.redactionPolicySha256,
      pinnedFilesSha256: hashes.pinnedFilesSha256,
    },
    evidenceBoundary: pack.evidenceBoundary,
  };
  const recomputedPackDigest = sha256Hex(bodyForPackDigest);
  addCheck(
    'PACK_DIGEST_MATCH',
    HEX64_RE.test(String(hashes.packDigest || '')) && recomputedPackDigest === hashes.packDigest,
    recomputedPackDigest === hashes.packDigest ? `packDigest=${recomputedPackDigest.slice(0, 16)}...` : 'packDigest tampered/mismatched',
  );

  // 4. Proof Drop projection parity
  let proofDropOk = false;
  let proofDropReceiptHash = null;
  if (pack.proofDropProjection && typeof pack.proofDropProjection === 'object') {
    const { receiptHash, ...pdCore } = pack.proofDropProjection;
    proofDropReceiptHash = sha256Hex(stableProofDropStringify(pdCore));
    proofDropOk =
      pdCore.schema === PROOF_DROP_LOCAL_SCHEMA &&
      pdCore.profile?.packDigest === hashes.packDigest &&
      receiptHash === proofDropReceiptHash;
  }
  addCheck(
    'PROOF_DROP_PROJECTION_MATCH',
    proofDropOk,
    proofDropOk ? `receiptHash=${proofDropReceiptHash.slice(0, 16)}...` : 'Proof Drop projection tampered or unlinked',
  );

  // 5. Optional baseDir disk file verification
  if (pack.pinnedFiles && Object.keys(pack.pinnedFiles).length > 0 && resolvedBase) {
    let filesOk = true;
    let detail = 'All pinned files verified on disk';
    for (const [relPath, expectedHex] of Object.entries(pack.pinnedFiles)) {
      const target = path.resolve(resolvedBase, relPath);
      const relCheck = path.relative(resolvedBase, target);
      if (relCheck.startsWith('..') || path.isAbsolute(relCheck) || !fs.existsSync(target) || sha256File(target) !== expectedHex) {
        filesOk = false;
        detail = `Disk mismatch or missing file: ${relPath}`;
        break;
      }
    }
    addCheck('PINNED_DISK_FILES_MATCH', filesOk, detail);
  }

  // 6. Test gate & signable status
  const tr = pack.testResults || {};
  const testsPass =
    tr.outcome === 'Pass' &&
    Number.isInteger(tr.failed) &&
    tr.failed === 0 &&
    Number.isInteger(tr.passed) &&
    tr.passed >= 1 &&
    Number.isInteger(tr.negativeCount) &&
    tr.negativeCount >= 1;
  if (requireSignable) {
    addCheck(
      'DELIVERY_SIGNABLE_PASS',
      Boolean(pack.signableForDelivery) && testsPass,
      testsPass ? `${tr.passed} passed, ${tr.negativeCount} negative, 0 failed` : 'Pack is HOLD or missing negative tests',
    );
  }

  const ok = blockers.length === 0;
  return {
    ok,
    status: ok ? 'PASS' : 'HOLD',
    blockers,
    checks,
    packDigest: hashes.packDigest || null,
    proofDropReceiptHash,
    signableForDelivery: Boolean(pack.signableForDelivery) && testsPass,
    piiFindingsCount: piiFindings.length,
    evaluatedAt: nowStr,
  };
}

export function issueBuyerAcceptanceReceipt(pack, acceptanceInput, { nowIso = null, baseDir = null } = {}) {
  assertCleanObjectInput(acceptanceInput, 'acceptanceInput');
  const acceptedAt = acceptanceInput.acceptedAt || nowIso || new Date().toISOString();
  const acceptedMs = parseIsoMs(acceptedAt);
  if (acceptedMs === null) throw new Error('INVALID_ACCEPTED_AT');

  const packVerify = verifyWorkflowAcceptancePack(pack, {
    nowIso: acceptedAt,
    baseDir,
    requireSignable: true,
  });
  if (!packVerify.ok) {
    throw new Error(`PACK_VERIFICATION_FAILED:${packVerify.blockers.join(',')}`);
  }

  const evidencePackSha256 = requireNonEmptyString(acceptanceInput.evidencePackSha256, 'MISSING_EVIDENCE_PACK_SHA256').toLowerCase();
  if (!HEX64_RE.test(evidencePackSha256) || evidencePackSha256 !== pack.hashes.packDigest) {
    throw new Error('EVIDENCE_DIGEST_MISMATCH');
  }

  const acceptedByName = requireNonEmptyString(acceptanceInput.acceptedByName, 'MISSING_ACCEPTED_BY_NAME');
  if (acceptedByName.length > 120) throw new Error('ACCEPTED_BY_NAME_TOO_LONG');

  const confirmationChannel = requireNonEmptyString(acceptanceInput.confirmationChannel, 'MISSING_CONFIRMATION_CHANNEL');
  if (!CONFIRMATION_CHANNELS.has(confirmationChannel)) {
    throw new Error('INVALID_CONFIRMATION_CHANNEL');
  }

  const confirmationRefDigest = requireNonEmptyString(acceptanceInput.confirmationRefDigest, 'MISSING_CONFIRMATION_REF_DIGEST').toLowerCase();
  if (!HEX64_RE.test(confirmationRefDigest)) {
    throw new Error('INVALID_CONFIRMATION_REF_DIGEST');
  }

  const closeId = acceptanceInput.closeId ? requireNonEmptyString(acceptanceInput.closeId, 'INVALID_CLOSE_ID') : `c-sprint-${pack.sprintId}`;
  const artifactRef = `proofdrop:${pack.proofDropProjection.receiptHash}`;

  const body = {
    schema: BUYER_ACCEPTANCE_SCHEMA,
    compatibleWith: [PATCH_RECEIPT_SCHEMA, DREAMCLOSE_ADAPTER_SCHEMA, PROOF_DROP_LOCAL_SCHEMA],
    status: 'accepted',
    sprintId: pack.sprintId,
    workflowName: pack.workflowName,
    closeId,
    evidencePackSha256,
    proofDropReceiptHash: pack.proofDropProjection.receiptHash,
    patchReceiptDiffSha256: pack.diff.diffSha256,
    acceptedByName,
    acceptedByRole: acceptanceInput.acceptedByRole ? String(acceptanceInput.acceptedByRole).trim().slice(0, 80) : 'buyer-sponsor',
    acceptedAt,
    packIssuedAt: pack.issuedAt,
    packExpiresAt: pack.expiresAt,
    confirmationChannel,
    confirmationRefDigest,
    customerAcceptance: true,
    authorityGranted: false,
    executionAllowed: false,
    signed: false,
    signing: 'unsigned v1.0 — canonical SHA-256 integrity; buyer channel reference pinned via confirmationRefDigest',
  };

  const acceptanceReceiptId = sha256Hex(body);

  const dreamClosePayloads = {
    schema: DREAMCLOSE_ADAPTER_SCHEMA,
    closeId,
    paymentSchedule: 'single',
    offerPriceUsd: 2500,
    buildChecklistRequest: {
      step: 'build',
      note: `Verified ${WORKFLOW_ACCEPTANCE_SCHEMA} evidence pack ${evidencePackSha256.slice(0, 16)}`,
      evidence: {
        sha256: evidencePackSha256,
        schema: WORKFLOW_ACCEPTANCE_SCHEMA,
        artifactRef,
      },
    },
    handoverChecklistRequest: {
      step: 'handover',
      note: `Buyer accepted exact pack digest via ${confirmationChannel}`,
      buyerAcceptance: {
        acceptedByName,
        acceptedAt,
        evidencePackSha256,
        confirmationChannel,
        confirmationRefDigest,
        acceptanceReceiptId,
      },
    },
  };

  return {
    ...body,
    signature: null,
    acceptanceReceiptId,
    dreamClosePayloads,
  };
}

export function verifyBuyerAcceptanceReceipt(buyerReceipt, pack, { nowIso = null, baseDir = null } = {}) {
  const blockers = [];
  if (!buyerReceipt || typeof buyerReceipt !== 'object' || Array.isArray(buyerReceipt)) {
    return { ok: false, status: 'HOLD', blockers: ['INVALID_BUYER_RECEIPT_OBJECT'] };
  }
  if (buyerReceipt.schema !== BUYER_ACCEPTANCE_SCHEMA) blockers.push('INVALID_BUYER_RECEIPT_SCHEMA');
  if (buyerReceipt.status !== 'accepted' || buyerReceipt.customerAcceptance !== true) blockers.push('BUYER_ACCEPTANCE_NOT_CONFIRMED');

  const piiFindings = scanRedactionSafety(buyerReceipt);
  if (piiFindings.length > 0) blockers.push('BUYER_RECEIPT_CONTAINS_PII_OR_SECRETS');

  const packVerify = verifyWorkflowAcceptancePack(pack, {
    nowIso: buyerReceipt.acceptedAt || nowIso,
    baseDir,
    requireSignable: true,
  });
  if (!packVerify.ok) {
    blockers.push(...packVerify.blockers.map((b) => `PACK_${b}`));
  }

  if (buyerReceipt.evidencePackSha256 !== pack?.hashes?.packDigest) {
    blockers.push('EVIDENCE_DIGEST_MISMATCH');
  }
  if (buyerReceipt.proofDropReceiptHash !== pack?.proofDropProjection?.receiptHash) {
    blockers.push('PROOF_DROP_RECEIPT_MISMATCH');
  }

  const body = {};
  for (const k of Object.keys(buyerReceipt)) {
    if (!['acceptanceReceiptId', 'signature', 'dreamClosePayloads'].includes(k)) {
      body[k] = buyerReceipt[k];
    }
  }
  const recomputedId = sha256Hex(body);
  if (recomputedId !== buyerReceipt.acceptanceReceiptId) {
    blockers.push('ACCEPTANCE_RECEIPT_ID_MISMATCH');
  }

  const handoverReq = buyerReceipt.dreamClosePayloads?.handoverChecklistRequest;
  const buildReq = buyerReceipt.dreamClosePayloads?.buildChecklistRequest;
  if (!buildReq || !handoverReq) {
    blockers.push('MISSING_DREAMCLOSE_ADAPTER_PAYLOADS');
  } else {
    const adapterCheck = validateDreamCloseChecklistTransition(
      { evidence: buildReq.evidence },
      handoverReq,
    );
    if (!adapterCheck.ok) {
      blockers.push(adapterCheck.code);
    }
  }

  const uniqueBlockers = Array.from(new Set(blockers));
  return {
    ok: uniqueBlockers.length === 0,
    status: uniqueBlockers.length === 0 ? 'PASS' : 'HOLD',
    blockers: uniqueBlockers,
    acceptanceReceiptId: buyerReceipt.acceptanceReceiptId || null,
    evidencePackSha256: buyerReceipt.evidencePackSha256 || null,
  };
}

export function validateDreamCloseChecklistTransition(closeState, checklistBody) {
  if (!checklistBody || typeof checklistBody !== 'object') {
    return { ok: false, httpStatus: 400, code: 'INVALID_CHECKLIST_BODY' };
  }
  if (checklistBody.step === 'build') {
    const ev = checklistBody.evidence;
    if (!ev || typeof ev !== 'object' || !HEX64_RE.test(String(ev.sha256 || '')) || !ev.schema || !ev.artifactRef) {
      return { ok: false, httpStatus: 400, code: 'INVALID_BUILD_EVIDENCE' };
    }
    return { ok: true, httpStatus: 200, code: 'BUILD_EVIDENCE_VALID' };
  }
  if (checklistBody.step === 'handover') {
    const ba = checklistBody.buyerAcceptance;
    if (!ba || typeof ba !== 'object') {
      return { ok: false, httpStatus: 400, code: 'MISSING_BUYER_ACCEPTANCE' };
    }
    if (!closeState?.evidence?.sha256 || !HEX64_RE.test(closeState.evidence.sha256)) {
      return { ok: false, httpStatus: 409, code: 'MISSING_BUILD_EVIDENCE_ON_CLOSE' };
    }
    if (!HEX64_RE.test(String(ba.evidencePackSha256 || '')) || ba.evidencePackSha256 !== closeState.evidence.sha256) {
      return { ok: false, httpStatus: 409, code: 'EVIDENCE_DIGEST_MISMATCH' };
    }
    if (!CONFIRMATION_CHANNELS.has(ba.confirmationChannel) || !HEX64_RE.test(String(ba.confirmationRefDigest || ''))) {
      return { ok: false, httpStatus: 400, code: 'INVALID_BUYER_CONFIRMATION_REF' };
    }
    if (parseIsoMs(ba.acceptedAt) === null || !ba.acceptedByName) {
      return { ok: false, httpStatus: 400, code: 'INVALID_BUYER_ACCEPTANCE_METADATA' };
    }
    return { ok: true, httpStatus: 200, code: 'HANDOVER_BUYER_ACCEPTANCE_VALID' };
  }
  return { ok: false, httpStatus: 400, code: 'UNSUPPORTED_STEP_FOR_ADAPTER' };
}
