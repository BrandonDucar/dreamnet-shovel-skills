// DreamNet Proof & Verification Shovel Pack CLI (v1.1.0) — Free Lite + Pro Pack Core
// Zero dependencies. Generates tamper-evident SHA-256 work receipts, verifies evidence labels,
// enforces negative-test & visual eye-check gates, and audits packs for secret/path/link leaks.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildWorkflowAcceptancePack,
  issueBuyerAcceptanceReceipt,
  verifyBuyerAcceptanceReceipt,
  verifyWorkflowAcceptancePack,
} from '../src/workflow-acceptance.mjs';
import {
  pinMemFileToGitLake,
  verifyMemFileLakeReceipt,
} from '../src/memfile-lake-pin.mjs';

export const ALLOWED_EVIDENCE_LEVELS = new Set([
  'DECLARED',
  'CODE-VERIFIED',
  'RUNTIME-VERIFIED',
  'EXTERNALLY-VERIFIED',
  'PROPOSED',
  'UNKNOWN',
]);

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.wrangler']);
const BINARY_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.zip', '.gz', '.woff', '.woff2', '.pyc']);

const HYGIENE_RULES = [
  {
    rule: 'PRIVATE_HOME_PATH',
    re: new RegExp(`(?:[A-Za-z]:[\\\\/]+Users[\\\\/]+${['br', 'and'].join('')}\\b|/Users/${['br', 'and'].join('')}\\b)`, 'gi'),
    detail: 'Private local user directory path detected',
  },
  {
    rule: 'BROKEN_CONTACT_OFFER_ANCHOR',
    re: new RegExp(['#contact', 'offer='].join('\\?'), 'gi'),
    detail: 'Broken contact-offer anchor detected; use /inquiry?offer= instead',
  },
  {
    rule: 'SECRET_OR_API_KEY',
    re: /(?:(?<![A-Za-z0-9_])sk_(?:live|test)_[A-Za-z0-9]{16,}|(?<![A-Za-z0-9_])sk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{20,}|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}|(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{16,}|(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}|\bBearer\s+[A-Za-z0-9._-]{24,})/g,
    detail: 'Credential or private key material pattern detected',
  },
];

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

export function computeReceiptDigest(receipt) {
  const body = { ...receipt };
  delete body.receiptDigest;
  return crypto.createHash('sha256').update(canonicalJson(body)).digest('hex');
}

export function auditContentForHygiene(text, fileLabel = 'input') {
  const findings = [];
  const source = String(text ?? '');
  for (const { rule, re, detail } of HYGIENE_RULES) {
    re.lastIndex = 0;
    const match = re.exec(source);
    if (match) {
      findings.push({
        file: fileLabel,
        rule,
        detail,
        index: match.index,
      });
    }
  }
  return findings;
}

export function auditDirectory(rootDir) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    return {
      ok: false,
      rootDir: absRoot,
      scannedFiles: 0,
      blockers: ['AUDIT_ROOT_MISSING'],
      findings: [{ file: absRoot, rule: 'AUDIT_ROOT_MISSING', detail: 'Target directory does not exist' }],
    };
  }

  const findings = [];
  let scannedFiles = 0;

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;
      if (BINARY_EXTS.has(path.extname(entry.name).toLowerCase())) continue;
      scannedFiles += 1;
      const rel = path.relative(absRoot, fullPath).replace(/\\/g, '/');
      const content = fs.readFileSync(fullPath, 'utf8');
      findings.push(...auditContentForHygiene(content, rel));
    }
  }

  walk(absRoot);
  const blockers = findings.length === 0 ? [] : Array.from(new Set(findings.map((f) => f.rule)));
  return {
    ok: findings.length === 0,
    rootDir: absRoot,
    scannedFiles,
    blockers,
    findings,
  };
}

export function verifyProofReceipt(receiptOrPath, { baseDir } = {}) {
  let receipt = receiptOrPath;
  let resolvedBase = baseDir ? path.resolve(baseDir) : process.cwd();
  if (typeof receiptOrPath === 'string') {
    const absReceipt = path.resolve(receiptOrPath);
    if (!fs.existsSync(absReceipt)) {
      return { ok: false, blockers: ['RECEIPT_FILE_MISSING'], checkedFiles: 0 };
    }
    receipt = JSON.parse(fs.readFileSync(absReceipt, 'utf8'));
    if (!baseDir) resolvedBase = path.dirname(absReceipt);
  }

  const blockers = [];
  if (!receipt || typeof receipt !== 'object') {
    return { ok: false, blockers: ['INVALID_RECEIPT_OBJECT'], checkedFiles: 0 };
  }
  if (receipt.schema !== 'dreamnet.proof-gate.v1') blockers.push('INVALID_RECEIPT_SCHEMA');
  if (receipt.status !== 'PASS') blockers.push('RECEIPT_STATUS_NOT_PASS');

  const expectedDigest = computeReceiptDigest(receipt);
  const receiptDigestMatch = typeof receipt.receiptDigest === 'string' && receipt.receiptDigest === expectedDigest;
  if (!receiptDigestMatch) blockers.push('RECEIPT_DIGEST_MISMATCH');

  let checkedFiles = 0;
  const digests = receipt.fileDigests && typeof receipt.fileDigests === 'object' ? receipt.fileDigests : {};
  for (const [relPath, expectedHex] of Object.entries(digests)) {
    const target = path.resolve(resolvedBase, relPath);
    const relCheck = path.relative(resolvedBase, target);
    if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
      blockers.push(`FILE_PATH_ESCAPES_BASE:${relPath}`);
      continue;
    }
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      blockers.push(`PINNED_FILE_MISSING:${relPath}`);
      continue;
    }
    checkedFiles += 1;
    const actualHex = sha256File(target);
    if (actualHex !== expectedHex) {
      blockers.push(`FILE_DIGEST_MISMATCH:${relPath}`);
    }
  }

  return {
    ok: blockers.length === 0,
    status: blockers.length === 0 ? 'PASS' : 'HOLD',
    blockers,
    receiptDigestMatch,
    checkedFiles,
  };
}

export function evaluateProofGate({
  taskTitle,
  evidenceLevel,
  commandsRun = [],
  passedCount = 0,
  failedCount = 0,
  negativeTestCount = 0,
  fileDigests = {},
  visualCheckedByEye = null,
  hygieneFindings = [],
  baseDir = null,
}) {
  const blockers = [];
  if (!taskTitle || typeof taskTitle !== 'string') blockers.push('MISSING_TASK_TITLE');
  if (!ALLOWED_EVIDENCE_LEVELS.has(evidenceLevel)) blockers.push('INVALID_EVIDENCE_LEVEL');
  if (!Array.isArray(commandsRun) || commandsRun.length === 0) blockers.push('NO_VERIFICATION_COMMANDS');
  if (!Number.isInteger(passedCount) || passedCount <= 0) blockers.push('ZERO_PASSING_TESTS');
  if (!Number.isInteger(failedCount) || failedCount !== 0) blockers.push('FAILING_TESTS_PRESENT');
  if (!Number.isInteger(negativeTestCount) || negativeTestCount <= 0) blockers.push('MISSING_NEGATIVE_TEST');
  if (visualCheckedByEye === false) blockers.push('VISUAL_TRASH_CHECK_NOT_PASSED');
  if (Array.isArray(hygieneFindings) && hygieneFindings.length > 0) {
    blockers.push('HYGIENE_OR_SECRET_VIOLATION');
  }
  if (baseDir && fileDigests && typeof fileDigests === 'object') {
    const absBase = path.resolve(baseDir);
    for (const [relPath, expectedHex] of Object.entries(fileDigests)) {
      const target = path.resolve(absBase, relPath);
      if (!fs.existsSync(target) || sha256File(target) !== expectedHex) {
        blockers.push(`FILE_DIGEST_MISMATCH:${relPath}`);
      }
    }
  }

  const status = blockers.length === 0 ? 'PASS' : 'HOLD';
  const receipt = {
    schema: 'dreamnet.proof-gate.v1',
    taskTitle: taskTitle ?? '',
    evidenceLevel: evidenceLevel ?? 'UNKNOWN',
    status,
    blockers,
    commandsRun,
    passedCount,
    failedCount,
    negativeTestCount,
    fileDigests,
    visualCheckedByEye,
    generatedAt: new Date().toISOString(),
  };
  receipt.receiptDigest = computeReceiptDigest(receipt);
  return receipt;
}

function printUsage() {
  console.log([
    'Usage:',
    '  node bin/proof-gate-cli.mjs                                        Emit sample PASS receipt',
    '  node bin/proof-gate-cli.mjs --audit <dir>                          Fail closed on private paths, secrets, or broken contact-offer links',
    '  node bin/proof-gate-cli.mjs --verify <file> [--base-dir <dir>]     Verify receipt digest and pinned file SHA-256 hashes',
    '  node bin/proof-gate-cli.mjs --build-sprint-pack <input.json> [--out <pack.json>] [--base-dir <dir>]',
    '  node bin/proof-gate-cli.mjs --verify-sprint-pack <pack.json> [--base-dir <dir>] [--now <iso>]',
    '  node bin/proof-gate-cli.mjs --buyer-accept <pack.json> --acceptance <accept.json> [--out <receipt.json>] [--base-dir <dir>]',
    '  node bin/proof-gate-cli.mjs --verify-buyer-receipt <receipt.json> --pack <pack.json> [--base-dir <dir>] [--now <iso>]',
    '  node bin/proof-gate-cli.mjs --pin-memfile-lake --lake-dir <dir> --check <check.json> [--target <file>] [--pack <pack.json>] [--workflow <file>] [--tenant <id>] [--lake-id <id>] [--metadata <meta.json>] [--allow-dirty-staging] [--now <iso>] [--out <receipt.json>]',
    '  node bin/proof-gate-cli.mjs --verify-memfile-lake <receipt.json> [--lake-dir <dir>] [--now <iso>]',
    '  node bin/proof-gate-cli.mjs --help                                 Show this help text',
  ].join('\n'));
}

function argValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return null;
  const val = args[idx + 1];
  return val && !val.startsWith('--') ? val : '';
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    printUsage();
    process.exit(0);
  }
  const auditIdx = args.indexOf('--audit');
  if (auditIdx !== -1) {
    const targetDir = args[auditIdx + 1] || '.';
    const res = auditDirectory(targetDir);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  const verifyIdx = args.indexOf('--verify');
  if (verifyIdx !== -1) {
    const receiptFile = args[verifyIdx + 1];
    if (!receiptFile) {
      console.error('Error: --verify requires a receipt JSON path');
      process.exit(2);
    }
    const baseDir = argValue(args, '--base-dir') || undefined;
    const res = verifyProofReceipt(receiptFile, { baseDir });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  const buildSprintFile = argValue(args, '--build-sprint-pack');
  if (buildSprintFile !== null) {
    if (!buildSprintFile) {
      console.error('Error: --build-sprint-pack requires an input JSON path');
      process.exit(2);
    }
    try {
      const input = JSON.parse(fs.readFileSync(path.resolve(buildSprintFile), 'utf8'));
      const baseDir = argValue(args, '--base-dir') || path.dirname(path.resolve(buildSprintFile));
      const nowIso = argValue(args, '--now') || undefined;
      const pack = buildWorkflowAcceptancePack(input, { baseDir, nowIso });
      const outPath = argValue(args, '--out');
      if (outPath) fs.writeFileSync(path.resolve(outPath), JSON.stringify(pack, null, 2) + '\n', 'utf8');
      console.log(JSON.stringify(pack, null, 2));
      process.exit(0);
    } catch (err) {
      console.error(JSON.stringify({ ok: false, status: 'HOLD', error: err.message }));
      process.exit(1);
    }
  }

  const verifySprintFile = argValue(args, '--verify-sprint-pack');
  if (verifySprintFile !== null) {
    if (!verifySprintFile) {
      console.error('Error: --verify-sprint-pack requires a pack JSON path');
      process.exit(2);
    }
    const baseDir = argValue(args, '--base-dir') || undefined;
    const nowIso = argValue(args, '--now') || undefined;
    const res = verifyWorkflowAcceptancePack(verifySprintFile, { baseDir, nowIso });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  const buyerAcceptPack = argValue(args, '--buyer-accept');
  if (buyerAcceptPack !== null) {
    const acceptFile = argValue(args, '--acceptance');
    if (!buyerAcceptPack || !acceptFile) {
      console.error('Error: --buyer-accept <pack.json> requires --acceptance <accept.json>');
      process.exit(2);
    }
    try {
      const pack = JSON.parse(fs.readFileSync(path.resolve(buyerAcceptPack), 'utf8'));
      const acceptance = JSON.parse(fs.readFileSync(path.resolve(acceptFile), 'utf8'));
      const baseDir = argValue(args, '--base-dir') || path.dirname(path.resolve(buyerAcceptPack));
      const receipt = issueBuyerAcceptanceReceipt(pack, acceptance, { baseDir });
      const outPath = argValue(args, '--out');
      if (outPath) fs.writeFileSync(path.resolve(outPath), JSON.stringify(receipt, null, 2) + '\n', 'utf8');
      console.log(JSON.stringify(receipt, null, 2));
      process.exit(0);
    } catch (err) {
      console.error(JSON.stringify({ ok: false, status: 'HOLD', error: err.message }));
      process.exit(1);
    }
  }

  const verifyBuyerFile = argValue(args, '--verify-buyer-receipt');
  if (verifyBuyerFile !== null) {
    const packFile = argValue(args, '--pack');
    if (!verifyBuyerFile || !packFile) {
      console.error('Error: --verify-buyer-receipt <receipt.json> requires --pack <pack.json>');
      process.exit(2);
    }
    try {
      const receipt = JSON.parse(fs.readFileSync(path.resolve(verifyBuyerFile), 'utf8'));
      const pack = JSON.parse(fs.readFileSync(path.resolve(packFile), 'utf8'));
      const baseDir = argValue(args, '--base-dir') || path.dirname(path.resolve(packFile));
      const nowIso = argValue(args, '--now') || undefined;
      const res = verifyBuyerAcceptanceReceipt(receipt, pack, { baseDir, nowIso });
      console.log(JSON.stringify(res, null, 2));
      process.exit(res.ok ? 0 : 1);
    } catch (err) {
      console.error(JSON.stringify({ ok: false, status: 'HOLD', error: err.message }));
      process.exit(1);
    }
  }

  if (args.includes('--pin-memfile-lake')) {
    const lakeDir = argValue(args, '--lake-dir');
    const checkPath = argValue(args, '--check');
    const targetPath = argValue(args, '--target');
    const packPath = argValue(args, '--pack');
    const workflowPath = argValue(args, '--workflow');
    if (!lakeDir || !checkPath || (!targetPath && !packPath && !workflowPath)) {
      console.error(
        'Error: --pin-memfile-lake requires --lake-dir <dir> --check <check.json> and (--target <file> | --pack <pack.json> | --workflow <file>)',
      );
      process.exit(2);
    }
    try {
      const metadataPath = argValue(args, '--metadata');
      const metadata = metadataPath ? JSON.parse(fs.readFileSync(path.resolve(metadataPath), 'utf8')) : null;
      const tenantId = argValue(args, '--tenant') || 'tenant-redacted';
      const lakeId = argValue(args, '--lake-id') || 'memfile-gitlake';
      const nowIso = argValue(args, '--now') || undefined;
      const allowDirtyStaging = args.includes('--allow-dirty-staging');
      const receipt = pinMemFileToGitLake({
        lakeDir,
        checkPath,
        targetPath: targetPath || undefined,
        packPath: packPath || undefined,
        workflowPath: workflowPath || undefined,
        tenantId,
        lakeId,
        metadata,
        allowDirtyStaging,
        nowIso,
      });
      const outPath = argValue(args, '--out');
      if (outPath) fs.writeFileSync(path.resolve(outPath), JSON.stringify(receipt, null, 2) + '\n', 'utf8');
      console.log(JSON.stringify(receipt, null, 2));
      process.exit(receipt.status === 'PASS' ? 0 : 1);
    } catch (err) {
      console.error(JSON.stringify({ ok: false, status: 'HOLD', error: err.message }));
      process.exit(1);
    }
  }

  const verifyLakeFile = argValue(args, '--verify-memfile-lake');
  if (verifyLakeFile !== null) {
    if (!verifyLakeFile) {
      console.error('Error: --verify-memfile-lake requires a receipt JSON path');
      process.exit(2);
    }
    const lakeDir = argValue(args, '--lake-dir') || undefined;
    const nowIso = argValue(args, '--now') || undefined;
    const res = verifyMemFileLakeReceipt(verifyLakeFile, { lakeDir, nowIso });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  const sample = evaluateProofGate({
    taskTitle: 'CLI self-check',
    evidenceLevel: 'RUNTIME-VERIFIED',
    commandsRun: ['node bin/proof-gate-cli.mjs'],
    passedCount: 1,
    failedCount: 0,
    negativeTestCount: 1,
  });
  console.log(JSON.stringify(sample, null, 2));
}
