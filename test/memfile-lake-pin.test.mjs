import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildWorkflowAcceptancePack,
  sha256Hex,
} from '../src/workflow-acceptance.mjs';
import {
  MEMFILE_CHECK_SCHEMA,
  MEMFILE_LAKE_RECEIPT_SCHEMA,
  pinMemFileToGitLake,
  verifyMemFileLakeReceipt,
} from '../src/memfile-lake-pin.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(root, 'bin', 'proof-gate-cli.mjs');

function runGit(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function makeMemFileCheck(workflowBytes, overrides = {}) {
  const workflowHash = sha256Hex(workflowBytes);
  const recordHash = overrides.recordSha256 ?? sha256Hex('memfile-review-v1:' + workflowHash);
  const expectedHash = overrides.expectedRecordSha256 !== undefined ? overrides.expectedRecordSha256 : recordHash;
  const incomingSha256 = overrides.incomingSha256 ?? workflowHash;
  const reviewedSha256 = overrides.reviewedSha256 ?? workflowHash;
  return {
    schema: MEMFILE_CHECK_SCHEMA,
    syntheticDeclared: true,
    checkedAt: '2026-12-12T16:18:42.158Z',
    status: 'REFERENCE_ONLY',
    reasons: [],
    fileMatches: incomingSha256 === reviewedSha256,
    recordSha256: recordHash,
    expectedRecordSha256: expectedHash,
    recordMatchesPin: expectedHash !== null ? expectedHash === recordHash : null,
    incomingSha256,
    reviewedSha256,
    authorityGranted: false,
    identityVerified: false,
    signature: null,
    executionVerified: false,
    source: 'local_unsigned_comparison',
    ...overrides,
  };
}

function createTempGitLake({ workflowObj, checkOverrides = {}, includePack = false } = {}) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-memfile-lake-'));
  const lakeDir = path.join(tmpRoot, '.memfile');
  fs.mkdirSync(lakeDir, { recursive: true });

  runGit(lakeDir, ['init', '-b', 'main']);
  runGit(lakeDir, ['config', 'user.name', 'Agency GitLake Bot']);
  runGit(lakeDir, ['config', 'user.email', 'lake-bot@example.invalid']);

  const workflowPayload = workflowObj || {
    sample: true,
    workflow: 'Lead intake',
    matchOn: 'email',
    onRetry: 'update existing',
  };
  const workflowText = JSON.stringify(workflowPayload, null, 2);
  const workflowPath = path.join(lakeDir, 'sample-workflow.json');
  fs.writeFileSync(workflowPath, workflowText, 'utf8');

  const checkObj = makeMemFileCheck(Buffer.from(workflowText, 'utf8'), checkOverrides);
  const checkPath = path.join(lakeDir, 'result-check.json');
  fs.writeFileSync(checkPath, JSON.stringify(checkObj, null, 2), 'utf8');

  let packPath = null;
  if (includePack) {
    const sprintInput = JSON.parse(
      fs.readFileSync(path.join(root, 'examples', 'lead-check-sprint-run.json'), 'utf8'),
    );
    sprintInput.pinnedFiles = ['sample-workflow.json'];
    const pack = buildWorkflowAcceptancePack(sprintInput, { baseDir: lakeDir });
    packPath = path.join(lakeDir, 'sprint-pack.json');
    fs.writeFileSync(packPath, JSON.stringify(pack, null, 2), 'utf8');
  }

  runGit(lakeDir, ['add', '.']);
  runGit(lakeDir, ['commit', '-m', 'chore(lake): pin verified staging snapshot']);

  return { tmpRoot, lakeDir, workflowPath, checkPath, packPath };
}

test('POSITIVE 1: valid REFERENCE_ONLY MemFile + clean GitLake repo emits strictly redacted PASS receipt and verifies', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake();
  try {
    const receipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
      tenantId: 'agency-client-01',
      lakeId: 'memfile-primary',
      metadata: { stage: 'staging', sprint: 'lead-intake-01' },
      nowIso: '2026-12-12T22:00:00.000Z',
    });

    assert.equal(receipt.schema, MEMFILE_LAKE_RECEIPT_SCHEMA);
    assert.equal(receipt.layer, 'GIT_LAKES');
    assert.equal(receipt.riverTarget, 'GIT_RIVERS');
    assert.equal(receipt.status, 'PASS');
    assert.deepEqual(receipt.blockers, []);
    assert.equal(receipt.redaction.hashOnly, true);
    assert.equal(receipt.redaction.piiScrubbed, true);
    assert.equal(receipt.redaction.rawClientDataOmitted, true);
    assert.match(receipt.gitLake.commitSha, /^[a-f0-9]{40}$/);
    assert.match(receipt.gitLake.targetGitBlobSha, /^[a-f0-9]{40}$/);
    assert.equal(receipt.gitLake.dirtyTree, false);
    assert.equal(receipt.gitLake.targetCommittedAtHead, true);
    assert.equal(receipt.targetArtifact.matchesMemFileIncoming, true);
    assert.equal(receipt.evidenceBoundary.authorityGranted, false);
    assert.equal(receipt.evidenceBoundary.executionAllowed, false);
    assert.equal(receipt.evidenceBoundary.liveCrmExecution, false);
    assert.equal(receipt.evidenceBoundary.networkCallsMade, 0);
    assert.equal(receipt.evidenceBoundary.spendUsd, 0);
    assert.match(receipt.receiptDigest, /^[a-f0-9]{64}$/);

    // Ensure zero raw host filesystem paths leaked into serialized receipt
    const serialized = JSON.stringify(receipt);
    assert.ok(!serialized.includes(tmpRoot), 'tmpRoot host path must never appear in receipt');
    assert.ok(!serialized.includes('matchOn'), 'raw workflow content must never appear in receipt');

    // Independent verification both offline and against live GitLake dir
    const offlineVerify = verifyMemFileLakeReceipt(receipt);
    assert.equal(offlineVerify.ok, true);
    assert.equal(offlineVerify.verify, true);
    assert.equal(offlineVerify.status, 'PASS');

    const lakeVerify = verifyMemFileLakeReceipt(receipt, { lakeDir });
    assert.equal(lakeVerify.ok, true);
    assert.equal(lakeVerify.verify, true);
    assert.equal(lakeVerify.status, 'PASS');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('POSITIVE 2: workflow_acceptance.v1 pack + MemFile check binds via CLI --pin-memfile-lake and --verify-memfile-lake', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath, packPath } = createTempGitLake({ includePack: true });
  try {
    const outReceipt = path.join(tmpRoot, 'memfile-lake-receipt.json');
    const pinProc = spawnSync(
      process.execPath,
      [
        cliPath,
        '--pin-memfile-lake',
        '--lake-dir',
        lakeDir,
        '--check',
        checkPath,
        '--workflow',
        workflowPath,
        '--pack',
        packPath,
        '--tenant',
        'agency-retainer-02',
        '--lake-id',
        'lead-intake-lake',
        '--now',
        '2026-12-12T12:00:00.000Z',
        '--out',
        outReceipt,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(pinProc.status, 0, pinProc.stderr);
    const receipt = JSON.parse(fs.readFileSync(outReceipt, 'utf8'));
    assert.equal(receipt.status, 'PASS');
    assert.equal(receipt.targetArtifact.kind, 'workflow_file_and_pack');
    assert.equal(receipt.targetArtifact.workflowAcceptance.verifiedOk, true);
    assert.match(receipt.targetArtifact.workflowAcceptance.packDigest, /^[a-f0-9]{64}$/);
    assert.equal(
      receipt.proofDropProjection.profile.packDigest,
      receipt.targetArtifact.workflowAcceptance.packDigest,
    );

    const verifyProc = spawnSync(
      process.execPath,
      [cliPath, '--verify-memfile-lake', outReceipt, '--lake-dir', lakeDir],
      { encoding: 'utf8' },
    );
    assert.equal(verifyProc.status, 0, verifyProc.stderr);
    const verified = JSON.parse(verifyProc.stdout);
    assert.equal(verified.ok, true);
    assert.equal(verified.verify, true);
    assert.equal(verified.status, 'PASS');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 1: HOLD MemFile (result-hold parity) forces fail-closed HOLD with MEMFILE_STATUS_HOLD', () => {
  const expectedRecord = sha256Hex('current-review-pin');
  const staleRecord = sha256Hex('earlier-review-record');
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake({
    checkOverrides: {
      status: 'HOLD',
      reasons: ['Review record mismatch'],
      recordSha256: staleRecord,
      expectedRecordSha256: expectedRecord,
      recordMatchesPin: false,
      fileMatches: true,
    },
  });
  try {
    const receipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
    });
    assert.equal(receipt.status, 'HOLD');
    assert.ok(receipt.blockers.includes('MEMFILE_STATUS_HOLD'));
    assert.ok(receipt.blockers.includes('MEMFILE_RECORD_PIN_MISMATCH'));

    const verified = verifyMemFileLakeReceipt(receipt);
    assert.equal(verified.ok, false);
    assert.equal(verified.verify, false);
    assert.equal(verified.status, 'HOLD');

    const cliProc = spawnSync(
      process.execPath,
      [cliPath, '--pin-memfile-lake', '--lake-dir', lakeDir, '--check', checkPath, '--target', workflowPath],
      { encoding: 'utf8' },
    );
    assert.equal(cliProc.status, 1);
    assert.equal(JSON.parse(cliProc.stdout).status, 'HOLD');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 2: recordMatchesPin=false or fileMatches=false fails closed even if status forged to REFERENCE_ONLY', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake({
    checkOverrides: {
      status: 'REFERENCE_ONLY',
      reasons: [],
      recordMatchesPin: false,
      fileMatches: false,
    },
  });
  try {
    const receipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
    });
    assert.equal(receipt.status, 'HOLD');
    assert.ok(receipt.blockers.includes('MEMFILE_RECORD_PIN_MISMATCH'));
    assert.ok(receipt.blockers.includes('MEMFILE_FILE_MISMATCH'));
    assert.ok(receipt.blockers.includes('MEMFILE_CHECK_STATUS_INCONSISTENT'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 3: PII email or secret tokens in metadata fail closed with PII_OR_SECRET_DETECTED and zero leakage', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake();
  try {
    const leakedEmail = ['alice', 'client.com'].join('@');
    const leakedStripe = ['sk', 'live', 'TestSecretToken99887766'].join('_');
    const leakedGithub = ['ghp', 'TestGitHubTokenFixture123456'].join('_');

    for (const [label, meta] of [
      ['email', { ownerContact: leakedEmail }],
      ['stripe', { apiKey: leakedStripe }],
      ['github', { token: leakedGithub }],
    ]) {
      const receipt = pinMemFileToGitLake({
        lakeDir,
        checkPath,
        targetPath: workflowPath,
        metadata: meta,
      });
      assert.equal(receipt.status, 'HOLD', `expected HOLD for ${label}`);
      assert.ok(receipt.blockers.includes('PII_OR_SECRET_DETECTED'), `expected PII_OR_SECRET_DETECTED for ${label}`);
      assert.equal(receipt.redaction.piiScrubbed, false);
      const serialized = JSON.stringify(receipt);
      assert.ok(!serialized.includes(leakedEmail), 'raw email must never appear in receipt');
      assert.ok(!serialized.includes(leakedStripe), 'raw stripe secret must never appear in receipt');
      assert.ok(!serialized.includes(leakedGithub), 'raw github token must never appear in receipt');
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 4: tampered receipt field or receiptDigest causes independent verifier to return verify=false', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake();
  try {
    const receipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
    });
    assert.equal(verifyMemFileLakeReceipt(receipt).verify, true);

    // Tamper tenantId without recomputing receiptDigest
    const tamperedField = structuredClone(receipt);
    tamperedField.tenantId = 'hijacked-tenant';
    const v1 = verifyMemFileLakeReceipt(tamperedField);
    assert.equal(v1.verify, false);
    assert.equal(v1.ok, false);
    assert.equal(v1.status, 'HOLD');
    assert.ok(v1.blockers.includes('RECEIPT_DIGEST_MISMATCH'));

    // Tamper receiptDigest directly
    const tamperedDigest = { ...receipt, receiptDigest: 'f'.repeat(64) };
    const v2 = verifyMemFileLakeReceipt(tamperedDigest);
    assert.equal(v2.verify, false);
    assert.ok(v2.blockers.includes('RECEIPT_DIGEST_MISMATCH'));

    // CLI --verify-memfile-lake exits nonzero
    const tamperedPath = path.join(tmpRoot, 'tampered.json');
    fs.writeFileSync(tamperedPath, JSON.stringify(tamperedDigest, null, 2), 'utf8');
    const cliVerify = spawnSync(
      process.execPath,
      [cliPath, '--verify-memfile-lake', tamperedPath],
      { encoding: 'utf8' },
    );
    assert.equal(cliVerify.status, 1);
    assert.equal(JSON.parse(cliVerify.stdout).verify, false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 5: dirty GitLake repository fails closed with DIRTY_LAKE_TREE unless --allow-dirty-staging is set', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake();
  try {
    fs.writeFileSync(path.join(lakeDir, 'uncommitted-note.txt'), 'draft\n', 'utf8');

    const heldReceipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
    });
    assert.equal(heldReceipt.status, 'HOLD');
    assert.ok(heldReceipt.blockers.includes('DIRTY_LAKE_TREE'));
    assert.equal(heldReceipt.gitLake.dirtyTree, true);
    assert.equal(heldReceipt.gitLake.dirtyStagingAllowed, false);

    // With explicit allowDirtyStaging flag, staging receipt honestly records dirtyTree + dirtyStagingAllowed
    const stagedReceipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
      allowDirtyStaging: true,
    });
    assert.equal(stagedReceipt.status, 'PASS');
    assert.equal(stagedReceipt.gitLake.dirtyTree, true);
    assert.equal(stagedReceipt.gitLake.dirtyStagingAllowed, true);
    assert.equal(verifyMemFileLakeReceipt(stagedReceipt, { lakeDir }).verify, true);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('NEGATIVE 6: live GitLake disk tamper or HEAD drift after pinning fails verifyMemFileLakeReceipt', () => {
  const { tmpRoot, lakeDir, workflowPath, checkPath } = createTempGitLake();
  try {
    const receipt = pinMemFileToGitLake({
      lakeDir,
      checkPath,
      targetPath: workflowPath,
    });
    assert.equal(verifyMemFileLakeReceipt(receipt, { lakeDir }).verify, true);

    // Modify workflow file on disk after pin
    fs.writeFileSync(workflowPath, JSON.stringify({ sample: true, tampered: true }), 'utf8');
    const diskFail = verifyMemFileLakeReceipt(receipt, { lakeDir });
    assert.equal(diskFail.verify, false);
    assert.ok(diskFail.blockers.includes('TARGET_DISK_SHA256_MISMATCH'));
    assert.ok(diskFail.blockers.includes('DIRTY_LAKE_TREE'));

    // Commit the tampered file so tree is clean again -> HEAD drift still fails verification
    runGit(lakeDir, ['add', '.']);
    runGit(lakeDir, ['commit', '-m', 'chore(lake): move head']);
    const headDrift = verifyMemFileLakeReceipt(receipt, { lakeDir });
    assert.equal(headDrift.verify, false);
    assert.ok(headDrift.blockers.includes('GITLAKE_HEAD_MOVED'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
