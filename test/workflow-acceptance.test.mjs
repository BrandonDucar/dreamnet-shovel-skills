import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  WORKFLOW_ACCEPTANCE_SCHEMA,
  BUYER_ACCEPTANCE_SCHEMA,
  PROOF_DROP_LOCAL_SCHEMA,
  DREAMCLOSE_ADAPTER_SCHEMA,
  sha256Hex,
  computePatchReceiptId,
  verifyPatchReceiptIntegrity,
  scanRedactionSafety,
  buildWorkflowAcceptancePack,
  verifyWorkflowAcceptancePack,
  issueBuyerAcceptanceReceipt,
  verifyBuyerAcceptanceReceipt,
  validateDreamCloseChecklistTransition,
} from '../src/workflow-acceptance.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(root, 'bin', 'proof-gate-cli.mjs');

function makeSamplePatchReceipt(overrides = {}) {
  const body = {
    schema: 'patch-receipt.v1',
    status: 'issued',
    repo_path: '/workspace/sprint/lead-check-workflow',
    repo_remote: 'https://github.com/example-org/n8n-lead-check.git',
    base_ref: 'n8n-v2.50.7',
    base_sha: '1111111111111111111111111111111111111111',
    head_ref: 'n8n-v3.5.6-fixed-mapping',
    head_sha: '2222222222222222222222222222222222222222',
    diff_sha256: sha256Hex('workflows/lead-check-mapping-v3.5.6.json'),
    files_changed: [{ path: 'workflows/lead-check.json', added: 14, deleted: 4, binary: false }],
    total_changed_lines: 18,
    bounds: { allowed_globs: ['workflows/*.json'], max_files: 3, max_changed_lines: 100 },
    checks: [{ name: 'test_command_passes', pass: true, detail: 'node lead-check.js exited 0' }],
    violations: [],
    test: { command: 'node lead-check.js', exit_code: 0, output_sha256: sha256Hex('ok'), output_bytes: 2, pass: true },
    declared_at: '2026-12-12T07:00:00Z',
    issued_at: '2026-12-12T07:30:00Z',
    issuer: 'sprint-verifier',
    signed: false,
    ...overrides,
  };
  const receipt_id = overrides.receipt_id ?? computePatchReceiptId(body);
  return { ...body, signature: null, receipt_id };
}

function makeSampleSprintInput(overrides = {}) {
  const patchReceipt = makeSamplePatchReceipt();
  return {
    sprintId: 'sprint-lead-check-demo-01',
    workflowName: 'n8n Web Form -> CRM Intake Cutover (lead-check)',
    offerUrl: 'https://ducar-decision-audit.pages.dev/workflow-acceptance/lead-check/',
    environment: 'synthetic_rehearsal',
    synthetic: true,
    operator: 'ducar-acceptance-verifier',
    issuedAt: '2026-12-12T08:00:00.000Z',
    expiresAt: '2026-12-26T08:00:00.000Z',
    redactionPolicy: {
      policyVersion: 'law6-redaction.v1',
      piiScrubbed: true,
      allowSyntheticInvalidDomainsOnly: true,
      scrubbedFieldClasses: ['email', 'phone', 'webhook_secret', 'raw_payload_pii', 'local_paths'],
      retentionDays: 30,
    },
    inputs: {
      workflowId: 'DreamNetPilot444',
      baselineVersion: 'n8n-2.50.7',
      targetVersion: 'n8n-3.5.6',
      expectedSpec: [
        { id: 'F01', team: 'North', name: 'Example A', email: 'a@example.invalid', phone: 'demo-A', source: 'Search' },
        { id: 'F02', team: 'North', name: 'Example B', email: 'b@example.invalid', phone: 'demo-B', source: 'Social' },
      ],
      leadCheckReports: [
        { mode: 'repeat', outcome: 'Hold', issues: ['F01 duplicate', 'F02 missing'] },
        { mode: 'fixed', outcome: 'Pass', issues: [] },
      ],
    },
    diff: {
      summary: 'Alias mobile tel/email_address fields and idempotent CRM upsert key on F01/F02',
      baseRef: 'n8n-2.50.7',
      headRef: 'n8n-v3.5.6-fixed-mapping',
      filesChangedCount: 1,
      patchReceipt,
    },
    testResults: {
      command: 'node lead-check.js && node test.cjs',
      outcome: 'Pass',
      passed: 13,
      failed: 0,
      negativeCount: 3,
      cases: [
        { id: 'repeat-duplicate-hold', kind: 'negative', status: 'Pass' },
        { id: 'lost-mobile-hold', kind: 'negative', status: 'Pass' },
        { id: 'wrong-team-hold', kind: 'negative', status: 'Pass' },
        { id: 'fixed-replay-pass', kind: 'positive', status: 'Pass' },
      ],
    },
    ...overrides,
  };
}

test('POSITIVE 1: builds & verifies workflow_acceptance.v1 pack with Proof Drop and patch-receipt hashes', () => {
  const input = makeSampleSprintInput();
  const pack = buildWorkflowAcceptancePack(input);
  assert.equal(pack.schema, WORKFLOW_ACCEPTANCE_SCHEMA);
  assert.equal(pack.offerPriceUsd, 2500);
  assert.equal(pack.customerAcceptance, false);
  assert.equal(pack.signableForDelivery, true);
  assert.equal(pack.evidenceBoundary.spendUsd, 0);
  assert.equal(pack.evidenceBoundary.authorityGranted, false);
  assert.equal(pack.proofDropProjection.schema, PROOF_DROP_LOCAL_SCHEMA);
  assert.match(pack.hashes.packDigest, /^[a-f0-9]{64}$/);
  assert.match(pack.proofDropProjection.receiptHash, /^[a-f0-9]{64}$/);

  const verified = verifyWorkflowAcceptancePack(pack, { nowIso: '2026-12-12T12:00:00.000Z' });
  assert.equal(verified.ok, true);
  assert.equal(verified.status, 'PASS');
  assert.deepEqual(verified.blockers, []);
  assert.equal(verified.piiFindingsCount, 0);
});

test('POSITIVE 2: pinned disk files verify SHA-256 and issue -> verify buyer acceptance receipt + DreamClose payloads', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-wa-pos-'));
  try {
    const logPath = path.join(tmpDir, 'fixed-run.json');
    fs.writeFileSync(logPath, JSON.stringify({ mode: 'fixed', outcome: 'Pass' }) + '\n', 'utf8');

    const pack = buildWorkflowAcceptancePack(
      makeSampleSprintInput({ pinnedFiles: ['fixed-run.json'] }),
      { baseDir: tmpDir },
    );
    const verifiedPack = verifyWorkflowAcceptancePack(pack, {
      baseDir: tmpDir,
      nowIso: '2026-12-13T10:00:00.000Z',
    });
    assert.equal(verifiedPack.ok, true);

    const buyerReceipt = issueBuyerAcceptanceReceipt(
      pack,
      {
        acceptedByName: 'Example Agency Sponsor',
        acceptedByRole: 'Operations Lead',
        acceptedAt: '2026-12-13T11:00:00.000Z',
        evidencePackSha256: pack.hashes.packDigest,
        confirmationChannel: 'email',
        confirmationRefDigest: sha256Hex('signed-email-confirmation-thread-001'),
        closeId: 'c-sprint-001',
      },
      { baseDir: tmpDir },
    );

    assert.equal(buyerReceipt.schema, BUYER_ACCEPTANCE_SCHEMA);
    assert.equal(buyerReceipt.customerAcceptance, true);
    assert.equal(buyerReceipt.authorityGranted, false);
    assert.equal(buyerReceipt.dreamClosePayloads.schema, DREAMCLOSE_ADAPTER_SCHEMA);
    assert.equal(buyerReceipt.dreamClosePayloads.paymentSchedule, 'single');
    assert.equal(buyerReceipt.dreamClosePayloads.buildChecklistRequest.evidence.sha256, pack.hashes.packDigest);
    assert.equal(
      buyerReceipt.dreamClosePayloads.handoverChecklistRequest.buyerAcceptance.evidencePackSha256,
      pack.hashes.packDigest,
    );

    const verifiedBuyer = verifyBuyerAcceptanceReceipt(buyerReceipt, pack, { baseDir: tmpDir });
    assert.equal(verifiedBuyer.ok, true);
    assert.equal(verifiedBuyer.status, 'PASS');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('POSITIVE 3: DreamClose build & handover checklist adapter validates matching SHA-256 chain', () => {
  const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());
  const buyerReceipt = issueBuyerAcceptanceReceipt(pack, {
    acceptedByName: 'Sponsor Name',
    acceptedAt: '2026-12-12T15:00:00.000Z',
    evidencePackSha256: pack.hashes.packDigest,
    confirmationChannel: 'signed_pdf',
    confirmationRefDigest: sha256Hex('pdf-bytes-ref'),
  });
  const { buildChecklistRequest, handoverChecklistRequest } = buyerReceipt.dreamClosePayloads;
  const bRes = validateDreamCloseChecklistTransition({}, buildChecklistRequest);
  assert.equal(bRes.ok, true);
  assert.equal(bRes.httpStatus, 200);

  const hRes = validateDreamCloseChecklistTransition({ evidence: buildChecklistRequest.evidence }, handoverChecklistRequest);
  assert.equal(hRes.ok, true);
  assert.equal(hRes.httpStatus, 200);
});

test('POSITIVE 4: CLI end-to-end --build-sprint-pack -> --verify-sprint-pack -> --buyer-accept -> --verify-buyer-receipt', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-wa-cli-'));
  try {
    const inputPath = path.join(tmpDir, 'sprint-input.json');
    const packPath = path.join(tmpDir, 'pack.json');
    const acceptPath = path.join(tmpDir, 'accept.json');
    const buyerPath = path.join(tmpDir, 'buyer-receipt.json');

    fs.writeFileSync(inputPath, JSON.stringify(makeSampleSprintInput(), null, 2), 'utf8');

    const p1 = spawnSync(process.execPath, [cliPath, '--build-sprint-pack', inputPath, '--out', packPath], { encoding: 'utf8' });
    assert.equal(p1.status, 0, p1.stderr);
    const builtPack = JSON.parse(fs.readFileSync(packPath, 'utf8'));

    const p2 = spawnSync(process.execPath, [cliPath, '--verify-sprint-pack', packPath, '--now', '2026-12-12T12:00:00.000Z'], { encoding: 'utf8' });
    assert.equal(p2.status, 0, p2.stderr);
    assert.equal(JSON.parse(p2.stdout).status, 'PASS');

    fs.writeFileSync(
      acceptPath,
      JSON.stringify({
        acceptedByName: 'Agency Reviewer',
        acceptedAt: '2026-12-12T13:00:00.000Z',
        evidencePackSha256: builtPack.hashes.packDigest,
        confirmationChannel: 'email',
        confirmationRefDigest: sha256Hex('email-ref-01'),
      }),
      'utf8',
    );
    const p3 = spawnSync(
      process.execPath,
      [cliPath, '--buyer-accept', packPath, '--acceptance', acceptPath, '--out', buyerPath],
      { encoding: 'utf8' },
    );
    assert.equal(p3.status, 0, p3.stderr);

    const p4 = spawnSync(
      process.execPath,
      [cliPath, '--verify-buyer-receipt', buyerPath, '--pack', packPath, '--now', '2026-12-12T14:00:00.000Z'],
      { encoding: 'utf8' },
    );
    assert.equal(p4.status, 0, p4.stderr);
    assert.equal(JSON.parse(p4.stdout).status, 'PASS');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('NEGATIVE 1: tampered pack inputs, diff, or packDigest FAILS closed', () => {
  const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());

  // Mutate inputs without updating hashes
  const tamperedInputs = structuredClone(pack);
  tamperedInputs.inputs.targetVersion = 'n8n-9.9.9-forged';
  const r1 = verifyWorkflowAcceptancePack(tamperedInputs, { nowIso: '2026-12-12T12:00:00.000Z' });
  assert.equal(r1.ok, false);
  assert.equal(r1.status, 'HOLD');
  assert.ok(r1.blockers.includes('INPUTS_SHA256_MATCH'));
  assert.ok(r1.blockers.includes('PACK_DIGEST_MATCH'));

  // Mutate Proof Drop projection hash
  const tamperedPd = structuredClone(pack);
  tamperedPd.proofDropProjection.receiptHash = '0'.repeat(64);
  const r2 = verifyWorkflowAcceptancePack(tamperedPd, { nowIso: '2026-12-12T12:00:00.000Z' });
  assert.equal(r2.ok, false);
  assert.ok(r2.blockers.includes('PROOF_DROP_PROJECTION_MATCH'));
});

test('NEGATIVE 2: modified pinned disk artifact FAILS closed', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-wa-disk-'));
  try {
    const file = path.join(tmpDir, 'evidence.json');
    fs.writeFileSync(file, '{"ok":true}\n', 'utf8');
    const pack = buildWorkflowAcceptancePack(makeSampleSprintInput({ pinnedFiles: ['evidence.json'] }), { baseDir: tmpDir });
    assert.equal(verifyWorkflowAcceptancePack(pack, { baseDir: tmpDir, nowIso: '2026-12-12T12:00:00.000Z' }).ok, true);

    fs.writeFileSync(file, '{"ok":false,"tampered":1}\n', 'utf8');
    const res = verifyWorkflowAcceptancePack(pack, { baseDir: tmpDir, nowIso: '2026-12-12T12:00:00.000Z' });
    assert.equal(res.ok, false);
    assert.ok(res.blockers.includes('PINNED_DISK_FILES_MATCH'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('NEGATIVE 3: missing or un-scrubbed redaction policy FAILS closed at build and verify', () => {
  assert.throws(
    () => buildWorkflowAcceptancePack(makeSampleSprintInput({ redactionPolicy: undefined })),
    /MISSING_REDACTION_POLICY/,
  );
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          redactionPolicy: {
            policyVersion: 'law6-redaction.v1',
            piiScrubbed: false,
            scrubbedFieldClasses: ['email'],
          },
        }),
      ),
    /REDACTION_PII_NOT_SCRUBBED/,
  );

  // Tamper redactionPolicy on an existing pack
  const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());
  pack.redactionPolicy.piiScrubbed = false;
  const v = verifyWorkflowAcceptancePack(pack, { nowIso: '2026-12-12T12:00:00.000Z' });
  assert.equal(v.ok, false);
  assert.ok(v.blockers.includes('REDACTION_POLICY_VALID'));
});

test('NEGATIVE 4: real PII (email/phone), private paths, LAN IP, or secret key FAILS closed', () => {
  const realEmail = ['prospect', 'agency-domain.com'].join('@');
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          diff: {
            summary: `Fixed route for ${realEmail}`,
            diffSha256: sha256Hex('x'),
          },
        }),
      ),
    /PII_EMAIL_ADDRESS/,
  );

  const phone = ['+1', '561', '555', '0199'].join('');
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          diff: { summary: `Callback ${phone}`, diffSha256: sha256Hex('x') },
        }),
      ),
    /PII_PHONE_NUMBER/,
  );

  const privPath = ['C:', 'Users', 'owner', 'Desktop', 'lead.csv'].join('\\');
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          diff: { summary: `Imported ${privPath}`, diffSha256: sha256Hex('x') },
        }),
      ),
    /PRIVATE_HOME_PATH/,
  );

  const fakeStripe = ['sk', 'live', 'TESTFIXTURE001122334455'].join('_');
  const findings = scanRedactionSafety({ note: `secret=${fakeStripe}`, host: 'http://192.168.1.44:5678' });
  assert.ok(findings.some((f) => f.rule === 'SECRET_OR_CREDENTIAL'));
  assert.ok(findings.some((f) => f.rule === 'PRIVATE_NETWORK_HOST'));
});

test('NEGATIVE 5: stale or expired approval window FAILS closed and blocks buyer acceptance', () => {
  const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());
  // Verify after pack.expiresAt (2026-12-26T08:00:00Z)
  const stale = verifyWorkflowAcceptancePack(pack, { nowIso: '2026-12-26T08:00:01.000Z' });
  assert.equal(stale.ok, false);
  assert.equal(stale.status, 'HOLD');
  assert.ok(stale.blockers.includes('APPROVAL_NOT_STALE'));

  // Issuing buyer acceptance after expiry must throw
  assert.throws(
    () =>
      issueBuyerAcceptanceReceipt(pack, {
        acceptedByName: 'Late Buyer',
        acceptedAt: '2026-12-27T00:00:00.000Z',
        evidencePackSha256: pack.hashes.packDigest,
        confirmationChannel: 'email',
        confirmationRefDigest: sha256Hex('late-email'),
      }),
    /PACK_VERIFICATION_FAILED:APPROVAL_NOT_STALE/,
  );

  // Unbounded >30 day approval window refused at build time
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          issuedAt: '2026-12-12T08:00:00.000Z',
          expiresAt: '2027-03-01T08:00:00.000Z',
        }),
      ),
    /INVALID_EXPIRY_WINDOW/,
  );
});

test('NEGATIVE 6: tampered or refused patch-receipt.v1 FAILS closed', () => {
  const tamperedPr = makeSamplePatchReceipt();
  tamperedPr.total_changed_lines = 9999; // corrupt without recomputing receipt_id
  const check = verifyPatchReceiptIntegrity(tamperedPr);
  assert.equal(check.ok, false);
  assert.ok(check.blockers.includes('PATCH_RECEIPT_ID_MISMATCH'));

  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          diff: {
            summary: 'Tampered patch receipt',
            patchReceipt: tamperedPr,
          },
        }),
      ),
    /INVALID_PATCH_RECEIPT:PATCH_RECEIPT_ID_MISMATCH/,
  );

  const refusedPr = makeSamplePatchReceipt({ status: 'refused' });
  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          diff: {
            summary: 'Refused patch receipt',
            patchReceipt: refusedPr,
          },
        }),
      ),
    /PATCH_RECEIPT_NOT_ISSUED/,
  );
});

test('NEGATIVE 7: HOLD test pack or zero negative tests CANNOT issue a buyer acceptance receipt', () => {
  const holdPack = buildWorkflowAcceptancePack(
    makeSampleSprintInput({
      allowHoldPack: true,
      testResults: {
        command: 'node lead-check.js',
        outcome: 'Hold',
        passed: 1,
        failed: 1,
        negativeCount: 1,
      },
    }),
  );
  assert.equal(holdPack.signableForDelivery, false);

  const v = verifyWorkflowAcceptancePack(holdPack, { nowIso: '2026-12-12T12:00:00.000Z', requireSignable: true });
  assert.equal(v.ok, false);
  assert.ok(v.blockers.includes('DELIVERY_SIGNABLE_PASS'));

  assert.throws(
    () =>
      issueBuyerAcceptanceReceipt(holdPack, {
        acceptedByName: 'Buyer',
        acceptedAt: '2026-12-12T12:00:00.000Z',
        evidencePackSha256: holdPack.hashes.packDigest,
        confirmationChannel: 'email',
        confirmationRefDigest: sha256Hex('ref'),
      }),
    /DELIVERY_SIGNABLE_PASS/,
  );

  assert.throws(
    () =>
      buildWorkflowAcceptancePack(
        makeSampleSprintInput({
          testResults: { command: 'node test.cjs', outcome: 'Pass', passed: 5, failed: 0, negativeCount: 0 },
        }),
      ),
    /TEST_RESULTS_NOT_PASSING_OR_MISSING_NEGATIVE_TEST/,
  );
});

test('NEGATIVE 8: buyer acceptance digest mismatch & DreamClose handover 409 guard FAIL closed', () => {
  const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());
  const wrongDigest = 'f'.repeat(64);
  assert.throws(
    () =>
      issueBuyerAcceptanceReceipt(pack, {
        acceptedByName: 'Buyer',
        acceptedAt: '2026-12-12T12:00:00.000Z',
        evidencePackSha256: wrongDigest,
        confirmationChannel: 'email',
        confirmationRefDigest: sha256Hex('ref'),
      }),
    /EVIDENCE_DIGEST_MISMATCH/,
  );

  const buyerReceipt = issueBuyerAcceptanceReceipt(pack, {
    acceptedByName: 'Buyer',
    acceptedAt: '2026-12-12T12:00:00.000Z',
    evidencePackSha256: pack.hashes.packDigest,
    confirmationChannel: 'email',
    confirmationRefDigest: sha256Hex('ref'),
  });

  // Tamper acceptanceReceiptId
  const forgedBuyer = structuredClone(buyerReceipt);
  forgedBuyer.acceptedByName = 'Forged Name';
  const vb = verifyBuyerAcceptanceReceipt(forgedBuyer, pack);
  assert.equal(vb.ok, false);
  assert.ok(vb.blockers.includes('ACCEPTANCE_RECEIPT_ID_MISMATCH'));

  // DreamClose adapter refuses handover without build evidence or with mismatched digest (409)
  const noBuild = validateDreamCloseChecklistTransition({}, buyerReceipt.dreamClosePayloads.handoverChecklistRequest);
  assert.equal(noBuild.ok, false);
  assert.equal(noBuild.httpStatus, 409);
  assert.equal(noBuild.code, 'MISSING_BUILD_EVIDENCE_ON_CLOSE');

  const mismatchedClose = validateDreamCloseChecklistTransition(
    { evidence: { sha256: 'a'.repeat(64), schema: WORKFLOW_ACCEPTANCE_SCHEMA, artifactRef: 'proofdrop:x' } },
    buyerReceipt.dreamClosePayloads.handoverChecklistRequest,
  );
  assert.equal(mismatchedClose.ok, false);
  assert.equal(mismatchedClose.httpStatus, 409);
  assert.equal(mismatchedClose.code, 'EVIDENCE_DIGEST_MISMATCH');
});

test('NEGATIVE 9: prototype pollution (__proto__) in untrusted input is rejected fail-closed', () => {
  const malicious = JSON.parse('{"sprintId":"x","__proto__":{"polluted":true}}');
  assert.throws(() => buildWorkflowAcceptancePack(malicious), /FORBIDDEN_PROTO_KEY/);
});

test('NEGATIVE 10: CLI --verify-sprint-pack exits nonzero on stale or tampered pack', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-wa-cli-neg-'));
  try {
    const pack = buildWorkflowAcceptancePack(makeSampleSprintInput());
    const packPath = path.join(tmpDir, 'pack.json');
    fs.writeFileSync(packPath, JSON.stringify(pack, null, 2), 'utf8');

    const staleProc = spawnSync(
      process.execPath,
      [cliPath, '--verify-sprint-pack', packPath, '--now', '2027-01-15T00:00:00.000Z'],
      { encoding: 'utf8' },
    );
    assert.notEqual(staleProc.status, 0);
    assert.equal(JSON.parse(staleProc.stdout).status, 'HOLD');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
