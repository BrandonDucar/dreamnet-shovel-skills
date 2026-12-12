import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  evaluateProofGate,
  verifyProofReceipt,
  auditContentForHygiene,
  auditDirectory,
  sha256File,
} from '../bin/proof-gate-cli.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(root, 'bin', 'proof-gate-cli.mjs');

test('POSITIVE: proof gate returns PASS with sha256 receipt when tests + negative test pass', () => {
  const res = evaluateProofGate({
    taskTitle: 'DreamConnect v0.2.2 auth & handoff repair',
    evidenceLevel: 'RUNTIME-VERIFIED',
    commandsRun: ['node --test test/*.test.mjs'],
    passedCount: 29,
    failedCount: 0,
    negativeTestCount: 5,
    visualCheckedByEye: true,
  });
  assert.equal(res.status, 'PASS');
  assert.deepEqual(res.blockers, []);
  assert.equal(res.receiptDigest.length, 64);
  const verified = verifyProofReceipt(res, { baseDir: root });
  assert.equal(verified.ok, true);
});

test('NEGATIVE: missing negative tests, failing tests, or failed visual check force HOLD', () => {
  const noNeg = evaluateProofGate({
    taskTitle: 'Happy path only',
    evidenceLevel: 'CODE-VERIFIED',
    commandsRun: ['npm test'],
    passedCount: 10,
    failedCount: 0,
    negativeTestCount: 0,
  });
  assert.equal(noNeg.status, 'HOLD');
  assert.ok(noNeg.blockers.includes('MISSING_NEGATIVE_TEST'));

  const badVis = evaluateProofGate({
    taskTitle: 'Unchecked landing page',
    evidenceLevel: 'CODE-VERIFIED',
    commandsRun: ['npm test'],
    passedCount: 4,
    failedCount: 1,
    negativeTestCount: 1,
    visualCheckedByEye: false,
  });
  assert.equal(badVis.status, 'HOLD');
  assert.ok(badVis.blockers.includes('FAILING_TESTS_PRESENT'));
  assert.ok(badVis.blockers.includes('VISUAL_TRASH_CHECK_NOT_PASSED'));
});

test('POSITIVE: all Goose recipe YAML bundles and Markdown skills exist and avoid internal jargon', () => {
  for (const f of ['proof-gate.yaml', 'trash-check.yaml', 'adversarial-code-review.yaml']) {
    const raw = fs.readFileSync(path.join(root, 'recipes', f), 'utf8');
    assert.match(raw, /version:/);
    assert.match(raw, /instructions:/);
    assert.ok(!raw.includes('SuperSpine'), `internal jargon leaked in ${f}`);
  }
  for (const s of ['proof-gate.md', 'trash-check.md', 'verify-before-assert.md', 'adversarial-code-review.md']) {
    const raw = fs.readFileSync(path.join(root, 'skills', s), 'utf8');
    assert.match(raw, /license:\s*MIT/);
    assert.ok(!raw.includes('SuperSpine'), `internal jargon leaked in ${s}`);
  }
});

test('NEGATIVE: tampered receipt digest or modified pinned file FAILS verifyProofReceipt', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proof-gate-neg-'));
  try {
    const targetFile = path.join(tmpDir, 'artifact.txt');
    fs.writeFileSync(targetFile, 'clean release payload v1\n', 'utf8');
    const receipt = evaluateProofGate({
      taskTitle: 'Clean artifact check',
      evidenceLevel: 'RUNTIME-VERIFIED',
      commandsRun: ['node --test'],
      passedCount: 4,
      failedCount: 0,
      negativeTestCount: 2,
      fileDigests: { 'artifact.txt': sha256File(targetFile) },
    });
    assert.equal(receipt.status, 'PASS');
    assert.equal(verifyProofReceipt(receipt, { baseDir: tmpDir }).ok, true);

    // 1. Tamper receipt field without updating digest
    const tamperedReceipt = { ...receipt, passedCount: 999 };
    const res1 = verifyProofReceipt(tamperedReceipt, { baseDir: tmpDir });
    assert.equal(res1.ok, false);
    assert.ok(res1.blockers.includes('RECEIPT_DIGEST_MISMATCH'));

    // 2. Modify pinned file on disk even if receiptDigest itself is intact
    fs.writeFileSync(targetFile, 'tampered payload\n', 'utf8');
    const res2 = verifyProofReceipt(receipt, { baseDir: tmpDir });
    assert.equal(res2.ok, false);
    assert.ok(res2.blockers.includes('FILE_DIGEST_MISMATCH:artifact.txt'));

    // 3. CLI --verify exits nonzero on tampered receipt JSON
    const receiptPath = path.join(tmpDir, 'receipt.json');
    fs.writeFileSync(receiptPath, JSON.stringify(tamperedReceipt, null, 2), 'utf8');
    const cliProc = spawnSync(process.execPath, [cliPath, '--verify', receiptPath, '--base-dir', tmpDir], {
      encoding: 'utf8',
    });
    assert.notEqual(cliProc.status, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('NEGATIVE: secret-bearing fixture, private user path, and broken contact-offer link FAIL audit & proof gate', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proof-gate-hygiene-'));
  try {
    const fakeStripeSecret = ['sk', 'live', 'FIXTURE9988776655443322'].join('_');
    const fakeAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const privateWinPath = ['C:', 'Users', 'brand', 'secret-notes.txt'].join('\\');
    const privatePosixPath = ['', 'Users', 'brand', '.env'].join('/');
    const brokenAnchor = ['#contact', 'offer=skills-pack-29'].join('?');

    const fixturePath = path.join(tmpDir, 'leaky.txt');
    fs.writeFileSync(
      fixturePath,
      `key=${fakeStripeSecret}\naws=${fakeAwsKey}\nwin=${privateWinPath}\nmac=${privatePosixPath}\nurl=https://dreamnet.ink/${brokenAnchor}\n`,
      'utf8',
    );

    const audit = auditDirectory(tmpDir);
    assert.equal(audit.ok, false);
    assert.ok(audit.blockers.includes('PRIVATE_HOME_PATH'));
    assert.ok(audit.blockers.includes('SECRET_OR_API_KEY'));
    assert.ok(audit.blockers.includes('BROKEN_CONTACT_OFFER_ANCHOR'));

    const gated = evaluateProofGate({
      taskTitle: 'Leaky fixture attempt',
      evidenceLevel: 'CODE-VERIFIED',
      commandsRun: ['node --test'],
      passedCount: 2,
      failedCount: 0,
      negativeTestCount: 1,
      hygieneFindings: audit.findings,
    });
    assert.equal(gated.status, 'HOLD');
    assert.ok(gated.blockers.includes('HYGIENE_OR_SECRET_VIOLATION'));

    const cliAudit = spawnSync(process.execPath, [cliPath, '--audit', tmpDir], { encoding: 'utf8' });
    assert.notEqual(cliAudit.status, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('POSITIVE: storefront HTML uses /inquiry?offer= links, exact $350 Motion Blueprint Stripe link + disclosure, and passes hygiene audit', () => {
  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  assert.deepEqual(auditContentForHygiene(html, 'public/index.html'), []);
  assert.match(html, /https:\/\/dreamnet\.ink\/inquiry\?offer=skills-pack-29/);
  assert.match(html, /https:\/\/dreamnet\.ink\/inquiry\?offer=skills-pack-99/);
  assert.match(html, /https:\/\/buy\.stripe\.com\/6oUfZh66R3BE2TS7SHbQY03/);
  assert.match(html, /1 slot open/i);
  assert.match(html, /Florida/i);
  assert.match(html, /email fit check/i);

  const stripeMatches = html.match(/https:\/\/buy\.stripe\.com\/[A-Za-z0-9]+/g) || [];
  assert.deepEqual(stripeMatches, ['https://buy.stripe.com/6oUfZh66R3BE2TS7SHbQY03']);

  const cliRes = JSON.parse(execFileSync(process.execPath, [cliPath, '--audit', root], { encoding: 'utf8' }));
  assert.equal(cliRes.ok, true);
});
