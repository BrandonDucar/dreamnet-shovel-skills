// Positive + Negative tests for Crossing #3 Dual-Format agentskills.io + Goose 1.37.0 Packager
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildCrossRuntimeBundle,
  verifyCrossRuntimeBundle,
} from '../scripts/package-cross-runtime-bundle.mjs';

test('POSITIVE: packages inert agentskills.io SKILL.md dirs + Goose YAML recipes + CLI with valid SHA-256 manifest', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-cross-bundle-pos-'));
  try {
    const built = buildCrossRuntimeBundle({ outDir: tmp });
    assert.equal(built.ok, true);
    assert.equal(built.manifest.inertP0, true);
    assert.equal(built.manifest.hygienePassed, true);
    assert.ok(built.manifest.skills.includes('proof-gate'));
    assert.ok(built.manifest.gooseRecipes.includes('proof-gate.yaml'));
    assert.equal(fs.existsSync(path.join(tmp, 'agentskills', 'proof-gate', 'SKILL.md')), true);
    assert.equal(fs.existsSync(path.join(tmp, 'goose-recipes', 'proof-gate.yaml')), true);
    assert.equal(fs.existsSync(path.join(tmp, 'cli', 'proof-gate-cli.mjs')), true);

    const verified = verifyCrossRuntimeBundle(built.manifestPath);
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.blockers, []);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('NEGATIVE: tampering with a packaged SKILL.md or manifest digest fails closed', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dn-cross-bundle-neg-'));
  try {
    const built = buildCrossRuntimeBundle({ outDir: tmp });
    assert.equal(verifyCrossRuntimeBundle(built.manifestPath).ok, true);

    // 1. Modify a packaged skill file on disk
    const skillPath = path.join(tmp, 'agentskills', 'proof-gate', 'SKILL.md');
    fs.appendFileSync(skillPath, '\n<!-- tampered -->\n', 'utf8');
    const v1 = verifyCrossRuntimeBundle(built.manifestPath);
    assert.equal(v1.ok, false);
    assert.ok(v1.blockers.some((b) => b.startsWith('SHA256_MISMATCH:agentskills/proof-gate/SKILL.md')));

    // 2. Tamper manifest metadata without recomputing manifestDigest
    const parsed = JSON.parse(fs.readFileSync(built.manifestPath, 'utf8'));
    parsed.version = '9.9.9-forged';
    fs.writeFileSync(built.manifestPath, JSON.stringify(parsed, null, 2), 'utf8');
    const v2 = verifyCrossRuntimeBundle(built.manifestPath);
    assert.equal(v2.ok, false);
    assert.ok(v2.blockers.includes('MANIFEST_DIGEST_MISMATCH'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
