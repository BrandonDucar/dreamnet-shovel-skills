#!/usr/bin/env node
/**
 * package-cross-runtime-bundle.mjs — Crossing #3 Dual-Format Shovel Packager
 * Packages DreamNet Verification Skills Pack v1 into one portable, SHA-256-pinned
 * cross-runtime bundle compatible with:
 *   - agentskills.io (Antigravity, Claude Code, Codex, OpenCode, Hermes) via agentskills/<name>/SKILL.md
 *   - Block Goose 1.37.0 via goose-recipes/*.yaml
 *   - Standalone Node >=20 CLI via cli/proof-gate-cli.mjs
 *
 * Security & Hygiene Gates (Fail Closed):
 *   - Inert P0 skill contracts (no embedded secrets, no private user paths, no broken anchors)
 *   - Rejects deprecated Goose `type: sse` or legacy compromised module references
 *   - Generates deterministic SHA-256 bundle-manifest.json and supports --verify tamper checks
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDirectory, canonicalJson, sha256File } from '../bin/proof-gate-cli.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FORBIDDEN_RECIPE_PATTERNS = [
  { code: 'DEPRECATED_SSE_TRANSPORT', re: /^\s*type:\s*["']?sse["']?\s*$/im },
  { code: 'LEGACY_SYNAPSE_FORBIDDEN', re: /gooseBuzzSynapse|revenue-engine-daemon/i },
  { code: 'INTERNAL_JARGON_LEAK', re: /\b(?:SuperSpine|GitRiver|Farcaster)\b/ },
];

function listFilesRecursive(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full, base));
    } else if (entry.isFile()) {
      out.push(path.relative(base, full).replace(/\\/g, '/'));
    }
  }
  return out;
}

function computeManifestDigest(manifest) {
  const copy = { ...manifest };
  delete copy.manifestDigest;
  return crypto.createHash('sha256').update(canonicalJson(copy)).digest('hex');
}

export function buildCrossRuntimeBundle({
  sourceRoot = ROOT,
  outDir = path.join(ROOT, 'dist', 'cross-runtime-bundle-v1'),
} = {}) {
  const absSrc = path.resolve(sourceRoot);
  const absOut = path.resolve(outDir);

  fs.rmSync(absOut, { recursive: true, force: true });
  fs.mkdirSync(path.join(absOut, 'cli'), { recursive: true });
  fs.mkdirSync(path.join(absOut, 'agentskills'), { recursive: true });
  fs.mkdirSync(path.join(absOut, 'goose-recipes'), { recursive: true });

  // 1. Copy zero-dep Proof Gate CLI + workflow acceptance + MemFile GitLake bridge + license/notice
  fs.mkdirSync(path.join(absOut, 'src'), { recursive: true });
  fs.copyFileSync(path.join(absSrc, 'bin', 'proof-gate-cli.mjs'), path.join(absOut, 'cli', 'proof-gate-cli.mjs'));
  fs.copyFileSync(path.join(absSrc, 'src', 'workflow-acceptance.mjs'), path.join(absOut, 'src', 'workflow-acceptance.mjs'));
  fs.copyFileSync(path.join(absSrc, 'src', 'memfile-lake-pin.mjs'), path.join(absOut, 'src', 'memfile-lake-pin.mjs'));
  for (const doc of ['LICENSE', 'NOTICE', 'README.md']) {
    const p = path.join(absSrc, doc);
    if (fs.existsSync(p)) fs.copyFileSync(p, path.join(absOut, doc));
  }

  // 2. Project skills/*.md into agentskills.io directory layout (agentskills/<slug>/SKILL.md)
  const skillsDir = path.join(absSrc, 'skills');
  const skillNames = [];
  for (const f of fs.readdirSync(skillsDir).filter((x) => x.endsWith('.md')).sort()) {
    const slug = f.replace(/\.md$/i, '');
    const raw = fs.readFileSync(path.join(skillsDir, f), 'utf8');
    if (!/^---\r?\n[\s\S]*?\r?\n---/.test(raw)) {
      throw new Error(`SKILL_FRONTMATTER_MISSING:${f}`);
    }
    const targetDir = path.join(absOut, 'agentskills', slug);
    fs.mkdirSync(targetDir, { recursive: true });
    fs.writeFileSync(path.join(targetDir, 'SKILL.md'), raw, 'utf8');
    skillNames.push(slug);
  }

  // 3. Copy & validate Goose 1.37.0 YAML recipes
  const recipesDir = path.join(absSrc, 'recipes');
  const recipeNames = [];
  for (const f of fs.readdirSync(recipesDir).filter((x) => x.endsWith('.yaml')).sort()) {
    const raw = fs.readFileSync(path.join(recipesDir, f), 'utf8');
    for (const rule of FORBIDDEN_RECIPE_PATTERNS) {
      if (rule.re.test(raw)) {
        throw new Error(`${rule.code}:${f}`);
      }
    }
    fs.writeFileSync(path.join(absOut, 'goose-recipes', f), raw, 'utf8');
    recipeNames.push(f);
  }

  // 4. Enforce Law-6 / Proof-Gate hygiene audit across the staged bundle
  const hygiene = auditDirectory(absOut);
  if (!hygiene.ok) {
    throw new Error(`BUNDLE_HYGIENE_FAILED:${JSON.stringify(hygiene.findings)}`);
  }

  // 5. Build deterministic SHA-256 manifest
  const relFiles = listFilesRecursive(absOut);
  const files = {};
  for (const rel of relFiles) {
    files[rel] = {
      bytes: fs.statSync(path.join(absOut, rel)).size,
      sha256: sha256File(path.join(absOut, rel)),
    };
  }

  const manifest = {
    schema: 'dreamnet.cross-runtime-skills-bundle.v1',
    package: 'dreamnet-shovel-skills',
    version: '1.1.0',
    license: 'MIT',
    inertP0: true,
    runtimes: ['agentskills.io', 'block-goose-1.37+', 'node-cli-20+'],
    skills: skillNames,
    gooseRecipes: recipeNames,
    fileCount: relFiles.length,
    hygienePassed: true,
    files,
  };
  manifest.manifestDigest = computeManifestDigest(manifest);

  const manifestPath = path.join(absOut, 'bundle-manifest.json');
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return { ok: true, outDir: absOut, manifestPath, manifest };
}

export function verifyCrossRuntimeBundle(manifestPath) {
  const absManifest = path.resolve(manifestPath);
  if (!fs.existsSync(absManifest)) {
    return { ok: false, blockers: ['MANIFEST_NOT_FOUND'] };
  }
  const bundleDir = path.dirname(absManifest);
  const manifest = JSON.parse(fs.readFileSync(absManifest, 'utf8'));
  const blockers = [];

  const expectedDigest = computeManifestDigest(manifest);
  if (manifest.manifestDigest !== expectedDigest) {
    blockers.push('MANIFEST_DIGEST_MISMATCH');
  }

  for (const [rel, meta] of Object.entries(manifest.files || {})) {
    const abs = path.join(bundleDir, rel);
    if (!fs.existsSync(abs)) {
      blockers.push(`MISSING_FILE:${rel}`);
      continue;
    }
    const actualSha = sha256File(abs);
    if (actualSha !== meta.sha256) {
      blockers.push(`SHA256_MISMATCH:${rel}`);
    }
  }

  const hygiene = auditDirectory(bundleDir);
  if (!hygiene.ok) {
    blockers.push('HYGIENE_REGRESSION');
  }

  return {
    ok: blockers.length === 0,
    blockers,
    fileCount: Object.keys(manifest.files || {}).length,
    manifestDigest: manifest.manifestDigest,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const verifyIdx = process.argv.indexOf('--verify');
  if (verifyIdx >= 0 && process.argv[verifyIdx + 1]) {
    const res = verifyCrossRuntimeBundle(process.argv[verifyIdx + 1]);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  const res = buildCrossRuntimeBundle();
  console.log(JSON.stringify({
    ok: res.ok,
    outDir: res.outDir,
    fileCount: res.manifest.fileCount,
    skills: res.manifest.skills,
    gooseRecipes: res.manifest.gooseRecipes,
    manifestDigest: res.manifest.manifestDigest,
  }, null, 2));
}
