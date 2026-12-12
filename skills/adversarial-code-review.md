---
name: adversarial-code-review
version: 1.0.0
license: MIT
description: Hunts unauthenticated routes, false-green error handlers, cryptographic downgrades, and leaked secrets.
---

# Adversarial Code Review Skill

Assume happy-path tests already pass. Actively hunt for failure modes:

1. **Auth & Fail-Closed Defaults**: Verify missing keys/tokens return `401`/`503` or nonzero exit, never silent fallbacks.
2. **False-Green Error Handling**: Check `try/catch`, `fetch()`, and CLI wrappers for swallowed errors that still emit `200`/`PASS`.
3. **Digest & Integrity Bypass**: Verify recomputing a tampered payload hash or modifying a pinned file on disk causes verification to fail loudly.
4. **Hygiene & Secret Leaks**: Scan outbound artifacts for hardcoded API tokens, private keys, local home-directory paths, or broken checkout/inquiry links.
5. **Formula Injection**: Ensure CSV exports guard leading `=`, `+`, `-`, `@`, tab, and carriage return characters.
