---
name: verify-before-assert
version: 1.0.0
license: MIT
description: Anti-hallucination verification protocol separating observed tool output from assumptions.
---

# Verify-Before-Assert Skill

Never state a file path, symbol name, test count, or live deployment status unless you directly observed it in tool output after your final edit.

## Rules

1. **Re-run after final edit**: Passing tests before your last edit do not certify your final diff.
2. **Exact counts only**: Report exact `passed / failed / skipped` counts from tool output; never extrapolate.
3. **No silent fallbacks**: If a required check, secret, or browser step could not run, report `HOLD` / `UNKNOWN` with the exact blocker.
4. **Separate scopes**: Keep local unit tests, clean-room unpack checks, and live external verification clearly labeled.
