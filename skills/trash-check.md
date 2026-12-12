---
name: trash-check
version: 1.0.0
license: MIT
description: Browser visual QA contract across desktop (1440x900) and mobile (390x844) viewports before shipping UI.
---

# Visual Trash-Check Skill

Do not approve a web page or storefront from HTML/CSS source inspection alone.

## Checklist

1. Serve the target HTML/app over local HTTP (`127.0.0.1`) and render in headless Chromium.
2. Capture `1440x900` desktop and `390x844` mobile screenshots.
3. Verify zero horizontal overflow (`document.documentElement.scrollWidth <= window.innerWidth`).
4. Inspect rendered PNGs directly by eye for:
   - Clipped headlines, overlapping controls, or squeezed multi-column cards
   - Unreadable text contrast or missing focus outlines
   - Broken links, dead contact-offer anchors, or placeholder copy
   - Uncaught console / runtime exceptions
5. If any defect is found, fix the layout/CSS and re-capture screenshots before approving.
