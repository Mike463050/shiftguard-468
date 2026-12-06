---
description: Run the dedicated Double-Check & Verification Squad before any production push or investor demo.
---

# Double-Check & Verification Squad

1. **Double-Checker 1 — Logic & Math Verifier**: Re-verify 468 rolling 4-week math (≥17h/wk OR ≥68h/4wk, first-3-weeks exception), 713 ADW (`payroll / 28`), WFA thresholds (Single 36/72h; Non-Single 144/168/192h), and Prescriptive Swap Solver marginal cost (`0` if already 468-qualified, `estAnnual713` only if newly triggered).
2. **Double-Checker 2 — Live Deployment & Security Verifier**: Confirm `git status` clean, zero console errors, Supabase RLS enabled, no secret keys exposed, and live Vercel URL (`https://shiftguard-468.vercel.app/`) renders cleanly on both mobile and desktop.
