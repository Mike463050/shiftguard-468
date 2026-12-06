---
description: Run the 2-Agent Debug & Double-Check Squad on any HTML/JS/Python code change.
---

# Debug & Double-Check Squad

1. **Agent 1 — Deterministic Engine Verifier**: Extract `<script>` blocks and run real JavaScript syntax validation (`node --check` or `osascript -l JavaScript`) plus unit tests for 468/713 calculations.
2. **Agent 2 — Frontend Edge-Case QA Reviewer**: Audit for null DOM references, broken event handlers, unescaped template quotes, `localStorage` / Supabase token expiry fallbacks, and mobile responsiveness.
3. Fix every detected issue immediately and re-run verification until exit code is `0` before replying.
