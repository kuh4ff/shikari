module: h25_pwa
title: Service worker present at /sw.js (surface, note)
url: https://kuashal.tech/sw.js
severity: Info
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-200
proof: Service worker file is fetchable. Check its scope (/) and whether it caches authenticated responses before reporting anything.
status: candidate — requires L8 3-pass validation, not a finding.
