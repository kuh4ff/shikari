module: a01_access
title: Auth-gated path returns 200 to unauthenticated guest (candidate)
url: https://kuashal.tech/dashboard
severity: Medium
confidence: Low
owasp: OWASP:2025 A01
cwe: CWE-862
proof: GET https://kuashal.tech/dashboard as guest -> HTTP 200, body 25539 bytes. Requires L8 validation + cross-account replay (Wave 2) before it is a finding.
status: candidate — requires L8 3-pass validation, not a finding.
