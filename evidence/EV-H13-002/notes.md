module: h13_payload
title: Cache behaviour changes with an unkeyed header (candidate)
url: https://kuashal.tech/
severity: Low
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-524
proof: payload-ref="Web Cache Deception/Intruders/param_miner_lowercase_headers.txt":2 sha256:8766d5acfb6177fe677fb9399ae925e8ea722919073c37175b214d75e7081a63 param=header:accept-application | response became cacheable only with header "accept-application" present. Confirm with a second-role fetch before reporting.
status: candidate — requires L8 3-pass validation, not a finding.
