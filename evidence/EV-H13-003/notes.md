module: h13_payload
title: Cache behaviour changes with an unkeyed header (candidate)
url: https://kuashal.tech/
severity: Low
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-524
proof: payload-ref="Web Cache Deception/Intruders/param_miner_lowercase_headers.txt":3 sha256:404b35795da9d134a1ac921ec1a9336430febcb04ca4d69156812538cc485884 param=header:accept-charset | response became cacheable only with header "accept-charset" present. Confirm with a second-role fetch before reporting.
status: candidate — requires L8 3-pass validation, not a finding.
