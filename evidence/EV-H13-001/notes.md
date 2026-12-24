module: h13_payload
title: Cache behaviour changes with an unkeyed header (candidate)
url: https://kuashal.tech/
severity: Low
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-524
proof: payload-ref="Web Cache Deception/Intruders/param_miner_lowercase_headers.txt":1 sha256:c125d0397b605657bc89340953f5f2897a7e00a9b7d3474fa53720c8ccbbb3e3 param=header:accept | response became cacheable only with header "accept" present. Confirm with a second-role fetch before reporting.
status: candidate — requires L8 3-pass validation, not a finding.
