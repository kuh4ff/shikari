module: h43_egress
title: Inventory host static.cloudflareinsights.com is outside scope (contamination, candidate)
url: https://static.cloudflareinsights.com
severity: Medium
confidence: Medium
owasp: OWASP:2025 A05
cwe: CWE-200
proof: An inventory host is not in scope.yaml. The scope guard should have blocked it — investigate before the next run.
status: candidate — requires L8 3-pass validation, not a finding.
