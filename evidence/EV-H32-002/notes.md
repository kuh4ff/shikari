module: h32_dns
title: Subdomain CNAME points at a dangling-provider suffix (candidate)
url: https://api-escrower-backend-2026.azurewebsites.net
severity: Medium
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-451
proof: CNAME: api-escrower-backend-2026.azurewebsites.net -> api-escrower-backend-2026.azurewebsites.net.. Takeover is NOT proven — proving it needs a claim attempt on the provider, which is out of scope for this run.
status: candidate — requires L8 3-pass validation, not a finding.
