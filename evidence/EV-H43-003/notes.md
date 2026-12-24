module: h43_egress
title: Inventory host static.cloudflareinsights.com is outside scope (referenced, never probed)
url: https://static.cloudflareinsights.com
severity: Info
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-200
proof: Host appears in the inventory only as a reference (sources: deep-page) — SHIKARI never sent it a request (scope guard). Add it to scope.yaml only if it should be tested.
status: candidate — requires L8 3-pass validation, not a finding.
