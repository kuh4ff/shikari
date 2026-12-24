module: h43_egress
title: Inventory host api-escrower-backend-2026.azurewebsites.net is outside scope (referenced, never probed)
url: https://api-escrower-backend-2026.azurewebsites.net
severity: Info
confidence: Low
owasp: OWASP:2025 A05
cwe: CWE-200
proof: Host appears in the inventory only as a reference (sources: js-ws, js-api) — SHIKARI never sent it a request (scope guard). Add it to scope.yaml only if it should be tested.
status: candidate — requires L8 3-pass validation, not a finding.
