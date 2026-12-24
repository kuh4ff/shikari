module: h11_websocket
title: WebSocket endpoint present (cross-channel note)
url: wss://api-escrower-backend-2026.azurewebsites.net/api/v1/ws/{id}?token=
severity: Info
confidence: Low
owasp: OWASP:2025 A01
cwe: CWE-862
proof: WebSocket endpoint exists. Check whether its auth matches the REST auth before reporting anything.
status: candidate — requires L8 3-pass validation, not a finding.
