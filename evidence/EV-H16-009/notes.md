module: h16_payload
title: Reflected input: parameter value appears verbatim in the response (candidate)
url: https://kuashal.tech/login?password=%5BPAYLOAD%5D
severity: Medium
confidence: Low
owasp: OWASP:2025 A03
cwe: CWE-79
proof: payload-ref="XSS Injection/Intruders/0xcela_event_handlers.txt":1 sha256:8c7430edc40b63b577ce0782e7e59e9e095ef2330fd574174b8ea3e84d759f20 param=password | reflected at body offset 18569, status 200, body length 28954. Reflection is not exploitation: confirm the sink/context with a live DOM check before reporting.
status: candidate — requires L8 3-pass validation, not a finding.
