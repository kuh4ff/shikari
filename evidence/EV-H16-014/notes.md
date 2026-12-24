module: h16_payload
title: Reflected input: parameter value appears verbatim in the response (candidate)
url: https://kuashal.tech/register?email=%5BPAYLOAD%5D
severity: Medium
confidence: Low
owasp: OWASP:2025 A03
cwe: CWE-79
proof: payload-ref="XSS Injection/Intruders/0xcela_event_handlers.txt":2 sha256:0484648ef23841752f86106870863e2ab35d445b48ff38ad49fd0338a231bea4 param=email | reflected at body offset 17633, status 200, body length 28131. Reflection is not exploitation: confirm the sink/context with a live DOM check before reporting.
status: candidate — requires L8 3-pass validation, not a finding.
