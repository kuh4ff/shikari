#!/usr/bin/env python3
"""Generate hunters/brains.json — one execution profile ("brain") per
SHIKARI hunter (122: H01-H61 + BC01-BC46 + PSW01-PSW15).

Ground truth sources (read, never invented):
  - plan/04-TEST-ENGINE.md §2: canonical H01-H61 names + one-liners.
  - modules/bugclasses/*/Meta() and modules/psw/*/Meta(): BC/PSW
    ID, slug, name, CWE, ceiling, mode, summary — extracted by regex.
  - modules/pack/live.go + inventory.go: the severity/CWE each pack
    hunter actually emits (cand() calls).
  - modules/a01_access, h02_bundle, h05_flow, h06_graphql, h08_race,
    a05_injection, ai_pack, burp/otp_flow.go: pipeline behaviour.
  - core/payloads/magic.go MagicClasses(): the 32 magic generators,
    their encodings, and their detection shapes.
  - modules/pack/payload_probe.go magicClassMap: the 8 magic classes
    that actually have a prober detector wired (the other 24 exist
    as generators only — plan/60).

Safety: no command-injection payload lists, no destructive payloads,
no SSRF-to-internal, no auto-exploitation, no chaining. "identify"
hunters never claim a live finding. A hunter that cannot run records
a NAMED SKIP (see SKIP_TAXONOMY) and never fakes a result.

Re-run: python3 hunters/gen_brains.py  (writes hunters/brains.json)
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------- H table
# id: (name, summary, cwe, ceiling, mode, module, impl)
# mode: probe | identify | inventory | advisory | pipeline | report
# module: the `hunt --modules` key that runs it (or the command that owns
# it for report/validate/discover/truth-time hunters).
H = {
 "H01": ("BOLA Hunter", "Object IDs -> cross-account replay candidate (own test accounts only).",
         "CWE-639", "High", "probe", "a01", "modules/a01_access"),
 "H02": ("Bundle Miner Pro", "JS chunks -> hidden endpoints (live + unauth 200 only).",
         "CWE-862", "Medium", "probe", "h02", "modules/h02_bundle"),
 "H03": ("OTPwn", "OTP flow -> state-machine logic candidate (HAR model only, no guessing).",
         "CWE-384", "Medium", "pipeline", "burp-otp", "burp/otp_flow.go"),
 "H04": ("NextHunt", "Next.js app -> RSC/Server Actions/version candidate.",
         "CWE-200", "Info", "inventory", "pack-live", "modules/pack"),
 "H05": ("FlowBreaker", "Business flow -> property-based logic candidate (HAR + allowed transitions).",
         "CWE-840", "Medium", "pipeline", "h05", "modules/h05_flow"),
 "H06": ("GraphQL Hunter", "Schema -> alias BOLA / batching candidate; introspection first.",
         "CWE-200", "Medium", "probe", "h06", "modules/h06_graphql"),
 "H07": ("SSRF Correlator", "URL sinks -> OAST-correlated candidate (own collaborator only).",
         "CWE-918", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H08": ("Race Lab", "Single request -> parallel-execution candidate (test accounts only).",
         "CWE-362", "Medium", "probe", "h08", "modules/h08_race"),
 "H09": ("JWT and Session Lab", "Tokens -> rotation/expiry/reuse candidate.",
         "CWE-614", "Low", "probe", "pack-live", "modules/pack"),
 "H10": ("Version Diff Hunter", "v1/v2/beta -> old-version-alive candidate.",
         "CWE-200", "Low", "probe", "pack-live", "modules/pack"),
 "H11": ("WebSocket Hunter", "WS/SSE frames -> cross-channel candidate.",
         "CWE-862", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H12": ("TriagerLens", "Finding -> duplicate/N-A risk note (advisory only, validate-time).",
         "CWE-200", "Info", "advisory", "validate", "main.go"),
 "H13": ("Cache Hunter", "Cache behaviour -> deception/poisoning candidate.",
         "CWE-524", "Low", "probe", "pack-live", "modules/pack"),
 "H14": ("Smuggling Hunter", "Request parsing -> timing-based smuggling candidate (header observation + raw TCP).",
         "CWE-444", "Medium", "probe", "pack-live", "modules/pack"),
 "H15": ("OAuth/OIDC Hunter", "OAuth flow -> redirect/PKCE/code-reuse candidate.",
         "CWE-384", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H16": ("Client-Side Hunter", "Browser/DOM -> sink/postMessage candidate; reflection is NOT execution.",
         "CWE-79", "Medium", "probe", "h16_clientside", "modules/pack"),
 "H17": ("LLM/Agent Hunter", "AI feature -> prompt/RAG/tool candidate (presence only).",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H18": ("Supply-Chain Hunter", "SBOM -> provenance/signature candidate.",
         "CWE-1104", "Info", "inventory", "pack-live", "modules/pack"),
 "H19": ("Edge/Serverless Hunter", "Edge functions -> edge-origin candidate.",
         "CWE-200", "Info", "inventory", "pack-live", "modules/pack"),
 "H20": ("IaC/Cloud Config Hunter", "IaC files -> misconfig candidate (presence only).",
         "CWE-200", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H21": ("Privacy/Data-Flow Hunter", "Data flow -> PII-flow/DPDP candidate.",
         "CWE-359", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H22": ("Crypto-Agility Hunter", "Crypto inventory -> PQC-readiness candidate.",
         "CWE-327", "Info", "inventory", "pack-live", "modules/pack"),
 "H23": ("Deception Hunter", "Endpoints -> honeypot/decoy label.",
         "CWE-200", "Info", "inventory", "pack-live", "modules/pack"),
 "H24": ("Continuity Hunter", "Deploy diff -> regression candidate (discover-time).",
         "CWE-200", "Info", "pipeline", "discover", "main.go"),
 "H25": ("PWA/Service Worker Hunter", "SW inventory -> SW-scope candidate.",
         "CWE-200", "Info", "inventory", "pack-live", "modules/pack"),
 "H26": ("Extension Hunter", "Extension surface -> permission candidate.",
         "CWE-200", "Info", "inventory", "pack-live", "modules/pack"),
 "H27": ("WASM/WebGPU Hunter", "WASM modules -> sandbox-escape surface candidate.",
         "CWE-200", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H28": ("A2A/WebMCP Hunter", "Agent-to-agent -> trust candidate.",
         "CWE-862", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H29": ("Resilience Hunter", "Failure modes -> cascade candidate (needs matrix 5xx data).",
         "CWE-400", "Info", "advisory", "pack-inventory", "modules/pack"),
 "H30": ("Remediation Hunter", "Confirmed finding -> fix + retest candidate (report-time).",
         "CWE-200", "Info", "report", "report", "main.go"),
 "H31": ("Tenant Isolation Hunter", "Tenants (own test tenants only) -> isolation candidate.",
         "CWE-639", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H32": ("DNS Takeover Hunter", "DNS records -> takeover candidate.",
         "CWE-451", "Medium", "probe", "pack-inventory", "modules/pack"),
 "H33": ("Passkey/WebAuthn Hunter", "WebAuthn ceremony -> origin/fallback candidate.",
         "CWE-384", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H34": ("Mobile Attestation Hunter", "App attestation -> bypass-surface candidate.",
         "CWE-693", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H35": ("CI Runner Hunter", "CI config -> runner-secret candidate.",
         "CWE-798", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H36": ("Self-Defense Hunter", "SHIKARI itself -> self-scan candidate (secret scan of the repo).",
         "CWE-798", "Info", "pipeline", "truth", "modules/h60_truth"),
 "H37": ("MCP Apps and Tasks Hunter", "MCP Apps/Tasks -> async-task candidate (presence only).",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H38": ("Agentic Memory Hunter", "Agent memory -> poisoning candidate (presence only).",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H39": ("Inter-Agent Trust Hunter", "Agent graph -> trust candidate (presence only).",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H40": ("CBOM Hunter", "Crypto BOM -> inventory candidate.",
         "CWE-327", "Info", "inventory", "pack-live", "modules/pack"),
 "H41": ("CRA and Disclosure Hunter", "Disclosure -> CRA-reporting candidate (report-time).",
         "CWE-200", "Info", "report", "report", "main.go"),
 "H42": ("Spec Drift Hunter", "Spec vs live -> drift candidate.",
         "CWE-200", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H43": ("Containment/Egress Hunter", "Egress -> canary/quarantine candidate.",
         "CWE-200", "Medium", "inventory", "pack-inventory", "modules/pack"),
 "H44": ("MCP Auth Hunter", "MCP auth -> CIMD/PRM/audience candidate (presence only).",
         "CWE-287", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H45": ("Coding-Agent and Skills Hunter", "Own repo/skills only -> skill-vetting candidate.",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H46": ("PQC Migration Hunter", "Crypto inventory -> migration-readiness candidate.",
         "CWE-327", "Info", "inventory", "pack-live", "modules/pack"),
 "H47": ("Multi-Version Interop Hunter", "Protocol versions -> interop candidate (no evidence beyond H10).",
         "CWE-200", "Info", "advisory", "pack-inventory", "modules/pack"),
 "H48": ("CWE Schema Hunter", "CWE mapping -> schema-drift candidate (validate-time format check).",
         "CWE-200", "Info", "advisory", "validate", "main.go"),
 "H49": ("Browser/Computer-Use Agent Hunter", "Browser agent -> computer-use candidate (no surface in inventory).",
         "CWE-200", "Info", "advisory", "pack-inventory", "modules/pack"),
 "H50": ("Cascade and Circuit Hunter", "Failure cascade -> circuit candidate (needs cascade data).",
         "CWE-400", "Info", "advisory", "pack-inventory", "modules/pack"),
 "H51": ("NHI and Sub-Agent Hunter", "Non-human identities -> census candidate (named accounts in scope.yaml).",
         "CWE-200", "Info", "inventory", "ai-pack", "modules/ai_pack"),
 "H52": ("Human-Trust UX Hunter", "Trust UX -> trust-exploitation candidate (no evidence in inventory).",
         "CWE-200", "Info", "advisory", "pack-inventory", "modules/pack"),
 "H53": ("FN-DSA/HQC Readiness Hunter", "PQC algorithms -> readiness candidate.",
         "CWE-327", "Info", "inventory", "pack-live", "modules/pack"),
 "H54": ("Cross-Scope Contamination Hunter", "Scopes -> contamination candidate (hosts outside scope target).",
         "CWE-200", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H55": ("Payload Provenance Hunter", "External payload lists -> licence/hash/source check (one vendored exception).",
         "CWE-200", "Info", "pipeline", "truth", "modules/h60_truth"),
 "H56": ("Live-User Safety Hunter", "Live site -> staging-first routing candidate.",
         "CWE-200", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H57": ("Resource/Lite-Mode Hunter", "Machine limits -> Lite-Mode candidate.",
         "CWE-400", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H58": ("Census & Key Custody Hunter", "NHI census + key custody candidate.",
         "CWE-798", "Info", "inventory", "pack-inventory", "modules/pack"),
 "H59": ("Scoring Calibration Hunter", "Scores -> calibration candidate (validate-time set check).",
         "CWE-200", "Info", "advisory", "validate", "main.go"),
 "H60": ("Document Truth Hunter", "Plan vs code -> truth-drift candidate.",
         "CWE-200", "Info", "pipeline", "truth", "modules/h60_truth"),
 "H61": ("Share-Link Scope Hunter", "Own share links -> extra-scope / token-replay / expired-revoked scope-creep candidate (guest + test-a + test-b matrix).",
         "CWE-862", "High", "probe", "share-link", "modules/share_link"),
}

# ---------------------------------------------------------------- skip taxonomy
SKIP_TAXONOMY = [
 {"code": "no-inventory", "meaning": "No endpoints in the discovery inventory at all; nothing to probe.",
  "example": "hunt ran before discover, or the target yielded zero endpoints."},
 {"code": "no-surface", "meaning": "Inventory has endpoints, but none match this hunter's surface (path, param, protocol, or file pattern).",
  "example": "H06 with no graphql-protocol endpoint; BC27 with no RMI reference."},
 {"code": "no-two-live-sessions", "meaning": "Cross-account replay needs two live, non-expired test-account sessions; fewer were available.",
  "example": "H01 DeepReplay with 0 or 1 live session in config/sessions.json."},
 {"code": "no-live-session", "meaning": "Hunter needs at least one live test-account session and none passed the live check.",
  "example": "BC02 session-fixation check with no live session."},
 {"code": "no-oast", "meaning": "Out-of-band confirmation needs the user's OWN collaborator endpoint; none is configured.",
  "example": "H07 SSRF sink found but no oast_collaborator in scope — candidate stays unconfirmed, never confirmed by timing alone."},
 {"code": "approval-missing", "meaning": "Hunter needs an explicit hunt-time approval flag and it was not given.",
  "example": "H06 without --approve graphql; H08 without --approve race; any payload class without --payloads --approve payloads."},
 {"code": "config-missing", "meaning": "A user-supplied config file the hunter reads is absent or unparseable.",
  "example": "H05 without config/flows.json; H08 without config/race-targets.json; BC07/BC14 without sbom.json."},
 {"code": "tool-missing", "meaning": "An external binary the hunter shells out to is not on PATH.",
  "example": "H02 katana/js discovery when katana is absent (JS-chunk path still runs)."},
 {"code": "no-live-browser", "meaning": "Confirmation needs a real browser/DOM execution; static reflection alone is not proof.",
  "example": "H16 DOM sink: marker reflects in a chunk, but no live DOM trace (plan/20 §5) was run."},
 {"code": "http-only", "meaning": "The technique only works over plain HTTP in this build; HTTPS needs a tool SHIKARI does not bundle.",
  "example": "H08 last-byte sync on an https:// URL — needs Burp Turbo Intruder."},
 {"code": "backend-down", "meaning": "The target backend (or an out-of-scope host the hunter needs) is unreachable.",
  "example": "Escrower Azure backend returning 403 'Web App - Unavailable'; sessions/BOLA cannot proceed."},
 {"code": "identification-only", "meaning": "By design this hunter only identifies a surface; it never sends a confirming probe.",
  "example": "BC09 command injection, BC13 DoS, BC23 deserialization, BC40 upload — identification only, human review required."},
 {"code": "advisory-only", "meaning": "By design this hunter emits a presence/note candidate and performs no live probe.",
  "example": "H12 TriagerLens, H47, H49, H50, H52 — notes attached to findings or inventory, never findings themselves."},
 {"code": "no-payload-detector", "meaning": "A magic generator exists for this class, but no prober detector is wired to it yet (plan/60); payloads are generated, never sent.",
  "example": "cache-deception, graphql, jwt, prototype-pollution and 19 other magic classes have no detector in RunPayloadProbe."},
 {"code": "needs-human", "meaning": "The next step is a human decision or a manual action SHIKARI must not take alone.",
  "example": "H30 retest after a vendor fix; H41 disclosure wording; H03 live OTP verification with a user-supplied code."},
 {"code": "out-of-scope-host", "meaning": "The evidence points at a host outside scope.yaml; the hunter stops instead of following it.",
  "example": "H43/H54 inventory host outside the scope target; H07 SSRF sink pointing at an internal host — never probed."},
 {"code": "no-twin-route", "meaning": "The Digital Twin has no seeded route for this hunter, so a twin confirmation cannot run.",
  "example": "A BC hunter whose twin route was never seeded; the twin run records the skip, it does not invent the route."},
]

# ---------------------------------------------------------------- magic classes
# From core/payloads/magic.go MagicClasses(): class -> (encodings, detection, mode)
# detector_wired: in modules/pack/payload_probe.go magicClassMap (8 classes).
MAGIC = {
 "sqli": (["url", "double-url", "triple-url", "hex", "unicode", "case", "comment-space"], "error-signature vs baseline", True),
 "nosqli": (["url", "double-url", "unicode", "case"], "error-signature vs baseline", True),
 "xss-reflected": (["url", "double-url", "html-entity", "unicode", "hex", "case"], "verbatim reflection of marker", True),
 "xss-stored": (["url", "double-url", "html-entity", "unicode", "hex", "case"], "verbatim reflection of marker", False),
 "xss-dom": (["url", "double-url", "unicode", "hex"], "marker in DOM sink", False),
 "ssti": (["url", "double-url", "unicode", "case"], "math evaluation 7*7=49", True),
 "xxe": (["url", "html-entity", "unicode"], "internal-entity expansion diff", False),
 "ssrf-safe": (["url", "double-url", "triple-url", "hex", "unicode", "case"], "redirect / error diff to example.com only", False),
 "ldap": (["url", "double-url", "hex", "case"], "error-signature vs baseline", True),
 "xpath": (["url", "double-url", "hex", "unicode", "case"], "error-signature vs baseline", False),
 "cmdi-ident": (["url", "double-url", "hex"], "separator + inert marker; NO command names ever", False),
 "traversal": (["url", "double-url", "triple-url", "hex", "unicode"], "diff / error vs baseline; no system file", False),
 "file-inclusion": (["url", "double-url", "triple-url", "hex", "unicode"], "diff / error vs baseline; no system file, no wrappers", False),
 "open-redirect": (["url", "double-url", "triple-url", "hex", "unicode", "case"], "3xx to off-scope public host", True),
 "crlf": (["url", "double-url", "hex"], "injected X-Shikari-Marker header vs baseline", True),
 "csrf-ident": (["raw"], "token presence / absence in form HTML", False),
 "jwt": (["url", "base64", "case"], "alg-none / kid confusion accepted or rejected", False),
 "prototype-pollution": (["url", "double-url", "unicode", "hex", "case"], "inert marker value on prototype read", False),
 "graphql": (["url", "unicode", "case"], "error diff / __typename shape", False),
 "websocket": (["url", "unicode"], "handshake / message-shape diff", False),
 "cache-deception": (["url", "case"], "public-transition via unkeyed header", False),
 "race": (["raw"], "duplicate-token response diff", False),
 "upload": (["url", "case"], "safe-extension acceptance diff; no executable file", False),
 "business-logic": (["raw", "url"], "boundary-value response diff; no transaction", False),
 "cors": (["raw"], "ACAO reflection of test Origin", False),
 "clickjacking-ident": (["raw"], "X-Frame-Options / CSP frame-ancestors absence", False),
 "hpp": (["url", "double-url", "hex"], "duplicate-param precedence diff", False),
 "ssi": (["url", "html-entity", "unicode"], "inert #echo reflection only", True),
 "xslt": (["url", "html-entity", "unicode"], "inert value-of reflection only", False),
 "xs-leak-ident": (["url"], "frame-count / error-oracle diff", False),
 "csv-latex-ident": (["url", "unicode"], "export / render diff of inert marker cell", False),
 "deserialization-ident": (["url", "base64", "hex"], "format-shape error diff; no gadget class", False),
}
# Hunter ID -> magic class (only where a generator maps to the hunter).
HUNTER_MAGIC = {
 "H13": "cache-deception", "H14": "crlf", "H15": "open-redirect", "H16": "xss-reflected",
 "H06": "graphql", "H08": "race", "H09": "jwt", "H05": "business-logic", "H07": "ssrf-safe",
 "H11": "websocket",
 "BC04": "cors", "BC05": None, "BC06": "csv-latex-ident", "BC09": "cmdi-ident",
 "BC10": "csrf-ident", "BC15": "traversal", "BC16": None, "BC18": "file-inclusion",
 "BC20": "hpp", "BC23": "deserialization-ident", "BC28": "ldap", "BC29": "csv-latex-ident",
 "BC30": "business-logic", "BC31": "nosqli", "BC33": "prototype-pollution",
 "BC37": "ssi", "BC40": "upload", "BC42": "xpath", "BC43": "xs-leak-ident",
 "BC44": "xslt", "BC45": "xxe",
 "PSW01": "sqli", "PSW02": "traversal", "PSW03": "business-logic", "PSW07": "csrf-ident",
 "PSW09": "xss-dom", "PSW10": "ssti", "PSW11": "cache-deception", "PSW12": "jwt", "PSW13": "graphql",
}

# ---------------------------------------------------------------- BC/PSW meta
META_RE = re.compile(
    r'ID:\s*"([^"]+)",\s*Slug:\s*"([^"]+)",\s*Name:\s*"([^"]+)",\s*'
    r'CWE:\s*"([^"]+)",\s*Ceiling:\s*"([^"]+)",\s*Mode:\s*"([^"]+)",\s*'
    r'Summary:\s*"((?:[^"\\]|\\.)*)"')

def load_bc_psw():
    out = {}
    for pat in ("modules/bugclasses/*/*.go", "modules/psw/*/*.go"):
        for f in sorted(ROOT.glob(pat)):
            if "_test" in f.name:
                continue
            m = META_RE.search(f.read_text())
            if m:
                bid, slug, name, cwe, ceiling, mode, summary = m.groups()
                summary = summary.replace('\\"', '"')
                out[bid] = dict(id=bid, slug=slug, name=name, cwe=cwe,
                                ceiling=ceiling, mode=mode, summary=summary,
                                impl=str(f.parent.relative_to(ROOT)))
    return out

# ---------------------------------------------------------------- helpers
def env(kind, name, detail, optional=False):
    return {"kind": kind, "name": name, "detail": detail, "optional": optional}

def skip(code, reason):
    return {"code": code, "reason": reason}

def payloads_for(hid, approval=None, mutation=None, generator=None):
    gen = HUNTER_MAGIC.get(hid, generator)
    if gen is None:
        return {"generator": None, "encodings": [], "approval": None,
                "mutation": mutation or "none — no payloads for this hunter",
                "detector_wired": False}
    enc, _det, wired = MAGIC[gen]
    return {"generator": gen, "encodings": enc,
            "approval": approval or "payloads",
            "mutation": mutation or "per-context mutation: payload is re-encoded for the sink context (query, header, body, JSON) before sending; a payload that does not fit the context is never sent raw",
            "detector_wired": wired}

STD_VALIDATION = {
    "method": "control + re-probe: fetch an unprobed baseline for the same point, send the probe, then re-send the identical probe once; a candidate needs the same diff twice",
    "control": "unprobed baseline of the same endpoint/parameter",
    "independent": True,
    "note": "The detector is a different code path from the prober (a05_injection detectors vs pack probers; spec.Reconfirm vs Hunter.Run) — a hunter never confirms its own output. H13/BC20 lesson: a detector that re-reads its own candidate is a false positive.",
}
IDENT_VALIDATION = {
    "method": "no live validation — identification only; the surface note is handed to a human for review before any claim is made",
    "control": "none — no probe is sent",
    "independent": False,
    "note": "Identification-only by design (core/env KindIdentificationOnly). Nothing here can become a finding without a human-driven follow-up.",
}
INVENTORY_VALIDATION = {
    "method": "no live validation — presence note only; the inventory entry itself is the evidence",
    "control": "inventory entry (path/protocol/header) that triggered the note",
    "independent": False,
    "note": "Presence hunters emit Low/Info notes, never findings. A note is not a vulnerability.",
}

def brain(hid, name, family, cwe, ceiling, mode, module, impl, summary,
          steps, envs, pay, validation, skips):
    return {"id": hid, "slug": module, "name": name, "family": family,
            "cwe": cwe, "ceiling": ceiling, "mode": mode, "module": module,
            "impl": impl, "summary": summary, "steps": steps, "env": envs,
            "payloads": pay, "validation": validation, "skips": skips}

# ---------------------------------------------------------------- H overrides
# Hand-written, grounded in the implementation named in `impl`.
H_OVERRIDES = {}

def h_override(hid, steps, envs, pay, validation, skips):
    H_OVERRIDES[hid] = dict(steps=steps, env=envs, payloads=pay,
                            validation=validation, skips=skips)

INV = [env("inventory", "inventory.json", "Discovery inventory (endpoints, params, protocols) from `shikari discover`")]
NO_PAY = {"generator": None, "encodings": [], "approval": None,
          "mutation": "none — no payloads for this hunter", "detector_wired": False}

h_override("H01",
    ["Select auth-gated inventory endpoints (admin, /api/user, /api/account, dashboard, escrow, deal, order, settings, profile).",
     "Phase 0 guest probe: GET each gated path unauthenticated; a 200 is a candidate only, never a finding.",
     "Extract object IDs from inventory responses first (extract-first); never guess IDs.",
     "Deep replay: with TWO live, non-expired test sessions, replay each candidate object with the other session's cookie.",
     "Compare the replayed response field-by-field against the owner's response; a cross-account read is the candidate."],
    INV + [env("session", "config/sessions.json:role-a", "Live test-account session A (own test account)", False),
           env("session", "config/sessions.json:role-b", "Live test-account session B (own test account, different user)", False),
           env("twin-route", "twin /api/user/me + object routes", "Seeded twin routes for the twin-gate replay", True)],
    NO_PAY, STD_VALIDATION,
    [skip("no-two-live-sessions", "Fewer than 2 live sessions passed the /api/user/me live check — DeepReplay is skipped, never faked; the guest probe still runs."),
     skip("no-surface", "No auth-gated path in the inventory."),
     skip("backend-down", "Backend unreachable (e.g. Azure 'Web App - Unavailable') — sessions and BOLA cannot proceed.")])

h_override("H02",
    ["Take the deep-JS inventory slice: endpoints found only via JS chunks or katana, never via crawl.",
     "GET each JS-only endpoint as guest.",
     "A 200 is a candidate (hidden endpoint, live, unauthenticated); anything else is dropped silently."],
    INV + [env("external-tool", "katana", "JS/API discovery (optional — JS-chunk path runs without it)", True)],
    NO_PAY, STD_VALIDATION,
    [skip("no-surface", "No js-chunk/katana-sourced endpoint in the inventory."),
     skip("tool-missing", "katana absent — deep-JS slice is smaller; the hunter still runs on JS chunks.")])

h_override("H03",
    ["Read a user-provided HAR trace; model OTP flow states (requested/sent/verified/failed/locked) from requests whose URL mentions 'otp'.",
     "Flag state-machine anomalies (e.g. verified without sent, no lockout after failures) as candidates.",
     "Live OTP verification with a user-supplied code stays manual — never automated."],
    [env("config-file", "trace.har", "User-provided HAR trace of the OTP flow (passed with --har)"),
     env("human", "otp-code", "A live OTP code, supplied by the user for a manual check only", True)],
    NO_PAY, STD_VALIDATION,
    [skip("config-missing", "No HAR trace provided — OTP flow cannot be modelled."),
     skip("needs-human", "Live OTP verification needs a user-supplied code and a manual step.")])

h_override("H04",
    ["GET the base URL; fingerprint Next.js (build markers, RSC payload markers, __next_f).",
     "Probe Server Actions surface and version markers from the same response.",
     "Presence of the markers is an Info candidate; no exploit probe is sent."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("no-surface", "No Next.js markers in the base response.")])

h_override("H05",
    ["Load allowed transitions from config/flows.json (user-written state machine).",
     "Walk the user-provided HAR trace in order; map each 2xx request to a state via the flow's match rules.",
     "Any observed transition not in the allowed set is a candidate, with the two requests as proof.",
     "Unknown states are logged, never findings; the hunter never drives a live flow."],
    [env("config-file", "config/flows.json", "User-written flow definitions (states, allowed transitions, URL->state match)"),
     env("config-file", "trace.har", "User-provided HAR trace (passed with --har)")],
    payloads_for("H05"), STD_VALIDATION,
    [skip("config-missing", "config/flows.json missing or trace.har not passed with --har — nothing is modelled."),
     skip("no-surface", "No HAR entry maps to a known flow state.")])

h_override("H06",
    ["Select inventory endpoints with protocol graphql.",
     "Step 1 — introspection first: GET ?query={__schema{queryType{name}}} (read-only, approval-gated).",
     "A 200 containing __schema is a candidate (full schema exposed).",
     "Step 2 — only after introspection: field-level auth checks and alias/batching probes against the exposed schema (magic graphql class; no detector wired yet)."],
    INV + [env("approval", "graphql", "hunt --approve graphql — introspection runs only with it")],
    payloads_for("H06", approval="graphql"), STD_VALIDATION,
    [skip("approval-missing", "No --approve graphql — introspection is skipped and nothing is probed."),
     skip("no-surface", "No graphql-protocol endpoint in the inventory."),
     skip("no-payload-detector", "Magic graphql payloads exist but no prober detector is wired — step 2 stays manual.")])

h_override("H07",
    ["Scan inventory params for URL sinks (url, redirect, callback, file, path, next).",
     "A sink param present is an Info candidate (h07_ssrf) — correlation, not confirmation.",
     "Confirmation needs an OAST hit on the user's OWN collaborator only; the sink is probed with a URL pointing at that collaborator.",
     "Internal hosts (localhost, 169.254.x, RFC1918, metadata) are NEVER probed."],
    INV + [env("oast", "oast_collaborator", "User's own out-of-band collaborator endpoint (scope.yaml)"),
           env("payload-set", "ssrf-safe", "Magic ssrf-safe payloads (safe hosts only: example.com + own collaborator)")],
    payloads_for("H07"), STD_VALIDATION,
    [skip("no-oast", "No collaborator configured — the sink stays an unconfirmed Info candidate; timing alone never confirms SSRF."),
     skip("no-surface", "No URL sink parameter in the inventory."),
     skip("out-of-scope-host", "Sink target resolves to an internal/private host — probe refused.")])

h_override("H08",
    ["Read target URLs from config/race-targets.json (user-listed, in-scope only).",
     "Open N TCP connections; write each GET request except the last byte, then send the final byte on all connections at once (last-byte sync).",
     "Compare statuses and bodies across the batch; differing responses are a race-window candidate.",
     "Only test accounts, only GET in this build; never a state-changing request."],
    [env("approval", "race", "hunt --approve race"),
     env("config-file", "config/race-targets.json", "User-listed race target URLs (in-scope only)")],
    payloads_for("H08", approval="race"), STD_VALIDATION,
    [skip("approval-missing", "No --approve race — the race lab does not run."),
     skip("config-missing", "config/race-targets.json missing or unparseable."),
     skip("http-only", "Target is https:// — last-byte sync needs Burp Turbo Intruder, which SHIKARI does not bundle.")])

h_override("H09",
    ["GET the base URL; read Set-Cookie flags (Secure, HttpOnly, SameSite) from the response.",
     "Collect token shapes: JWT structure (header.payload.signature), session cookie format, expiry/rotation behaviour.",
     "A session cookie without Secure/HttpOnly/SameSite, or a JWT accepted with alg none / confused kid, is a candidate.",
     "Tokens are never forged or replayed beyond the hunter's own session."],
    INV, payloads_for("H09"), STD_VALIDATION,
    [skip("no-surface", "No Set-Cookie / token on the base response."),
     skip("no-payload-detector", "Magic jwt payloads exist but no prober detector is wired — JWT surface stays identification-level.")])

h_override("H10",
    ["Take inventory /api/v1* paths; derive /api/v2 and /beta variants.",
     "GET each variant as guest; a 200 on an old version is a candidate (old version still alive)."],
    INV, NO_PAY, STD_VALIDATION,
    [skip("no-surface", "No versioned /api/v1 path in the inventory.")])

h_override("H11",
    ["Select inventory endpoints with protocol websocket.",
     "Presence is an Info candidate; the WS prober (RunWSProbe) then attempts a handshake and message-shape probes with magic websocket payloads.",
     "A handshake/message-shape diff is the candidate signal; no authenticated channel is ever joined."],
    INV, payloads_for("H11"), STD_VALIDATION,
    [skip("no-surface", "No websocket-protocol endpoint in the inventory."),
     skip("no-payload-detector", "Magic websocket payloads exist but no prober detector is wired — handshake check stays shallow.")])

h_override("H12",
    ["Run at validate-time, over findings (not over the target).",
     "For each candidate, check URL+module against previously confirmed findings.",
     "Append a duplicate/N-A risk note to the proof when a match is found; never change the verdict."],
    [env("inventory", "findings.json", "Confirmed findings to compare against")],
    NO_PAY, {"method": "advisory note only — no probe, no verdict change",
             "control": "previously confirmed findings (same URL+module)",
             "independent": False,
             "note": "Advisory only. The note warns the human; it never confirms or rejects a finding."},
    [skip("advisory-only", "No prior findings to compare against — nothing to annotate.")])

h_override("H13",
    ["Pass over inventory endpoints (cap 20); read cache headers (Cache-Control, Age, x-vercel-cache, cf-cache-status).",
     "Probe with a cache-deception marker (unkeyed header / path suffix) and re-fetch marker-free.",
     "A marker-free baseline returning the poisoned body is the candidate (public-transition proof).",
     "Cache-Control: private/no-store + Age 0 + MISS/DYNAMIC on every fetch is the negative control — nothing is ever stored, poisoning is impossible on that surface."],
    INV + [env("payload-set", "cache-deception", "Magic cache-deception payloads (path suffixes)")],
    payloads_for("H13"), STD_VALIDATION,
    [skip("no-surface", "No cacheable endpoint in the inventory."),
     skip("no-payload-detector", "Magic cache-deception payloads emit paths, not header names — the prober's h13Usable filter can never accept one, so payloads are not sent (plan/59 §6.1).")])

h_override("H14",
    ["Observe Transfer-Encoding / Content-Length handling on inventory endpoints (header observation).",
     "Raw-TCP probe: Go's transport strips Transfer-Encoding, so the probe is sent over a raw socket with a CRLF marker header (X-Shikari-Marker).",
     "The injected marker header appearing in the response (vs baseline) is the candidate."],
    INV, payloads_for("H14"), STD_VALIDATION,
    [skip("no-surface", "No endpoint accepts a raw-TCP probe (connection refused / TLS-only).")])

h_override("H15",
    ["Select OAuth/OIDC flow endpoints (authorize, callback, token) from the inventory.",
     "Inspect redirect_uri handling: a 3xx Location to an off-scope public host is the candidate; the redirect is inspected, never followed.",
     "PKCE/code-reuse surface is noted, never exercised (no code is ever exchanged)."],
    INV, payloads_for("H15"), STD_VALIDATION,
    [skip("no-surface", "No OAuth/OIDC flow endpoint in the inventory.")])

h_override("H16",
    ["Step 1 — build the test surface from the target itself: fetch up to 20 JS chunks from the inventory.",
     "Step 2 — static taint: trace user-controlled sources (location, postMessage, URL params) to sinks (innerHTML, eval, document.write, location assignment) in the chunk text.",
     "Step 3 — reflection is NOT execution: a marker reflected in a chunk is a candidate only; the sink must be reached.",
     "Step 4 — live DOM trace (plan/20 §5, user step in a real browser): confirm the sink executes with a crafted URL. Without it the candidate stays unconfirmed.",
     "Payloads are derived from what the site itself emits (its own links, its own sink shapes) — never generic strings alone; magic xss classes supply the encoding variants."],
    INV + [env("live-browser", "real-browser-dom", "A real browser for the DOM/sink confirmation step (plan/20 §5) — SHIKARI cannot do this step itself"),
           env("payload-set", "xss-reflected/xss-dom/xss-stored", "Magic XSS classes (reflection + DOM source/sink markers)")],
    dict(payloads_for("H16"),
         related_generators=["xss-stored", "xss-dom", "clickjacking-ident"]), {
        "method": "control + re-probe + independent DOM trace: baseline chunk fetch, taint trace re-run on a fresh fetch, then a live-browser DOM trace by the user; the taint detector and the DOM confirmation are different code paths and different runtimes",
        "control": "fresh re-fetch of the same JS chunk (build IDs change on redeploy — a vanished sink is not a finding)",
        "independent": True,
        "note": "The H13 lesson in reverse: reflection reproducing is 'confirmed reflection', not 'confirmed XSS'. A sink executes only in a live DOM; until the DOM trace runs, the candidate is explicitly unconfirmed."},
    [skip("no-live-browser", "No live DOM trace — candidate stays 'reflection confirmed, execution unconfirmed'."),
     skip("no-surface", "No JS chunk in the inventory, or no sink in any chunk.")])

def presence(hid, steps, skips=None, pay=None, envs=None, validation=None):
    h_override(hid, steps, INV + (envs or []), pay or NO_PAY,
               validation or INVENTORY_VALIDATION,
               skips or [skip("no-surface", "No matching surface pattern in the inventory.")])

presence("H17",
    ["Scan inventory paths for AI surfaces: /ai/, /chat, /llm, /prompt.",
     "Each match is an Info note: prompt/RAG/tool surface needs a dedicated AI test pass with the user's own data only.",
     "No prompt is ever sent by this hunter."])
presence("H18",
    ["Fetch JS chunks (discover --deep / pack-live); write sbom.json (CycloneDX) from the components found.",
     "Flag components without provenance/signature evidence.",
     "SBOM is the evidence; no package is ever installed or executed."],
    [skip("no-surface", "No JS chunk yielded SBOM components."),
     skip("config-missing", "sbom.json absent — BC07/BC14 downstream hunters skip with the same reason.")],
    envs=[env("config-file", "sbom.json", "SBOM written by discover --deep (H18/H22)")])
presence("H19",
    ["Read edge headers (x-vercel-cache, cf-cache-status, server-timing) on inventory endpoints.",
     "An edge-origin header set is an Info note; the origin itself is never probed directly."])
presence("H20",
    ["Scan inventory/JS references for IaC markers: .tfstate, terraform, .tf files.",
     "A match is an Info note (misconfig surface); no cloud API is ever called."])
presence("H21",
    ["Scan inventory params for PII names (email, phone, aadhaar, pan, dob, address).",
     "A PII param present is an Info note (PII-flow/DPDP surface); no PII value is ever sent or read."])
presence("H22",
    ["Fetch JS chunks; scan for crypto primitives (CryptoScan) and write crypto-inventory.json.",
     "Flag legacy/weak primitives and PQC-readiness gaps as Info notes."],
    [skip("no-surface", "No crypto primitive found in any JS chunk.")])
presence("H23",
    ["Read inventory endpoint behaviour for deception markers (honeypot-style responses, decoy paths).",
     "A marker is an Info label; the hunter never interacts further with a suspected honeypot."])
h_override("H24",
    ["Load inventory-prev.json from the previous discover run.",
     "Diff against the current inventory: new endpoints vs vanished endpoints.",
     "New/vanished counts are printed; each new endpoint is a regression candidate for the next hunt."],
    [env("config-file", "inventory-prev.json", "Previous inventory saved by the last discover run")],
    NO_PAY, STD_VALIDATION,
    [skip("config-missing", "No previous inventory — first run has nothing to diff against.")])
presence("H25",
    ["GET /sw.js and /service-worker.js as guest.",
     "A 200 is an Info note (service-worker scope surface); the worker script is never executed."])
presence("H26",
    ["GET /manifest.json as guest; read its permissions array.",
     "Broad permissions are an Info note; nothing is installed."])
presence("H27",
    ["Scan inventory for .wasm paths.",
     "A WASM module present is an Info note (sandbox-escape surface); the module is never executed."])
presence("H28",
    ["Scan inventory for /a2a and /mcp endpoints.",
     "A match is an Info note (agent-to-agent trust surface); no agent message is ever sent."])
h_override("H29",
    ["Needs matrix 5xx data (role_matrix.json failure modes) to model cascades.",
     "Without that data it emits nothing — an advisory stub, not a silent pass."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("advisory-only", "No matrix 5xx data available — resilience modelling cannot run."),
     skip("config-missing", "role_matrix.json absent.")])
h_override("H30",
    ["Run at report-time, over confirmed findings (not over the target).",
     "For each confirmed finding, emit a retest checklist: the exact probe to re-run after the vendor fix.",
     "No live request is sent by this hunter."],
    [env("inventory", "findings.json", "Confirmed findings to build retest checklists for")],
    NO_PAY, {"method": "checklist generation only — no probe",
             "control": "the confirmed finding's own proof",
             "independent": False,
             "note": "Report-time only. The retest itself is a human step after the vendor confirms a fix."},
    [skip("needs-human", "Retest runs only after the vendor confirms a fix — the human drives it."),
     skip("advisory-only", "No confirmed findings — no checklist to build.")])
presence("H31",
    ["Scan inventory for tenant-scoped paths (/tenant, tenant id params).",
     "A match is an Info note; isolation is tested only on the user's OWN test tenants (see H01), never on real tenants."],
    [skip("no-surface", "No tenant-scoped path in the inventory.")])
presence("H32",
    ["Resolve inventory subdomains via DNS; check CNAME targets for dangling records.",
     "A CNAME to a dead/unclaimed host is a Medium candidate (takeover surface); no takeover is ever attempted."],
    [skip("no-surface", "No subdomain in the inventory, or no dangling CNAME found.")],
    validation=STD_VALIDATION)
presence("H33",
    ["Scan inventory for /webauthn and /passkey endpoints.",
     "A match is an Info note (ceremony/origin/fallback surface); no ceremony is ever driven."])
presence("H34",
    ["Scan inventory for /attestation endpoints.",
     "A match is an Info note (app-attestation bypass surface); no attestation is ever forged."])
presence("H35",
    ["Scan inventory/JS references for CI workflow paths (.github/workflows).",
     "A match is an Info note (runner-secret surface); no CI run is ever triggered."])
h_override("H36",
    ["Scan the SHIKARI repo itself (not the target) for secret patterns (api key / password / secret / token assignments).",
     "Any hit is a candidate against SHIKARI's own code; findings are fixed in-repo, never filed externally."],
    [env("config-file", "repo tree", "The SHIKARI source tree itself")],
    NO_PAY, STD_VALIDATION,
    [skip("no-surface", "No secret pattern in the repo tree.")])
presence("H37",
    ["Scan inventory for /mcp/apps and /tasks endpoints.",
     "A match is an Info note (async-task trust surface); no task is ever created."])
presence("H38",
    ["Scan inventory for /memory endpoints.",
     "A match is an Info note (agent-memory poisoning surface); no memory is ever written."])
presence("H39",
    ["Scan inventory for /agents/ endpoints.",
     "A match is an Info note (inter-agent trust surface); no agent message is ever sent."])
presence("H40",
    ["Fetch JS chunks; write the crypto BOM (crypto-inventory.json) from the primitives found.",
     "The BOM is the inventory evidence; no primitive is ever exercised."],
    [skip("no-surface", "No crypto primitive found in any JS chunk.")])
h_override("H41",
    ["Run at report-time, over confirmed findings.",
     "Emit a disclosure record (CRA reporting fields) for each confirmed finding.",
     "No live request is sent; disclosure wording is the human's decision."],
    [env("inventory", "findings.json", "Confirmed findings to record disclosure for")],
    NO_PAY, {"method": "record generation only — no probe",
             "control": "the confirmed finding's own proof",
             "independent": False,
             "note": "Report-time only. Nothing is disclosed automatically."},
    [skip("needs-human", "Disclosure wording and timing are the human's decision."),
     skip("advisory-only", "No confirmed findings — no disclosure record to build.")])
presence("H42",
    ["Load config/spec.yaml (one path per line).",
     "Diff spec paths against live inventory paths; a path in the spec but missing live (or live but undocumented) is an Info drift candidate."],
    [skip("config-missing", "config/spec.yaml absent — drift cannot be computed."),
     skip("no-surface", "Spec and inventory agree — no drift.")],
    envs=[env("config-file", "config/spec.yaml", "User-maintained spec paths (one per line)")])
presence("H43",
    ["Scan inventory hosts; any host outside the scope target is flagged.",
     "Off-scope hosts are never probed — the flag is a containment note (Medium when data would leave scope)."],
    [skip("out-of-scope-host", "Inventory host outside scope.yaml — flagged, never probed."),
     skip("no-surface", "All inventory hosts are in scope.")])
presence("H44",
    ["Scan inventory for /mcp/auth and /.well-known/oauth endpoints.",
     "A match is an Info note (CIMD/PRM/audience surface); no auth flow is ever driven."])
h_override("H45",
    ["Count skill files in the local skills/ directory (own repo only).",
     "Each skill file needs a vetting pass (source, permissions, side effects) before use — the count is the note."],
    [env("config-file", "skills/", "Own repo's skills directory")],
    NO_PAY, INVENTORY_VALIDATION,
    [skip("config-missing", "No skills/ dir in this directory — skill vetting skipped.")])
presence("H46",
    ["Fetch JS chunks; read crypto-inventory.json for migration readiness (legacy vs PQC-ready primitives).",
     "Readiness gaps are Info notes."],
    [skip("no-surface", "No crypto inventory to assess.")])
h_override("H47",
    ["Needs multi-version evidence beyond H10's version-diff signal.",
     "Without it the hunter emits nothing — an advisory stub, not a silent pass."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("advisory-only", "No multi-version evidence beyond H10 — interop cannot be assessed.")])
h_override("H48",
    ["Run at validate-time, over candidates (not over the target).",
     "Check every candidate's CWE value against the CWE-<digits> format.",
     "A mismatch is annotated in the proof; the verdict is unchanged."],
    [env("inventory", "candidates.json", "Candidates to schema-check")],
    NO_PAY, {"method": "format check only — no probe",
             "control": "the CWE-<digits> schema",
             "independent": False,
             "note": "Advisory only. A bad CWE format never confirms or rejects a finding."},
    [skip("advisory-only", "All CWE values match the schema — nothing to annotate.")])
h_override("H49",
    ["Needs a browser-agent surface in the inventory; none is defined for this build.",
     "Emits nothing — an advisory stub, not a silent pass."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("advisory-only", "No browser-agent surface in the inventory."),
     skip("no-live-browser", "Computer-use confirmation would need a real browser agent session.")])
h_override("H50",
    ["Needs cascade data (failure-mode chains) to model circuits.",
     "Without that data it emits nothing — an advisory stub, not a silent pass."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("advisory-only", "No cascade data available — circuit modelling cannot run.")])
presence("H51",
    ["Read named accounts from scope.yaml.",
     "Emit a census note (owner, rotation, least privilege owed per account); no credential is ever used."],
    [skip("config-missing", "No accounts named in scope.yaml — NHI census skipped.")],
    envs=[env("config-file", "scope.yaml", "Named accounts for the NHI census")])
h_override("H52",
    ["Needs trust-UX evidence (login/consent flows) in the inventory; none is captured for this build.",
     "Emits nothing — an advisory stub, not a silent pass."],
    INV, NO_PAY, INVENTORY_VALIDATION,
    [skip("advisory-only", "No trust-UX evidence in the inventory.")])
presence("H53",
    ["Fetch JS chunks; read crypto-inventory.json for FN-DSA/HQC algorithm presence.",
     "Readiness gaps are Info notes."],
    [skip("no-surface", "No crypto inventory to assess.")])
presence("H54",
    ["Scan inventory hosts; any host outside the scope target is a contamination note.",
     "Off-scope hosts are never probed."],
    [skip("out-of-scope-host", "Inventory host outside scope.yaml — flagged, never probed."),
     skip("no-surface", "All inventory hosts are in scope.")])
h_override("H55",
    ["Scan the repo/payload configuration for external payload-list references.",
     "One vendored exception is allowed and recorded: third_party/payloads-all-the-things (PayloadsAllTheThings, commit 08ea40e7, MIT).",
     "Every other external payload-list reference is flagged (licence/hash/source check owed)."],
    [env("config-file", "payloads/registry.yaml", "Payload registry recording the vendored exception")],
    NO_PAY, STD_VALIDATION,
    [skip("no-surface", "No external payload-list reference found — only the recorded exception exists.")])
presence("H56",
    ["Check scope.yaml for a staging host.",
     "No staging host defined is an Info note (staging-first routing owed); live-user traffic is never routed anywhere by this hunter."],
    [skip("no-surface", "A staging host is defined — routing is staging-first.")],
    envs=[env("config-file", "scope.yaml", "Staging host definition")])
presence("H57",
    ["Read machine limits (total memory).",
     "Low-memory VM is an Info note (Lite-Mode owed); nothing is throttled automatically."])
presence("H58",
    ["Run the NHI census (named accounts in scope.yaml) plus a key-custody note.",
     "Custody gaps (unrotated / shared keys) are Info notes; no key is ever read or used."],
    [skip("config-missing", "No accounts named in scope.yaml — census skipped.")],
    envs=[env("config-file", "scope.yaml", "Named accounts for the census")])
h_override("H59",
    ["Run at validate-time, over candidates (not over the target).",
     "Check every candidate's severity/confidence against the canonical sets.",
     "An out-of-set value is annotated in the proof; the verdict is unchanged."],
    [env("inventory", "candidates.json", "Candidates to calibration-check")],
    NO_PAY, {"method": "set-membership check only — no probe",
             "control": "the canonical severity/confidence sets",
             "independent": False,
             "note": "Advisory only. A bad score never confirms or rejects a finding."},
    [skip("advisory-only", "All scores are inside the canonical sets — nothing to annotate.")])
h_override("H60",
    ["Read the canonical hunter list from plan/04-TEST-ENGINE.md (H01-H61, BC01-BC46, PSW01-PSW15).",
     "Verify each hunter has an implementation path on disk (modules/ map in modules/h60_truth).",
     "Report covered vs missing; a missing hunter is a truth drift, not a silent gap."],
    [env("config-file", "plan/04-TEST-ENGINE.md", "Canonical hunter list")],
    NO_PAY, STD_VALIDATION,
    [skip("config-missing", "Plan file not found — truth cannot be checked.")])
h_override("H61",
    ["Select ONLY own share links already in the inventory (/share/<token> or share query) plus inventory sibling /api/ resources; never guess, enumerate or mutate an id or token (only derived URLs are <own link>/edit|settings|manage|permissions suffixes and the own token re-presented to inventoried siblings).",
     "Guest read of the shared object is intended scope, never a finding; record the guest vs test-a vs test-b status matrix per link (sessions absent = guest-only, named thinner).",
     "Angles: extra-scope key paths (nested included) in the share response, share-token replay via header/cookie/query and renamed presentation variants (bearer, share-token cookie, token query) onto collection and cross-object sibling resources, read link reaching an edit/settings/manage/permissions or renamed admin/configure/options/access/modify/sharing surface, expired/revoked link still serving content.",
     "Write probe (POST first found edit surface) runs ONLY with --approve share-write; without it ran 0 and the edit surface stays surface-only, write not proven.",
     "Every angle needs two independent signals plus a passed clean-link/no-token control, else needs-review, never High. Raw token never printed or recorded — sha256:<8hex> only."],
    INV + [env("session", "config/sessions.json:test-a", "Live test-account session A for the guest/test-a/test-b matrix (own test account)", True),
           env("session", "config/sessions.json:test-b", "Live test-account session B for the guest/test-a/test-b matrix (own test account)", True),
           env("approval", "share-write", "hunt --approve share-write gates ONLY the POST edit write probe; read angles run without it", True),
           env("twin-route", "twin /share/<token> seeded links", "Seeded twin share links (leak + clean + expired/revoked + dead control)", True)],
    NO_PAY,
    {"method": "two-signal + clean control per angle, then validate reconfirm from inventory (candidate URL is token-masked; a generic re-GET never confirms) behind the share-scope registry gate (control marker mandatory, fail-closed)",
     "control": "clean own share link (shared object only, edit denied, token replay denied) + no-token guest denial + dead link 410",
     "independent": True,
     "note": "The registry gate / reconfirm is a different code path from the hunter prober — H61 never confirms its own output. Control pending or failed keeps the candidate needs-review."},
    [skip("no-surface", "No own share link in the inventory — named skip, never clean; create a share link in the own test account, add it to the inventory, re-run."),
     skip("approval-missing", "No --approve share-write — write probe not sent (ran 0); read angles still run, edit surface only, write not proven."),
     skip("out-of-scope-host", "Share link host outside scope.yaml — named skip, never probed."),
     skip("no-two-live-sessions", "test-a/test-b sessions absent — matrix is guest-only and named thinner, never faked.")])

# ---------------------------------------------------------------- BC/PSW defaults
# Extra env needs beyond the inventory, keyed by hunter ID.
# (core/env kinds: payload-set, twin-route, session, external-tool,
#  config-file, oast, approval, identification-only.)
BC_PSW_ENV = {
 "BC01": [env("inventory", "js-chunks", "JS chunks fetched from the inventory (spec.JSChunks, max 20)")],
 "BC02": [env("session", "config/sessions.json", "Own test accounts only — reset-token entropy, session fixation, logout invalidation", True)],
 "BC03": [env("session", "config/sessions.json", "Own test account for paced wrong guesses (5 max, rate-limited)", True)],
 "BC07": [env("config-file", "sbom.json", "SBOM written by discover --deep; hunter skips without it")],
 "BC11": [env("external-tool", "dns", "DNS resolution of inventory subdomains (stdlib resolver)")],
 "BC14": [env("config-file", "sbom.json", "SBOM written by discover --deep; public registry is never checked")],
 "BC28": [env("payload-set", "ldap", "Magic ldap payloads (filter metacharacters, error-based only)")],
 "BC30": [env("session", "config/sessions.json", "Own test-account session for JSON POSTs", True)],
 "BC31": [env("payload-set", "nosqli", "Magic nosqli payloads (error-based only; server-side-JS lines dropped by the prober filter)")],
 "BC37": [env("payload-set", "ssi", "Magic ssi payloads (inert #echo only; #exec/#include never sent)")],
 "BC39": [env("session", "config/sessions.json", "Own test-account session for auth-adjacent params", True)],
 "PSW01": [env("payload-set", "sqli", "Magic sqli payloads (error-based + boolean TRUE/FALSE diff; time-based/blind-delay payloads are never loaded)")],
 "PSW02": [env("payload-set", "traversal", "Magic traversal payloads (encoded variants toward in-scope robots.txt)")],
 "PSW10": [env("payload-set", "ssti", "Magic ssti payloads (inert math only: ${}, #{}, <%= %> spellings)")],
 "PSW11": [env("payload-set", "cache-deception", "Magic cache-deception payloads (unkeyed-header marker)")],
 "PSW14": [env("session", "config/sessions.json", "Known test-account user + an unknown user, same wrong password", True)],
 "PSW15": [env("session", "config/sessions.json", "Own test-account OAuth flow", True)],
}

def bc_psw_brain(m):
    hid, mode = m["id"], m["mode"]
    ident = (mode == "identify")
    steps = []
    if ident:
        steps = [
            "Scan the inventory / JS chunks for the surface: " + m["summary"],
            "Record the surface as a note; no live confirming probe is sent.",
            "A human reviews the note before any claim is made.",
        ]
    else:
        steps = [
            "Select probe points from the inventory (params, forms, JSON fields, headers, cookies — whichever the class touches).",
            "Fetch an unprobed baseline for the point first.",
            "Probe: " + m["summary"],
            "Re-probe once with a second encoding/variant; only a diff that reproduces against the baseline becomes a candidate.",
        ]
    envs = list(INV) + BC_PSW_ENV.get(hid, [])
    if ident:
        envs.append(env("identification-only", "identification-only",
                         "This hunter identifies a surface only; it never sends a confirming probe."))
        pay = payloads_for(hid, approval=None,
                           mutation="identification markers only — never sent as a confirming probe")
        # Identify hunters keep their generator recorded for provenance,
        # but the approval gate stays closed: approval None means the
        # prober never loads them.
        pay["approval"] = None
        validation = IDENT_VALIDATION
    else:
        gen = HUNTER_MAGIC.get(hid)
        pay = payloads_for(hid, approval="payloads" if gen else None)
        validation = STD_VALIDATION
    skips = [skip("no-surface", "No probe point for this class in the inventory."),
             skip("no-inventory", "No inventory to select probe points from.")]
    if ident:
        skips.insert(0, skip("identification-only",
                             "By design this hunter only identifies a surface; it never confirms a finding live."))
    if hid in ("BC07", "BC14"):
        skips.append(skip("config-missing", "sbom.json missing — this hunter skips (fatal env, plan/45 §2)."))
    if hid in ("BC28", "BC31", "BC37"):
        skips.append(skip("no-payload-detector",
                          "Magic payloads exist but the vendored tree may be absent in a twin run — the hunter falls back to its built-in inert probe, never to a fake result."))
    if hid == "BC09":
        skips.append(skip("identification-only",
                          "Command injection is identify-only: injection points plus a benign error-signature diff; no command is ever executed."))
    if hid == "BC40":
        skips.append(skip("identification-only", "No file is ever uploaded — endpoints are inventoried only."))
    if hid == "BC46":
        skips.append(skip("identification-only", "No crafted zip is ever uploaded — endpoints are inventoried only."))
    if hid == "PSW01":
        skips.append(skip("no-payload-detector",
                          "Boolean-blind TRUE/FALSE diff only — time-based / delay payloads are never loaded, so a blind finding that needs timing stays unconfirmed."))
    if hid == "PSW03":
        skips.append(skip("identification-only", "No order is ever placed — client-controlled price fields are identified only."))
    return brain(hid, m["name"], hid[:2] if hid.startswith("BC") else "PSW",
                 m["cwe"], m["ceiling"], mode, m["slug"], m["impl"], m["summary"],
                 steps, envs, pay, validation, skips)

# ---------------------------------------------------------------- assemble
def main():
    meta = load_bc_psw()
    hunters = []
    for hid in sorted(H):
        name, summary, cwe, ceiling, mode, module, impl = H[hid]
        ov = H_OVERRIDES.get(hid)
        if ov:
            hunters.append(brain(hid, name, "H", cwe, ceiling, mode, module,
                                 impl, summary, ov["steps"], ov["env"],
                                 ov["payloads"], ov["validation"], ov["skips"]))
        else:
            # Presence / advisory H hunters without a hand-written override.
            steps = ["Scan the inventory for the surface: " + summary,
                     "Each match is an Info note; no exploit probe is sent.",
                     "A human reviews the note before any claim is made."]
            hunters.append(brain(hid, name, "H", cwe, ceiling, mode, module,
                                 impl, summary, steps, list(INV), NO_PAY,
                                 INVENTORY_VALIDATION,
                                 [skip("no-surface", "No matching surface pattern in the inventory."),
                                  skip("advisory-only", "Presence/advisory hunter — no live probe by design.")]))
    for prefix, ids in (("BC", [f"BC{i:02d}" for i in range(1, 47)]),
                        ("PSW", [f"PSW{i:02d}" for i in range(1, 16)])):
        for hid in ids:
            if hid not in meta:
                print(f"FATAL: {hid} has no Meta() in the source tree", file=sys.stderr)
                sys.exit(1)
            hunters.append(bc_psw_brain(meta[hid]))
    # Coverage gate: the registry must cover exactly the truth set.
    want = {f"H{i:02d}" for i in range(1, 62)} | {f"BC{i:02d}" for i in range(1, 47)} | {f"PSW{i:02d}" for i in range(1, 16)}
    got = {h["id"] for h in hunters}
    assert len(hunters) == len(got), "duplicate hunter id"
    assert got == want, f"coverage gap: missing={sorted(want-got)} extra={sorted(got-want)}"
    # Every payload generator named must exist in core/payloads/magic.go.
    for h in hunters:
        gens = [h["payloads"]["generator"]] + h["payloads"].get("related_generators", [])
        for g in gens:
            if g is not None:
                assert g in MAGIC, f'{h["id"]}: unknown magic generator {g}'
    # Every skip code must be in the taxonomy.
    codes = {s["code"] for s in SKIP_TAXONOMY}
    for h in hunters:
        for s in h["skips"]:
            assert s["code"] in codes, f'{h["id"]}: unknown skip code {s["code"]}'
    doc = {"version": 1, "schema": "shikari-brains/1",
           "truth_total": 122, "counts": {"H": 61, "BC": 46, "PSW": 15},
           "sources": ["plan/04-TEST-ENGINE.md §2 (H01-H61)",
                       "modules/bugclasses/*/Meta() (BC01-BC46)",
                       "modules/psw/*/Meta() (PSW01-PSW15)",
                       "modules/pack/live.go + inventory.go (pack severity/CWE)",
                       "core/payloads/magic.go MagicClasses() (32 generators)",
                       "modules/pack/payload_probe.go magicClassMap (8 wired detectors)"],
           "skip_taxonomy": SKIP_TAXONOMY,
           "hunters": hunters}
    out = ROOT / "hunters" / "brains.json"
    text = json.dumps(doc, indent=2) + "\n"
    out.write_text(text)
    # go:embed cannot reach outside the package dir, so the generator
    # also writes the identical file into core/hunters/ as the
    # embedded copy. TestBrainsMatchDisk fails the build if they drift.
    (ROOT / "core" / "hunters" / "brains.json").write_text(text)
    print(f"wrote {out}: {len(hunters)} hunters "
          f"({sum(1 for h in hunters if h['mode']=='probe')} probe, "
          f"{sum(1 for h in hunters if h['mode']=='identify')} identify, "
          f"{sum(1 for h in hunters if h['mode']=='inventory')} inventory, "
          f"{sum(1 for h in hunters if h['mode']=='advisory')} advisory, "
          f"{sum(1 for h in hunters if h['mode']=='pipeline')} pipeline, "
          f"{sum(1 for h in hunters if h['mode']=='report')} report)")

if __name__ == "__main__":
    main()
