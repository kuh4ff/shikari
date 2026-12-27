# SHIKARI — 04-TEST-ENGINE.md

> Layer: L7 Test Engine. Canonical: **61 hunters (H01–H61)**,
> OWASP Top 10:2025 + ASVS 5.0 (17 chapters).
> Validation is L8 (3-pass) — a hunter never reports directly.

## 1. OWASP Top 10:2025 → module mapping (canonical)

| OWASP:2025 | Module dir | ASVS 5.0 |
|---|---|---|
| A01 Broken Access Control (+SSRF) | `modules/a01_access` | V4, V8 |
| A02 Security Misconfiguration | `modules/a05_config` (dir name kept from v1; OWASP A02 in 2025) | V14 |
| A03 Software Supply Chain Failures | `modules/a03_supplychain` | V14 |
| A04 Cryptographic Failures | `modules/a04_crypto` | V6, V9 |
| A05 Injection | `modules/a05_injection` | V5 |
| A06 Insecure Design | `modules/a06_design` | V1 |
| A07 Authentication Failures | `modules/a07_auth` | V2, V3, V6, V9, V10 |
| A08 Software/Data Integrity Failures | `modules/a08_integrity` | V14 |
| A09 Logging and Alerting Failures | `modules/a09_logging` | V7 |
| A10 Mishandling of Exceptional Conditions | `modules/a10_exceptions` | V5, V7 |

Also tracked alongside: OWASP API Top 10 (2023), OWASP LLM Top 10
(2026), OWASP Agentic Top 10 (ASI01–ASI10). Every finding carries one
line: `OWASP:2025 A01 — ASVS 5.0 V8 — CWE-862 — module a01_access —
test: cross-role replay`.

Note on the Phase 0 naming trap: `modules/a05_config` is the
*misconfiguration* module (OWASP 2025 A02). Its directory name is
historical (v1 A05) and is kept so Phase 0 code, plan and CLI agree.
Do not "fix" the name in one place only.

## 2. The 61 hunters (canonical list H01–H61)

Every hunter has the same contract: **input** (inventory slice + roles),
**output** (`candidate` with proof + confidence + coverage share),
**never** a report. Format is identical for all 61.

| # | Hunter | Input → Output |
|---|---|---|
| H01 | BOLA Hunter | Object IDs → cross-account replay candidate |
| H02 | Bundle Miner Pro | JS chunks → hidden endpoints (live + unauth 200 only) |
| H03 | OTPwn | OTP flow → state-machine logic candidate |
| H04 | NextHunt | Next.js app → RSC/Server Actions/version candidate |
| H05 | FlowBreaker | Business flow → property-based logic candidate |
| H06 | GraphQL Hunter | Schema → alias BOLA / batching candidate |
| H07 | SSRF Correlator | URL sinks → OAST-correlated candidate |
| H08 | Race Lab | Single request → parallel-execution candidate (test accounts only) |
| H09 | JWT and Session Lab | Tokens → rotation/expiry/reuse candidate |
| H10 | Version Diff Hunter | v1/v2/beta → old-version-alive candidate |
| H11 | WebSocket Hunter | WS/SSE frames → cross-channel candidate |
| H12 | TriagerLens | Finding → duplicate/N-A risk note (advisory only) |
| H13 | Cache Hunter | Cache behaviour → deception/poisoning candidate |
| H14 | Smuggling Hunter | Request parsing → timing-based smuggling candidate |
| H15 | OAuth/OIDC Hunter | OAuth flow → redirect/PKCE/code-reuse candidate |
| H16 | Client-Side Hunter | Browser/DOM → sink/postMessage candidate |
| H17 | LLM/Agent Hunter | AI feature → prompt/RAG/tool candidate |
| H18 | Supply-Chain Hunter | SBOM → provenance/signature candidate |
| H19 | Edge/Serverless Hunter | Edge functions → edge-origin candidate |
| H20 | IaC/Cloud Config Hunter | IaC files → misconfig candidate |
| H21 | Privacy/Data-Flow Hunter | Data flow → PII-flow/DPDP candidate |
| H22 | Crypto-Agility Hunter | Crypto inventory → PQC-readiness candidate |
| H23 | Deception Hunter | Endpoints → honeypot/decoy label |
| H24 | Continuity Hunter | Deploy diff → regression candidate |
| H25 | PWA/Service Worker Hunter | SW inventory → SW-scope candidate |
| H26 | Extension Hunter | Extension surface → permission candidate |
| H27 | WASM/WebGPU Hunter | WASM modules → sandbox-escape surface candidate |
| H28 | A2A/WebMCP Hunter | Agent-to-agent → trust candidate |
| H29 | Resilience Hunter | Failure modes → cascade candidate |
| H30 | Remediation Hunter | Confirmed finding → fix + retest candidate |
| H31 | Tenant Isolation Hunter | Tenants (own test tenants only) → isolation candidate |
| H32 | DNS Takeover Hunter | DNS records → takeover candidate |
| H33 | Passkey/WebAuthn Hunter | WebAuthn ceremony → origin/fallback candidate |
| H34 | Mobile Attestation Hunter | App attestation → bypass-surface candidate |
| H35 | CI Runner Hunter | CI config → runner-secret candidate |
| H36 | Self-Defense Hunter | SHIKARI itself → self-scan candidate |
| H37 | MCP Apps and Tasks Hunter | MCP Apps/Tasks → async-task candidate |
| H38 | Agentic Memory Hunter | Agent memory → poisoning candidate |
| H39 | Inter-Agent Trust Hunter | Agent graph → trust candidate |
| H40 | CBOM Hunter | Crypto BOM → inventory candidate |
| H41 | CRA and Disclosure Hunter | Disclosure → CRA-reporting candidate |
| H42 | Spec Drift Hunter | Spec vs live → drift candidate |
| H43 | Containment/Egress Hunter | Egress → canary/quarantine candidate |
| H44 | MCP Auth Hunter | MCP auth → CIMD/PRM/audience candidate |
| H45 | Coding-Agent and Skills Hunter | Own repo/skills only → skill-vetting candidate |
| H46 | PQC Migration Hunter | Crypto inventory → migration-readiness candidate |
| H47 | Multi-Version Interop Hunter | Protocol versions → interop candidate |
| H48 | CWE Schema Hunter | CWE mapping → schema-drift candidate |
| H49 | Browser/Computer-Use Agent Hunter | Browser agent → computer-use candidate |
| H50 | Cascade and Circuit Hunter | Failure cascade → circuit candidate |
| H51 | NHI and Sub-Agent Hunter | Non-human identities → census candidate |
| H52 | Human-Trust UX Hunter | Trust UX → trust-exploitation candidate |
| H53 | FN-DSA/HQC Readiness Hunter | PQC algorithms → readiness candidate |
| H54 | Cross-Scope Contamination Hunter | Scopes → contamination candidate |
| H55 | Payload Provenance Hunter | External payload lists → licence/hash/source check. AMENDED 2026-11-22 (user override, see plan/24-PAYLOAD-INTEGRATION.md): one vendored exception — `third_party/payloads-all-the-things` (PayloadsAllTheThings, commit 08ea40e7, MIT) — is recorded and allowed; every other external payload-list reference is still flagged. |
| H56 | Live-User Safety Hunter | Live site → staging-first routing candidate |
| H57 | Resource/Lite-Mode Hunter | Machine limits → Lite-Mode candidate |
| H58 | Census & Key Custody Hunter | NHI census + key custody candidate |
| H59 | Scoring Calibration Hunter | Scores → calibration candidate |
| H60 | Document Truth Hunter | Plan vs code → truth-drift candidate |
| H61 | Share-Link Scope Hunter | Own share links → extra-scope / token-replay / expired-revoked scope-creep candidate (guest + test-a + test-b matrix; write only --approve share-write) |

## 2b. The 46 bug-class hunters (canonical list BC01–BC46, plan/38)

Added 2026-11-22: one hunter per bug class from the user's 64-class
list (the 17 already covered by H01–H61 above are NOT duplicated
here; "Methodology and Resources" is docs-only). All live in
`modules/bugclasses/<slug>/` and implement `spec.Hunter`. Truth
counts H01–H61 + BC01–BC46 + PSW01–PSW15 = **122** when complete.

| BC01 | API Key Leaks | BC02 | Account Takeover | BC03 | Brute Force Rate Limit | BC04 | CORS Misconfiguration | BC05 | CSS Injection | BC06 | CSV Injection | BC07 | CVE Exploits | BC08 | Client Side Path Traversal | BC09 | Command Injection (identify only) | BC10 | Cross-Site Request Forgery | BC11 | DNS Rebinding | BC12 | DOM Clobbering | BC13 | Denial of Service (identify only) | BC14 | Dependency Confusion (identify only) | BC15 | Directory Traversal | BC16 | Encoding Transformations | BC17 | External Variable Modification | BC18 | File Inclusion | BC19 | Google Web Toolkit (identify only) | BC20 | HTTP Parameter Pollution | BC21 | Headless Browser | BC22 | Hidden Parameters | BC23 | Insecure Deserialization (identify only) | BC24 | Insecure Management Interface | BC25 | Insecure Randomness | BC26 | Insecure Source Code Management | BC27 | Java RMI (identify only) | BC28 | LDAP Injection | BC29 | LaTeX Injection | BC30 | Mass Assignment | BC31 | NoSQL Injection | BC32 | ORM Leak | BC33 | Prototype Pollution | BC34 | Regular Expression (identify only) | BC35 | Reverse Proxy Misconfigurations | BC36 | SAML Injection (identify only) | BC37 | Server Side Include Injection | BC38 | Tabnabbing | BC39 | Type Juggling | BC40 | Upload Insecure Files (identify only) | BC41 | Virtual Hosts | BC42 | XPATH Injection | BC43 | XS-Leak (identify only) | BC44 | XSLT Injection | BC45 | XXE Injection | BC46 | Zip Slip (identify only) |

## 2c. The 15 PortSwigger hunters (canonical list PSW01–PSW15, plan/58)

Added 2026-11-23: one hunter per PortSwigger Web Security Academy
sub-type that SHIKARI did not already cover at full strength (30
topics mapped; 13 already covered, 12 WEAK, 5 new sub-types). All
live in `modules/psw/<slug>/` and implement `spec.Hunter`. Truth
counts H01–H61 + BC01–BC46 + PSW01–PSW15 = **122** when complete.

| PSW01 | SQL Injection (Boolean Blind) | PSW02 | Path Traversal (Encoded) | PSW03 | Business Logic (Client-Side Price, identify only) | PSW04 | Information Disclosure (Verbose Errors) | PSW05 | Access Control (Referer-Based) | PSW06 | API Testing (Exposed Documentation, identify only) | PSW07 | CSRF (Session Cookie Without SameSite) | PSW08 | DOM (Web Message Without Origin Check, identify only) | PSW09 | DOM (Open Redirection, identify only) | PSW10 | SSTI (Engine Variants) | PSW11 | Web Cache Poisoning (Unkeyed Input) | PSW12 | JWT (Header Parameter Injection Surface, identify only) | PSW13 | GraphQL CSRF (Queries Over GET, identify only) | PSW14 | Authentication (Username Enumeration) | PSW15 | OAuth (Redirect URI Manipulation) |

**Phase 0 builds H01 and H02 with one real check each.** H03–H60 are
registered stubs (see `09-BUILD-ROADMAP.md` Wave order). A stub that
pretends to test is a bug, not a shortcut.

## 3. Detection method (all hunters)

Safe probes, diff and validation only. **No automatic payload-trying,
no auto-exploitation, no command-injection payload lists.** A hunter
proposes *one* mutation at a time with a reason; `core/http.go` sends
it after the Scope Guard; the response diff decides. Risky classes
(race, destructive, smuggling) additionally need a human approval
(Approval Gate, L0) and Twin pass (L3) — see `10-RISKS-LOOPS.md`.

> **AMENDMENT 2026-11-22 (user's explicit override):** payload lists
> from one vendored source (PayloadsAllTheThings, see
> `plan/24-PAYLOAD-INTEGRATION.md`) are now allowed for the hunters
> they map to (H13, H14, H15, H16), under a safe-only filter, absolute
> scope guard, and `--payloads --approve payloads` gating. The ban on
> command-injection payload lists, destructive payloads, SSRF-to-
> internal payloads, auto-exploitation, and chaining still stands.

## 4. 3-pass validation (L8, canonical)

1. **Detect** — anomaly: diff, timing, OAST hit.
2. **Confirm** — other account, other role, reverse direction, repeat:
   same result four ways.
3. **Challenge** — validator tries to break the finding: normal
   behaviour? cache? test-account quirk? causal check (change one
   thing, keep the rest fixed) + Bayesian confidence.

Only survivors reach `findings/` and the report. Seeded-vulnerable
test apps measure false negatives; the golden set (see
`06-AI-LAYER.md`) measures AI judgement.
