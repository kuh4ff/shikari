// Package env is SHIKARI's auto environment setup: before a hunter
// probes, the environment it needs must exist — the payload set, the
// seeded twin route, the session, the external tool, or the config
// file. This package declares, checks, and provisions those
// requirements per bug class / hunter, and says so loudly when it
// cannot: a class whose environment cannot be set up is reported as
// "skipped — environment missing: <reason>", never silently skipped
// and never faked as ready.
//
// Safety (non-negotiable, same as the rest of the tool):
//   - Scope guard respected, --safe, 5 req/sec, destructive OFF.
//   - No auto-exploitation. No payloads outside the plan/24 safe-only
//     scope: only the loader-mapped sets (H13/H14/H15/H16,
//     sqli/ssti/ldap/nosql/ssi) are ever loaded, through
//     core/payloads, which applies the name + content denylist. Payload text is never written to disk,
//     logs, or reports — only counts and file:line references.
//   - Banned, always: command-injection payload lists (BC09 is
//     identification + safe probe ONLY, no command execution),
//     denial-of-service flooding (BC13 is config/headers only),
//     SSRF against internal/metadata hosts (H07 uses an OAST marker
//     to the user's OWN collaborator only), uploads (BC40 never
//     uploads a file), and any payload set in the excluded
//     categories (see excludedPayloadSets — the provisioner refuses
//     them even if a spec ever named one).
//   - No secrets anywhere: sessions are read through
//     core.LoadSessions (0600-enforced) and never logged.
//   - Payload wiring (plan/47): the loader-mapped A05 classes are
//     sqli, ssti, ldap, nosql and ssi (core/payloads InjectionMapped);
//     BC28/BC31/BC37 carry payloadSet requirements with those loader
//     keys, so `shikari env setup ldap-injection` (etc.) actually
//     loads the mapped set instead of only checking the vendor tree.
package env

import (
	"fmt"
	"strings"
)

// RequirementKind names one kind of thing a class needs in order to
// be testable.
type RequirementKind string

const (
	// KindPayloadSet is a vendored payload set, loaded
	// safe-only through core/payloads. Name is the set name (e.g.
	// "XSS Injection"); LoaderKey is the hunter/class key the loader
	// accepts ("H16", "sqli") — empty when the set is vendored but
	// unmapped, in which case the provisioner only checks the vendor
	// tree exists and the hunter uses its built-in inert probes.
	KindPayloadSet RequirementKind = "payload-set"
	// KindTwinRoute is a seeded route on the Digital Twin
	// (twin/twin.go). Name is the route path (e.g. "/api/cors").
	// It is seeded (appended to the twin inventory) only when the
	// target IS the twin; on a live target it is recorded as not
	// applicable and the hunter probes the live inventory instead.
	KindTwinRoute RequirementKind = "twin-route"
	// KindSession is a test-account session in config/sessions.json.
	// Name is the role ("usera", "userb", "test-admin"). Twin
	// aliases apply: "test-a" satisfies "usera", "test-b"
	// satisfies "userb".
	KindSession RequirementKind = "session"
	// KindExternalTool is a binary on PATH (e.g. "katana").
	KindExternalTool RequirementKind = "external-tool"
	// KindConfigFile is a file in the run directory (e.g.
	// "sbom.json", "config/race-targets.json").
	KindConfigFile RequirementKind = "config-file"
	// KindOAST is the user's OWN out-of-band collaborator for SSRF
	// correlation (H07). Name is the config key ("oast_collaborator").
	// The marker URL comes from SHIKARI_OAST_URL or config/oast.yaml
	// and is refused when it points at an internal/metadata host.
	KindOAST RequirementKind = "oast"
	// KindApproval is a hunt-time approval flag (e.g. "graphql",
	// "race", "payloads"). It is NOT environment: the provisioner
	// records it as a note and it never blocks readiness — the hunt
	// still refuses to run the gated step without the flag.
	KindApproval RequirementKind = "approval"
	// KindIdentificationOnly means the class is identification-only:
	// it can only ever be recognised from config, headers, inventory
	// or a code pattern — no live probe is provisioned for it.
	KindIdentificationOnly RequirementKind = "identification-only"
)

// Requirement is one thing a bug class needs to be testable.
type Requirement struct {
	Kind      RequirementKind
	Name      string // payload set / route / role / tool / file / key
	Detail    string // human note: what it is for, and its limits
	LoaderKey string // payload sets only: loader hunter/class key
	Optional  bool   // missing optional requirement warns, never skips
}

// EnvSpec declares what one bug class (or hunter) needs.
type EnvSpec struct {
	Key          string // lookup key: BC slug, "H07", "sqli", ...
	BCID         string // "BC45" for bug classes, "" otherwise
	HunterID     string // "H07" for H hunters, "" otherwise
	Name         string
	CWE          string
	Mode         string // "probe" | "identify" (from the hunter's Meta)
	Requirements []Requirement
	Notes        string
}

// IdentificationOnly reports whether the spec can only ever be
// identified, never live-probed.
func (s EnvSpec) IdentificationOnly() bool {
	if len(s.Requirements) == 0 {
		return true
	}
	for _, r := range s.Requirements {
		if r.Kind != KindIdentificationOnly {
			return false
		}
	}
	return true
}

// HasRequirement reports whether the spec has a requirement of kind.
func (s EnvSpec) HasRequirement(kind RequirementKind) bool {
	for _, r := range s.Requirements {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

// excludedPayloadSets mirrors payloads/registry.yaml
// excluded_categories and core/payloads ExcludedCategories. A spec
// must never name one as a payload set; the provisioner refuses
// them even if one ever slips in. Command Injection and Denial of
// Service are banned outright — BC09/BC13 are identification-only.
var excludedPayloadSets = map[string]bool{
	"API Key Leaks": true, "CVE Exploits": true,
	"Command Injection": true, "Denial of Service": true,
	"Insecure Deserialization": true, "Methodology and Resources": true,
	"Server Side Request Forgery": true, "Upload Insecure Files": true,
	"_LEARNING_AND_SOCIALS": true, "_template_vuln": true,
}

// IsExcludedPayloadSet reports whether a payload-set name is banned.
func IsExcludedPayloadSet(name string) bool { return excludedPayloadSets[name] }

// TwinRoutes is every route the Digital Twin serves (twin/twin.go
// Handler). A TwinRoute requirement naming anything else is a spec
// bug, and the provisioner refuses to seed it.
var TwinRoutes = map[string]bool{
	"/": true, "/api/public": true, "/api/deal/123": true,
	"/api/deal/124": true, "/api/deal/456": true,
	"/api/deal/999999999": true, "/api/user/me": true,
	"/admin": true, "/api/health": true, "/api/search": true,
	"/api/search-orm": true, "/api/token": true,
	"/api/echo-host": true, "/api/cors": true, "/api/deser": true,
	"/api/xml": true, "/page-style": true, "/api/export.csv": true,
	"/api/reset": true, "/form-csrf": true, "/actuator": true,
	"/.git/HEAD": true, "/static/app.js": true,
	"/static/clean.js": true, "/static/app.nocache.js": true,
	"/api/upload-zip": true,
}

// IsTwinRoute reports whether path is a route the twin serves.
func IsTwinRoute(path string) bool { return TwinRoutes[path] }

// --- spec helpers (keep the tables below readable) ---

func payloadSet(name, loaderKey, detail string) Requirement {
	return Requirement{Kind: KindPayloadSet, Name: name, LoaderKey: loaderKey, Detail: detail}
}

// payloadSetUnmapped is a vendored set with no loader mapping
// (registry.yaml loadable_unmapped): the vendor tree is checked,
// the hunter uses built-in inert probes.
func payloadSetUnmapped(name, detail string) Requirement {
	return Requirement{Kind: KindPayloadSet, Name: name, Detail: detail}
}

func twinRoute(path string) Requirement {
	return Requirement{Kind: KindTwinRoute, Name: path,
		Detail: "seeded twin route; live targets probe the real inventory instead"}
}

func session(role string) Requirement {
	return Requirement{Kind: KindSession, Name: role,
		Detail: "test-account session in config/sessions.json (0600, names only)"}
}

func tool(name, detail string) Requirement {
	return Requirement{Kind: KindExternalTool, Name: name, Detail: detail}
}

func optionalTool(name, detail string) Requirement {
	return Requirement{Kind: KindExternalTool, Name: name, Detail: detail, Optional: true}
}

func configFile(path, detail string) Requirement {
	return Requirement{Kind: KindConfigFile, Name: path, Detail: detail}
}

func approval(flag, detail string) Requirement {
	return Requirement{Kind: KindApproval, Name: flag, Detail: detail}
}

func ident(detail string) Requirement {
	return Requirement{Kind: KindIdentificationOnly, Name: "identification-only", Detail: detail}
}

func oast(detail string) Requirement {
	return Requirement{Kind: KindOAST, Name: "oast_collaborator", Detail: detail}
}

// BCSpecs is the environment spec for every registered bug class,
// BC01..BC46 (modules/bugclasses/registry.go). Slugs, names, CWEs
// and modes are copied from each hunter's Meta().
var BCSpecs = []EnvSpec{
	{Key: "api-key-leaks", BCID: "BC01", Name: "API Key Leaks", CWE: "CWE-798", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")},
		Notes:        "Seeded fake key in the twin JS chunk (redacted before any hunter sees it). API Key Leaks is an excluded payload category — no payload set is ever loaded for it."},
	{Key: "account-takeover", BCID: "BC02", Name: "Account Takeover", CWE: "CWE-640", Mode: "probe",
		Requirements: []Requirement{session("usera"), session("userb"), twinRoute("/api/reset")},
		Notes:        "Reset-token entropy/format checks run on the user's own test accounts only."},
	{Key: "brute-force-rate-limit", BCID: "BC03", Name: "Brute Force Rate Limit", CWE: "CWE-307", Mode: "probe",
		Requirements: []Requirement{ident("rate-limit headers/config only — no credential guessing, no request flooding, ever")},
		Notes:        "Module-test-proven only on the twin: brute force needs POST/auth and is never run live."},
	{Key: "cors-misconfiguration", BCID: "BC04", Name: "CORS Misconfiguration", CWE: "CWE-942", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/cors")}},
	{Key: "css-injection", BCID: "BC05", Name: "CSS Injection", CWE: "CWE-79", Mode: "probe",
		Requirements: []Requirement{twinRoute("/page-style")}},
	{Key: "csv-injection", BCID: "BC06", Name: "CSV Injection", CWE: "CWE-1236", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/export.csv")}},
	{Key: "cve-exploits", BCID: "BC07", Name: "CVE Exploits", CWE: "CWE-1104", Mode: "probe",
		Requirements: []Requirement{configFile("sbom.json", "SBOM in CycloneDX shape in the run directory (twin setup writes a seeded one)"), ident("version fingerprint only — versions matched against an embedded curated table of well-known CVEs; no exploit code, no exploit payloads (CVE Exploits is an excluded payload category)")},
		Notes:        "Fingerprint only. Nothing is exploited."},
	{Key: "client-side-path-traversal", BCID: "BC08", Name: "Client Side Path Traversal", CWE: "CWE-73", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")}},
	{Key: "command-injection", BCID: "BC09", Name: "Command Injection", CWE: "CWE-78", Mode: "identify",
		Requirements: []Requirement{ident("identification + safe probe ONLY — no command execution, no command-injection payload lists (banned: payloads/registry.yaml excluded_categories, core/payloads ExcludedCategories)"), twinRoute("/api/search-orm")},
		Notes:        "The twin seed is an error string ('sh: <cmd>: command not found'), recognised as identification only. No command is ever executed."},
	{Key: "csrf", BCID: "BC10", Name: "Cross-Site Request Forgery", CWE: "CWE-352", Mode: "identify",
		Requirements: []Requirement{ident("form inspection only — a POST form with no anti-CSRF token field"), twinRoute("/form-csrf")}},
	{Key: "dns-rebinding", BCID: "BC11", Name: "DNS Rebinding", CWE: "CWE-200", Mode: "probe",
		Requirements: []Requirement{ident("needs attacker-controlled DNS — cannot be provisioned locally; identification from DNS/config only")}},
	{Key: "dom-clobbering", BCID: "BC12", Name: "DOM Clobbering", CWE: "CWE-79", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")}},
	{Key: "denial-of-service", BCID: "BC13", Name: "Denial of Service", CWE: "CWE-400", Mode: "identify",
		Requirements: []Requirement{ident("config/headers only — never flood, never send volume, never time anything destructively (Denial of Service is an excluded payload category)")}},
	{Key: "dependency-confusion", BCID: "BC14", Name: "Dependency Confusion", CWE: "CWE-829", Mode: "identify",
		Requirements: []Requirement{configFile("sbom.json", "SBOM in the run directory (twin setup writes a seeded one with a private-scope name)"), ident("private-scope package names in the SBOM only — no registry queries that could publish or probe a real package")}},
	{Key: "directory-traversal", BCID: "BC15", Name: "Directory Traversal", CWE: "CWE-22", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm"), payloadSetUnmapped("Directory Traversal", "vendored set, unmapped — detection needs a system-file read the safe filter excludes; hunter uses built-in inert probes only")}},
	{Key: "encoding-transformations", BCID: "BC16", Name: "Encoding Transformations", CWE: "CWE-176", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/export.csv")}},
	{Key: "external-variable-modification", BCID: "BC17", Name: "External Variable Modification", CWE: "CWE-473", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")}},
	{Key: "file-inclusion", BCID: "BC18", Name: "File Inclusion", CWE: "CWE-98", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm"), payloadSetUnmapped("File Inclusion", "vendored set, unmapped — a real LFI signal needs a file read the safe filter forbids; hunter uses built-in inert probes only")}},
	{Key: "google-web-toolkit", BCID: "BC19", Name: "Google Web Toolkit", CWE: "CWE-200", Mode: "identify",
		Requirements: []Requirement{ident("GWT marker (.nocache.js chunk) only"), twinRoute("/static/app.nocache.js")}},
	{Key: "http-parameter-pollution", BCID: "BC20", Name: "HTTP Parameter Pollution", CWE: "CWE-235", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm")}},
	{Key: "headless-browser", BCID: "BC21", Name: "Headless Browser", CWE: "CWE-200", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/echo-host")},
		Notes:        "User-Agent reflection comparison only — no real browser is driven."},
	{Key: "hidden-parameters", BCID: "BC22", Name: "Hidden Parameters", CWE: "CWE-200", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")}},
	{Key: "insecure-deserialization", BCID: "BC23", Name: "Insecure Deserialization", CWE: "CWE-502", Mode: "identify",
		Requirements: []Requirement{ident("serialisation marker in a Set-Cookie only — no gadget objects, no deserialised payloads (excluded payload category)"), twinRoute("/api/deser")}},
	{Key: "insecure-management-interface", BCID: "BC24", Name: "Insecure Management Interface", CWE: "CWE-749", Mode: "probe",
		Requirements: []Requirement{twinRoute("/actuator"), payloadSetUnmapped("Insecure Management Interface", "vendored springboot_actuator.txt, unmapped — hunter probes the actuator path directly")}},
	{Key: "insecure-randomness", BCID: "BC25", Name: "Insecure Randomness", CWE: "CWE-338", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/token")}},
	{Key: "insecure-source-code-management", BCID: "BC26", Name: "Insecure Source Code Management", CWE: "CWE-538", Mode: "probe",
		Requirements: []Requirement{twinRoute("/.git/HEAD")}},
	{Key: "java-rmi", BCID: "BC27", Name: "Java RMI", CWE: "CWE-502", Mode: "identify",
		Requirements: []Requirement{ident("rmi:// marker in a JS chunk only"), twinRoute("/static/app.js")}},
	{Key: "ldap-injection", BCID: "BC28", Name: "LDAP Injection", CWE: "CWE-90", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm"), payloadSet("LDAP Injection", "ldap", "safe-filtered LDAP_FUZZ lists (plan/PAYLOAD-COVERAGE-NOTE.md §2.1); error-signature detection only, no directory data extraction")}},
	{Key: "latex-injection", BCID: "BC29", Name: "LaTeX Injection", CWE: "CWE-94", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm")}},
	{Key: "mass-assignment", BCID: "BC30", Name: "Mass Assignment", CWE: "CWE-915", Mode: "probe",
		Requirements: []Requirement{session("usera")},
		Notes:        "Needs POST/auth on the user's own test account — module-test-proven only on the twin; no live probe without an approved session."},
	{Key: "nosql-injection", BCID: "BC31", Name: "NoSQL Injection", CWE: "CWE-943", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/export.csv"), payloadSet("NoSQL Injection", "nosql", "safe-filtered MongoDB/NoSQL lists (plan/PAYLOAD-COVERAGE-NOTE.md §2.2); the prober's nosqlUsable filter drops $where/server-side-JS lines — error-signature detection only, no auth bypass, no data extraction")}},
	{Key: "orm-leak", BCID: "BC32", Name: "ORM Leak", CWE: "CWE-209", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm")}},
	{Key: "prototype-pollution", BCID: "BC33", Name: "Prototype Pollution", CWE: "CWE-1321", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js")}},
	{Key: "regular-expression", BCID: "BC34", Name: "Regular Expression", CWE: "CWE-1333", Mode: "identify",
		Requirements: []Requirement{ident("catastrophic-backtracking pattern in a JS chunk only — no timing flood"), twinRoute("/static/app.js")}},
	{Key: "reverse-proxy-misconfigurations", BCID: "BC35", Name: "Reverse Proxy Misconfigurations", CWE: "CWE-441", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/echo-host")}},
	{Key: "saml-injection", BCID: "BC36", Name: "SAML Injection", CWE: "CWE-347", Mode: "identify",
		Requirements: []Requirement{ident("SAML config checks only — no crafted assertions, no live IdP traffic")},
		Notes:        "Module-test-proven only on the twin (plan/39 §3: SAML needs a window the twin cannot seed)."},
	{Key: "server-side-include-injection", BCID: "BC37", Name: "Server Side Include Injection", CWE: "CWE-97", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm"), payloadSet("Server Side Include Injection", "ssi", "safe-filtered ssi_esi.txt (plan/PAYLOAD-COVERAGE-NOTE.md §2.3); the prober's ssiUsable filter keeps only <!--#echo lines — directive-evaluation detection only, #exec/#include never sent")}},
	{Key: "tabnabbing", BCID: "BC38", Name: "Tabnabbing", CWE: "CWE-1022", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/echo-host")}},
	{Key: "type-juggling", BCID: "BC39", Name: "Type Juggling", CWE: "CWE-704", Mode: "probe",
		Requirements: []Requirement{session("usera")},
		Notes:        "Needs POST/auth on the user's own test account — module-test-proven only on the twin; no live probe without an approved session."},
	{Key: "upload-insecure-files", BCID: "BC40", Name: "Upload of Insecure Files", CWE: "CWE-434", Mode: "identify",
		Requirements: []Requirement{ident("file-type matrix (extension/MIME allowlist) from inventory/config only — no file is ever uploaded (Upload Insecure Files is an excluded payload category)"), twinRoute("/api/upload-zip")}},
	{Key: "virtual-hosts", BCID: "BC41", Name: "Virtual Hosts", CWE: "CWE-200", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/token")}},
	{Key: "xpath-injection", BCID: "BC42", Name: "XPath Injection", CWE: "CWE-91", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/search-orm")}},
	{Key: "xs-leak", BCID: "BC43", Name: "XS-Leak", CWE: "CWE-200", Mode: "identify",
		Requirements: []Requirement{ident("cross-origin resource timing/embedding surface only — no victim browsing, no cross-site data read"), twinRoute("/api/echo-host")}},
	{Key: "xslt-injection", BCID: "BC44", Name: "XSLT Injection", CWE: "CWE-94", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/xml")}},
	{Key: "xxe-injection", BCID: "BC45", Name: "XXE Injection", CWE: "CWE-611", Mode: "probe",
		Requirements: []Requirement{twinRoute("/api/xml"), payloadSetUnmapped("XXE Injection", "vendored XXE_Fuzzing/xml-attacks lists, unmapped — out-of-band exfiltration is excluded by design; hunter uses the inert-entity probe only")}},
	{Key: "zip-slip", BCID: "BC46", Name: "Zip Slip", CWE: "CWE-22", Mode: "identify",
		Requirements: []Requirement{ident("zip/archive upload endpoint in the inventory only — no archive is ever uploaded or extracted"), twinRoute("/api/upload-zip")}},
}

// hunterNames is the canonical H01–H61 list (plan/04-TEST-ENGINE.md §2).
var hunterNames = [][2]string{
	{"H01", "BOLA Hunter"}, {"H02", "Bundle Miner Pro"}, {"H03", "OTPwn"},
	{"H04", "NextHunt"}, {"H05", "FlowBreaker"}, {"H06", "GraphQL Hunter"},
	{"H07", "SSRF Correlator"}, {"H08", "Race Lab"}, {"H09", "JWT and Session Lab"},
	{"H10", "Version Diff Hunter"}, {"H11", "WebSocket Hunter"}, {"H12", "TriagerLens"},
	{"H13", "Cache Hunter"}, {"H14", "Smuggling Hunter"}, {"H15", "OAuth/OIDC Hunter"},
	{"H16", "Client-Side Hunter"}, {"H17", "LLM/Agent Hunter"}, {"H18", "Supply-Chain Hunter"},
	{"H19", "Edge/Serverless Hunter"}, {"H20", "IaC/Cloud Config Hunter"},
	{"H21", "Privacy/Data-Flow Hunter"}, {"H22", "Crypto-Agility Hunter"},
	{"H23", "Deception Hunter"}, {"H24", "Continuity Hunter"},
	{"H25", "PWA/Service Worker Hunter"}, {"H26", "Extension Hunter"},
	{"H27", "WASM/WebGPU Hunter"}, {"H28", "A2A/WebMCP Hunter"},
	{"H29", "Resilience Hunter"}, {"H30", "Remediation Hunter"},
	{"H31", "Tenant Isolation Hunter"}, {"H32", "DNS Takeover Hunter"},
	{"H33", "Passkey/WebAuthn Hunter"}, {"H34", "Mobile Attestation Hunter"},
	{"H35", "CI Runner Hunter"}, {"H36", "Self-Defense Hunter"},
	{"H37", "MCP Apps and Tasks Hunter"}, {"H38", "Agentic Memory Hunter"},
	{"H39", "Inter-Agent Trust Hunter"}, {"H40", "CBOM Hunter"},
	{"H41", "CRA and Disclosure Hunter"}, {"H42", "Spec Drift Hunter"},
	{"H43", "Containment/Egress Hunter"}, {"H44", "MCP Auth Hunter"},
	{"H45", "Coding-Agent and Skills Hunter"}, {"H46", "PQC Migration Hunter"},
	{"H47", "Multi-Version Interop Hunter"}, {"H48", "CWE Schema Hunter"},
	{"H49", "Browser/Computer-Use Agent Hunter"}, {"H50", "Cascade and Circuit Hunter"},
	{"H51", "NHI and Sub-Agent Hunter"}, {"H52", "Human-Trust UX Hunter"},
	{"H53", "FN-DSA/HQC Readiness Hunter"}, {"H54", "Cross-Scope Contamination Hunter"},
	{"H55", "Payload Provenance Hunter"}, {"H56", "Live-User Safety Hunter"},
	{"H57", "Resource/Lite-Mode Hunter"}, {"H58", "Census & Key Custody Hunter"},
	{"H59", "Scoring Calibration Hunter"}, {"H60", "Document Truth Hunter"},
	{"H61", "Share-Link Scope Hunter"},
}

// hunterOverrides replaces the default identification-only spec for
// the H hunters that need real environment.
var hunterOverrides = map[string]EnvSpec{
	"H01": {Key: "H01", HunterID: "H01", Name: "BOLA Hunter", Mode: "probe",
		Requirements: []Requirement{session("usera"), session("userb"), twinRoute("/api/deal/123")},
		Notes:        "Cross-account replay needs 2 sessions; without them the replay is skipped, never faked."},
	"H02": {Key: "H02", HunterID: "H02", Name: "Bundle Miner Pro", Mode: "probe",
		Requirements: []Requirement{twinRoute("/static/app.js"), optionalTool("katana", "deep crawl adds JS chunks to the inventory; without it only the inventoried chunks are mined")},
		Notes:        "JS chunks come from the inventory (discover --deep)."},
	"H03": {Key: "H03", HunterID: "H03", Name: "OTPwn", Mode: "probe",
		Requirements: []Requirement{session("usera")},
		Notes:        "OTP state machine runs on the user's own test account only."},
	"H05": {Key: "H05", HunterID: "H05", Name: "FlowBreaker", Mode: "probe",
		Requirements: []Requirement{configFile("config/flows.json", "flow definitions for the HAR trace"), {Kind: KindConfigFile, Name: "trace.har", Detail: "HAR trace file passed with --har (checked at hunt time, not here)", Optional: true}},
		Notes:        "config/flows.json is provisioned here; the HAR file itself is a hunt-time input, so a missing trace.har only warns."},
	"H06": {Key: "H06", HunterID: "H06", Name: "GraphQL Hunter", Mode: "probe",
		Requirements: []Requirement{approval("graphql", "introspection probe needs --approve graphql at hunt time")},
		Notes:        "GraphQL: introspection probe only, approval-gated. No schema is fetched without the flag."},
	"H07": {Key: "H07", HunterID: "H07", Name: "SSRF Correlator", Mode: "probe",
		Requirements: []Requirement{oast("OAST marker goes to the user's OWN collaborator only (SHIKARI_OAST_URL or config/oast.yaml). Never an internal/metadata host, never a third-party target.")},
		Notes:        "SSRF: safe probes only, OAST-correlated. Without a user collaborator configured, the hunter is skipped with a reason."},
	"H08": {Key: "H08", HunterID: "H08", Name: "Race Lab", Mode: "probe",
		Requirements: []Requirement{configFile("config/race-targets.json", "race target URLs (user-supplied, in-scope only)"), session("usera"), approval("race", "race execution needs --approve race at hunt time")},
		Notes:        "Race: timing harness (last-byte sync, parallel execution) on the user's own test accounts only. No flooding — a fixed small burst per target."},
	"H09": {Key: "H09", HunterID: "H09", Name: "JWT and Session Lab", Mode: "probe",
		Requirements: []Requirement{session("usera")},
		Notes:        "JWT: alg-confusion safe probes only — decode read-only, alg=none flagged not proved, no forged-token submission, no weak-secret brute force."},
	"H11": {Key: "H11", HunterID: "H11", Name: "WebSocket Hunter", Mode: "probe",
		Requirements: []Requirement{ident("WS handshake probe is detection-only (plan/25): one close frame after a 101, token param only, nothing more")},
		Notes:        "WebSockets: handshake + frame surface; no message flooding, no auth bypass attempts."},
	"H13": {Key: "H13", HunterID: "H13", Name: "Cache Hunter", Mode: "probe",
		Requirements: []Requirement{payloadSet("Web Cache Deception", "H13", "safe-filtered header list (param_miner_lowercase_headers.txt)"), twinRoute("/api/public")}},
	"H14": {Key: "H14", HunterID: "H14", Name: "Smuggling Hunter", Mode: "probe",
		Requirements: []Requirement{payloadSet("CRLF Injection", "H14", "safe-filtered CRLF list; injected-header detection only — request smuggling itself is header-observation only, no smuggled request is ever sent")}},
	"H15": {Key: "H15", HunterID: "H15", Name: "OAuth/OIDC Hunter", Mode: "probe",
		Requirements: []Requirement{payloadSet("Open Redirect", "H15", "safe-filtered open-redirect list; off-scope Location detection only")},
		Notes:        "OAuth/SAML config checks: redirect/PKCE/code-reuse surface from the flow endpoints; no live IdP traffic, no crafted assertions."},
	"H16": {Key: "H16", HunterID: "H16", Name: "Client-Side Hunter", Mode: "probe",
		Requirements: []Requirement{payloadSet("XSS Injection", "H16", "safe-filtered XSS lists; reflection detection only"), twinRoute("/static/app.js")}},
	"H18": {Key: "H18", HunterID: "H18", Name: "Supply-Chain Hunter", Mode: "probe",
		Requirements: []Requirement{configFile("sbom.json", "SBOM written by discover --deep (H18/H22)")},
		Notes:        "CVE: version fingerprint from the SBOM only — same rule as BC07, no exploit code."},
	"H31": {Key: "H31", HunterID: "H31", Name: "Tenant Isolation Hunter", Mode: "probe",
		Requirements: []Requirement{session("usera"), session("userb")},
		Notes:        "Own test tenants only — two test sessions, one per tenant."},
	"H32": {Key: "H32", HunterID: "H32", Name: "DNS Takeover Hunter", Mode: "probe",
		Requirements: []Requirement{optionalTool("subfinder", "subdomain enumeration for takeover checks; without it only the inventoried subdomains are checked")}},
	"H61": {Key: "H61", HunterID: "H61", Name: "Share-Link Scope Hunter", CWE: "CWE-862", Mode: "probe",
		Requirements: []Requirement{approval("share-write", "write probe only: POST first found edit surface (edit/settings/manage/permissions or renamed admin/configure/options/access/modify/sharing variants) needs --approve share-write at hunt time; read angles run without it (approval requirement never blocks readiness)")},
		Notes:        "Own inventory share links only; guest read of the shared object is intended scope. test-a/test-b sessions optional (guest-only matrix named thinner). Raw token never recorded."},
	"H55": {Key: "H55", HunterID: "H55", Name: "Payload Provenance Hunter", Mode: "probe",
		Requirements: []Requirement{payloadSetUnmapped("vendored payload tree", "vendored tree presence + licence/hash/source check; the one recorded exception (plan/24), every other external list is still flagged")}},
}

// HunterSpecs is the environment spec for all 61 H hunters.
var HunterSpecs []EnvSpec

// InjectionSpecs covers the five A05 injection classes with a
// payload mapping (plan/24 + plan/PAYLOAD-COVERAGE-NOTE.md): sqli
// (error-based), ssti (math only), ldap (error-based), nosql
// (error-based, server-side-JS lines filtered by the prober) and
// ssi (inert-echo only).
var InjectionSpecs = []EnvSpec{
	{Key: "sqli", Name: "SQL Injection (error-based)", CWE: "CWE-89", Mode: "probe",
		Requirements: []Requirement{payloadSet("SQL Injection", "sqli", "safe-filtered error-based lists only — time-based/blind/enumeration files are NOT mapped"), twinRoute("/api/search-orm")},
		Notes:        "Error-signature detection only. No time delays, no schema enumeration."},
	{Key: "ssti", Name: "Server Side Template Injection (math only)", CWE: "CWE-94", Mode: "probe",
		Requirements: []Requirement{payloadSet("Server Side Template Injection", "ssti", "safe-filtered ssti.fuzz; only simple {{N*M}} math lines are ever sent")},
		Notes:        "Math-evaluation detection only. Config-dump / RCE lines are dropped by the loader denylist first."},
	{Key: "ldap", Name: "LDAP Injection (error-based)", CWE: "CWE-90", Mode: "probe",
		Requirements: []Requirement{payloadSet("LDAP Injection", "ldap", "safe-filtered LDAP_FUZZ lists; filter-metacharacter probes only"), twinRoute("/api/search-orm")},
		Notes:        "Error-signature detection only. No directory data extraction."},
	{Key: "nosql", Name: "NoSQL Injection (error-based)", CWE: "CWE-943", Mode: "probe",
		Requirements: []Requirement{payloadSet("NoSQL Injection", "nosql", "safe-filtered MongoDB/NoSQL lists; the prober's nosqlUsable filter drops $where/server-side-JS lines before anything is sent"), twinRoute("/api/export.csv")},
		Notes:        "Error-signature detection only. No auth bypass, no data extraction."},
	{Key: "ssi", Name: "Server Side Include Injection (inert-echo only)", CWE: "CWE-97", Mode: "probe",
		Requirements: []Requirement{payloadSet("Server Side Include Injection", "ssi", "safe-filtered ssi_esi.txt; the prober's ssiUsable filter keeps only <!--#echo lines"), twinRoute("/api/search-orm")},
		Notes:        "Directive-evaluation detection only. #exec (command execution) and #include (file read) lines are never sent."},
}

func init() {
	for _, hn := range hunterNames {
		if ov, ok := hunterOverrides[hn[0]]; ok {
			HunterSpecs = append(HunterSpecs, ov)
			continue
		}
		HunterSpecs = append(HunterSpecs, EnvSpec{
			Key: hn[0], HunterID: hn[0], Name: hn[1], Mode: "probe",
			Requirements: []Requirement{ident("passive/config/inventory hunter — no payload set, no session, no tool needed")},
		})
	}
}

// Specs is every known spec: 46 bug classes + 61 hunters + 5
// injection classes.
func Specs() []EnvSpec {
	out := make([]EnvSpec, 0, len(BCSpecs)+len(HunterSpecs)+len(InjectionSpecs))
	out = append(out, BCSpecs...)
	out = append(out, HunterSpecs...)
	out = append(out, InjectionSpecs...)
	return out
}

// ByKey finds a spec by its key, its BC id ("BC45"), or its slug.
// Returns nil when unknown — callers must treat that as "cannot
// set up", never as ready.
func ByKey(key string) *EnvSpec {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	for i := range BCSpecs {
		if BCSpecs[i].Key == key || BCSpecs[i].BCID == key {
			return &BCSpecs[i]
		}
	}
	for i := range HunterSpecs {
		if HunterSpecs[i].Key == key {
			return &HunterSpecs[i]
		}
	}
	for i := range InjectionSpecs {
		if InjectionSpecs[i].Key == key {
			return &InjectionSpecs[i]
		}
	}
	return nil
}

// ValidateSpecs checks the tables for spec bugs: every spec has at
// least one requirement, every twin route exists on the twin, no
// payload set is in the excluded categories, and the banned classes
// (BC09 command injection, BC13 denial of service) never carry a
// payload set. It returns the problems found; an empty slice means
// the tables are sound.
func ValidateSpecs() []string {
	var problems []string
	seen := map[string]bool{}
	for _, s := range Specs() {
		if s.Key == "" {
			problems = append(problems, "spec with empty key")
			continue
		}
		if seen[s.Key] {
			problems = append(problems, fmt.Sprintf("duplicate spec key %q", s.Key))
		}
		seen[s.Key] = true
		if len(s.Requirements) == 0 {
			problems = append(problems, fmt.Sprintf("%s: no requirements declared", s.Key))
		}
		for _, r := range s.Requirements {
			switch r.Kind {
			case KindTwinRoute:
				if !IsTwinRoute(r.Name) {
					problems = append(problems, fmt.Sprintf("%s: twin route %q is not served by the twin", s.Key, r.Name))
				}
			case KindPayloadSet:
				if IsExcludedPayloadSet(r.Name) {
					problems = append(problems, fmt.Sprintf("%s: payload set %q is in the excluded categories", s.Key, r.Name))
				}
				// A loader key must resolve in core/payloads: an A05
				// injection class (LoadClass) or a mapped hunter
				// (Load, H13–H16). A stale key would make Provision
				// fail at run time with "no mapping" — caught here
				// instead (plan/47: BC28/BC31/BC37 were unmapped
				// specs until the ldap/nosql/ssi wiring landed).
				if r.LoaderKey != "" && !isInjectionClass(r.LoaderKey) {
					switch r.LoaderKey {
					case "H13", "H14", "H15", "H16":
					default:
						problems = append(problems, fmt.Sprintf("%s: payload set %q has unknown loader key %q", s.Key, r.Name, r.LoaderKey))
					}
				}
			}
		}
		if s.Key == "command-injection" || s.Key == "denial-of-service" {
			if s.HasRequirement(KindPayloadSet) {
				problems = append(problems, fmt.Sprintf("%s: banned class carries a payload set", s.Key))
			}
		}
	}
	return problems
}
