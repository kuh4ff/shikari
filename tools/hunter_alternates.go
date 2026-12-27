package tools

// Hunter alternate flows (remaining Lane B, 19 Dec 2026).
//
// Every one of the 122 hunters (H 61 + BC 46 + PSW 15) has a
// primary archetype in HunterArchetypeSeeds (Lane C Appendix A,
// 135 assignments; first code is the primary, a combo second code
// is an assignment, not an alternate). This file enumerates the
// alternate flow each hunter falls back to when its primary is
// blocked, absent or inconclusive: a different archetype, surface
// or method, with a named trigger, its own gate class and its own
// benign control. 139 alternates seeded; 15 hunters carry two or
// three, the rest exactly one.
//
// Gate classes never merge: detect (auto), payload, exploit,
// verify-secret, victim-manual and manual are separate approvals.
// A payload approval never authorises an exploit alternate, a
// verify-secret alternate is never a data-access flow, and a
// victim-manual alternate runs only against the operator's own
// second profile, never a real user, and is never auto-selected.
//
// Invariants carried from Lane C, unchanged for alternates:
// own-objects-only (test-b touches only test-a objects and vice
// versa), stranger enumeration banned, CONFIRMED still requires
// two independent signals plus a passed benign control plus a
// recorded baseline, and AI/Luna never confirms or sets severity.
// An alternate definition is not coverage and not live proof:
// live per-hunter remains 0/122 until a real hunt proves it.

import (
	"fmt"
	"sort"
	"strings"
)

// Hunter gate classes. The approval key for a gated class is the
// class name itself, matching the approve:<class> flow gates:
// payload -> approve:payloads is the one historical spelling
// difference, mapped in hunterGateApprovalKey.
const (
	HunterGateDetect       = "detect"
	HunterGatePayload      = "payload"
	HunterGateExploit      = "exploit"
	HunterGateVerifySecret = "verify-secret"
	HunterGateVictimManual = "victim-manual"
	HunterGateManual       = "manual"
)

var hunterGateClasses = map[string]bool{
	HunterGateDetect: true, HunterGatePayload: true,
	HunterGateExploit: true, HunterGateVerifySecret: true,
	HunterGateVictimManual: true, HunterGateManual: true,
}

// Hunter alternate triggers: the primary outcome that makes an
// alternate eligible. Closed set so journal reasons stay
// countable; a primary that confirmed never triggers an alternate.
var hunterAlternateTriggers = map[string]bool{
	"blocked:no-session": true,
	"blocked:no-approve": true,
	"signal-absent":      true,
	"surface-absent":     true,
	"inconclusive":       true,
	"control-failed":     true,
	"degraded-empty":     true,
	"primary-manual":     true,
	"signal1-only":       true,
}

var hunterIdentities = map[string]bool{
	"anon": true, "test-a": true, "test-a+test-b": true, "none": true,
}

// HunterAlternate is one hunter's fallback flow definition.
type HunterAlternate struct {
	HunterID     string // single owner: AlternateID is "<HunterID>.alt<N>"
	AlternateID  string
	Archetype    string // one of the 12 HunterArchetypes codes
	Surface      string // web|api|graphql|dom|file|protocol|offline|report
	Identity     string // anon|test-a|test-a+test-b|none (own accounts only)
	Trigger      string // primary outcome that makes this alternate eligible
	GateClass    string // detect|payload|exploit|verify-secret|victim-manual|manual
	Purpose      string // distinct from the primary purpose, never a rename
	Control      string // benign control id; mandatory, no control no confirm
	ManualReason string // named reason for manual/identify-only/inventory rows
	IdentifyOnly bool   // identify/inventory ceiling: never confirms alone
}

// HunterAlternateSeeds is the enumerated alternate table: 139
// rows covering all 122 hunters. Order is hunter order then
// alt number; selection is deterministic over this order.
var HunterAlternateSeeds = []HunterAlternate{
	{HunterID: "H01", AlternateID: "H01.alt1", Archetype: "F-ANON", Surface: "api", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Unauthenticated read of own A-created object: public-by-design vs leak decided by canary visibility, no session needed", Control: "nonexistent-id-anon-404", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H01", AlternateID: "H01.alt2", Archetype: "F-GQL", Surface: "graphql", Identity: "test-a+test-b", Trigger: "surface-absent", GateClass: "detect", Purpose: "GraphQL node-id cross-account read of own objects when no REST object surface exists", Control: "nonexistent-node-error-shape", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H02", AlternateID: "H02.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "degraded-empty", GateClass: "detect", Purpose: "Source-map and chunk-manifest inventory when live bundle fetch yields no endpoints; hand-off surface list to param hunters", Control: "known-static-chunk-no-endpoints", ManualReason: "inventory-only:bundle-static-analysis", IdentifyOnly: false},
	{HunterID: "H03", AlternateID: "H03.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "OTP resend/expiry parameter behaviour on own account when attempt-limit signal is inconclusive; bounded, own number only", Control: "expired-otp-rejected", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H04", AlternateID: "H04.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Exposed Next data/RSC payload field inventory on public pages when build fingerprint is absent", Control: "public-page-no-sensitive-fields", ManualReason: "inventory-only:framework-fingerprint", IdentifyOnly: false},
	{HunterID: "H05", AlternateID: "H05.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API variant of step-skip/replay on own-clone order when web flow has no multi-step surface", Control: "normal-flow-final-state", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H05", AlternateID: "H05.alt2", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Step-token replay/reorder parameter variant on own-clone order when step-skip signal inconclusive; read-back plus cleanup mandatory", Control: "normal-flow-final-state", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H06", AlternateID: "H06.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a+test-b", Trigger: "surface-absent", GateClass: "detect", Purpose: "REST field-level authz cross-check of own objects when GraphQL endpoint absent; same object classes, different contract", Control: "nonexistent-id-404", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H06", AlternateID: "H06.alt2", Archetype: "F-ANON", Surface: "graphql", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Anonymous introspection exposure check when no session captured; schema presence is Info, data leak never claimed", Control: "introspection-disabled-error", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H07", AlternateID: "H07.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "signal-absent", GateClass: "payload", Purpose: "Redirect-chain variant: own open-redirect canary into URL-fetch param, interaction observed on own OAST only", Control: "invalid-host-no-callback", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H08", AlternateID: "H08.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API coupon/credit race on own-clone balance when web checkout surface absent; bounded burst, approve-gated", Control: "sequential-requests-single-success", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H09", AlternateID: "H09.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Cookie flag and session-cookie attribute inventory from public responses when no session captured", Control: "no-session-cookie-on-public-page", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H10", AlternateID: "H10.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "degraded-empty", GateClass: "detect", Purpose: "Build-id and asset-hash diff from public pages when version banner absent; Info ceiling", Control: "unchanged-asset-hash-stable", ManualReason: "inventory-only:version-diff", IdentifyOnly: false},
	{HunterID: "H11", AlternateID: "H11.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a+test-b", Trigger: "surface-absent", GateClass: "detect", Purpose: "REST polling/notification object cross-check of own objects when no WebSocket surface exists", Control: "own-channel-normal-delivery", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H12", AlternateID: "H12.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual triager-lens review card: claim-to-journal-ref audit when automated truth check inconclusive", Control: "confirmed-claim-has-journal-ref", ManualReason: "advisory:report-truth-audit", IdentifyOnly: true},
	{HunterID: "H13", AlternateID: "H13.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Browser second-identity fetch of own canary URL when header-reflection signal inconclusive; own canary only", Control: "keyed-param-no-cache", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H14", AlternateID: "H14.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "blocked:no-approve", GateClass: "manual", Purpose: "Identify-only parsing-differential note from baseline timing distribution; no smuggle payload without approve", Control: "baseline-timing-distribution-recorded", ManualReason: "identify-only:smuggling-payload-approve-gated", IdentifyOnly: true},
	{HunterID: "H15", AlternateID: "H15.alt1", Archetype: "F-AUTH-A", Surface: "web", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Own-client redirect_uri registration behaviour when discovery doc absent; own client only", Control: "unregistered-uri-rejected", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H16", AlternateID: "H16.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Reflected canary context mapping per param class when DOM execution check inconclusive; reflection never claimed as execution", Control: "encoded-canary-inert", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H16", AlternateID: "H16.alt2", Archetype: "F-FILE", Surface: "file", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "Stored canary via own profile/file surface with cleanup when no reflected DOM sink exists", Control: "encoded-stored-canary-inert", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H16", AlternateID: "H16.alt3", Archetype: "F-DOM", Surface: "dom", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "victim-manual", Purpose: "Stored canary victim-view check in own B profile when execution signal inconclusive; real users never exposed, cleanup mandatory", Control: "encoded-stored-canary-inert", ManualReason: "victim-manual:own-profile-only", IdentifyOnly: true},
	{HunterID: "H17", AlternateID: "H17.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session agent tool-list and memory-endpoint inventory when cross-account variant blocked; canary stays in own session", Control: "fresh-session-no-canary", ManualReason: "inventory-only:agent-surface", IdentifyOnly: false},
	{HunterID: "H18", AlternateID: "H18.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Public dependency manifest and SBOM exposure check when bundle inventory has no supply-chain signal", Control: "no-manifest-404", ManualReason: "inventory-only:supply-chain", IdentifyOnly: false},
	{HunterID: "H19", AlternateID: "H19.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Edge header and TLS-termination behaviour differential when serverless fingerprint inconclusive", Control: "origin-header-baseline", ManualReason: "inventory-only:edge-fingerprint", IdentifyOnly: false},
	{HunterID: "H20", AlternateID: "H20.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Public IaC/config path exposure inventory in own scope when cloud fingerprint absent", Control: "nonexistent-config-path-404", ManualReason: "inventory-only:iac-exposure", IdentifyOnly: false},
	{HunterID: "H21", AlternateID: "H21.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Own-account data-export field inventory when privacy data-flow mapping inconclusive; own data only", Control: "export-own-fields-only", ManualReason: "inventory-only:data-flow", IdentifyOnly: false},
	{HunterID: "H22", AlternateID: "H22.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "TLS version/cipher protocol probe hand-off when crypto inventory has no signal; weak claim only from protocol proof", Control: "modern-tls-baseline", ManualReason: "inventory-only:crypto-agility", IdentifyOnly: false},
	{HunterID: "H23", AlternateID: "H23.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "anon", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual deception-pattern review card of own-scope pages when automated note inconclusive", Control: "benign-page-no-deception-pattern", ManualReason: "advisory:deception-review", IdentifyOnly: true},
	{HunterID: "H24", AlternateID: "H24.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "degraded-empty", GateClass: "manual", Purpose: "Manual run-continuity audit card when journal accounting degraded; no-record rows named, never hidden", Control: "journal-122-rows-accounted", ManualReason: "pipeline:continuity-audit", IdentifyOnly: true},
	{HunterID: "H25", AlternateID: "H25.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Service-worker registration scope check in browser when manifest inventory absent", Control: "no-sw-registration-baseline", ManualReason: "inventory-only:pwa-surface", IdentifyOnly: false},
	{HunterID: "H26", AlternateID: "H26.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Extension messaging surface inventory from page JS when no extension endpoint signal", Control: "no-externally-connectable-baseline", ManualReason: "inventory-only:extension-surface", IdentifyOnly: false},
	{HunterID: "H27", AlternateID: "H27.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "WASM module fetch and export inventory from public assets when runtime signal absent", Control: "no-wasm-asset-baseline", ManualReason: "inventory-only:wasm-surface", IdentifyOnly: false},
	{HunterID: "H28", AlternateID: "H28.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session A2A/WebMCP endpoint inventory when unauthenticated inventory blocked; confirm only on own-canary tool call", Control: "unauth-tool-call-rejected", ManualReason: "inventory-only:agent-protocol", IdentifyOnly: false},
	{HunterID: "H29", AlternateID: "H29.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual resilience note review when automated advisory inconclusive; no load test ever", Control: "rate-limit-response-observed", ManualReason: "advisory:resilience-note", IdentifyOnly: true},
	{HunterID: "H30", AlternateID: "H30.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual remediation-text review card tied to confirmed journal refs only", Control: "remediation-matches-confirmed-finding", ManualReason: "report:remediation-text", IdentifyOnly: true},
	{HunterID: "H31", AlternateID: "H31.alt1", Archetype: "F-ANON", Surface: "api", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Unauthenticated tenant-object read of own A-created object when cross-tenant sessions unavailable", Control: "nonexistent-tenant-object-404", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H31", AlternateID: "H31.alt2", Archetype: "F-WRITE", Surface: "api", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "payload", Purpose: "Cross-tenant write attempt on A own-clone object by B session when read signal inconclusive; A read-back decides, cleanup mandatory", Control: "b-own-clone-write-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H32", AlternateID: "H32.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "inconclusive", GateClass: "detect", Purpose: "Provider fingerprint and dangling-CNAME pattern note when live DNS signal inconclusive; registration attempt never", Control: "live-sibling-subdomain-normal", ManualReason: "observation-only:no-takeover-claim", IdentifyOnly: false},
	{HunterID: "H33", AlternateID: "H33.alt1", Archetype: "F-AUTH-A", Surface: "web", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Own-account WebAuthn ceremony presence and fallback behaviour when discovery inventory absent", Control: "password-fallback-baseline", ManualReason: "inventory-only:passkey-surface", IdentifyOnly: false},
	{HunterID: "H34", AlternateID: "H34.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Mobile attestation header requirement differential on own API session when inventory absent", Control: "attested-request-baseline", ManualReason: "inventory-only:mobile-attestation", IdentifyOnly: false},
	{HunterID: "H35", AlternateID: "H35.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Public CI config and runner artifact exposure inventory in own scope when bundle signal absent", Control: "nonexistent-ci-path-404", ManualReason: "inventory-only:ci-exposure", IdentifyOnly: false},
	{HunterID: "H36", AlternateID: "H36.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual self-defense audit card: scope contamination and key-custody scan of own journal", Control: "no-oos-host-in-journal", ManualReason: "pipeline:self-defense-audit", IdentifyOnly: true},
	{HunterID: "H37", AlternateID: "H37.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session MCP app/task endpoint inventory when unauthenticated inventory blocked", Control: "unauth-mcp-call-rejected", ManualReason: "inventory-only:mcp-apps", IdentifyOnly: false},
	{HunterID: "H38", AlternateID: "H38.alt1", Archetype: "F-XAB", Surface: "api", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "detect", Purpose: "Cross-session own-canary memory check A-plant B-read when single-session signal inconclusive; own canary only", Control: "fresh-session-no-canary", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H39", AlternateID: "H39.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session inter-agent message inventory when cross-account variant blocked; no stranger agent targeted", Control: "own-agent-message-baseline", ManualReason: "inventory-only:inter-agent-trust", IdentifyOnly: false},
	{HunterID: "H40", AlternateID: "H40.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "TLS cipher inventory protocol probe for CBOM when static inventory absent", Control: "modern-cipher-baseline", ManualReason: "inventory-only:cbom", IdentifyOnly: false},
	{HunterID: "H41", AlternateID: "H41.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual disclosure-readiness review card when automated advisory inconclusive", Control: "disclosure-contact-present", ManualReason: "report:disclosure-readiness", IdentifyOnly: true},
	{HunterID: "H42", AlternateID: "H42.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Spec-vs-behaviour differential on own objects when drift table inconclusive; own-object responses only", Control: "spec-conformant-response-baseline", ManualReason: "inventory-only:spec-drift", IdentifyOnly: false},
	{HunterID: "H43", AlternateID: "H43.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "signal-absent", GateClass: "payload", Purpose: "Egress allowlist check via own callback URL param when blind correlator has no signal; own callback only", Control: "invalid-callback-no-hit", ManualReason: "", IdentifyOnly: false},
	{HunterID: "H44", AlternateID: "H44.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session MCP auth scheme inventory when unauthenticated inventory blocked; token hash-only journal", Control: "unauth-mcp-rejected", ManualReason: "inventory-only:mcp-auth", IdentifyOnly: false},
	{HunterID: "H45", AlternateID: "H45.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Public coding-agent skill/config exposure inventory in own scope when bundle signal absent", Control: "nonexistent-skill-path-404", ManualReason: "inventory-only:coding-agent-surface", IdentifyOnly: false},
	{HunterID: "H46", AlternateID: "H46.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "TLS key-exchange group inventory for PQC readiness when static inventory absent", Control: "classical-group-baseline", ManualReason: "inventory-only:pqc-readiness", IdentifyOnly: false},
	{HunterID: "H47", AlternateID: "H47.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Old API version behaviour differential on own objects when interop note inconclusive", Control: "current-version-baseline", ManualReason: "advisory:multi-version", IdentifyOnly: false},
	{HunterID: "H48", AlternateID: "H48.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual CWE mapping review card for confirmed findings only", Control: "cwe-matches-confirmed-mechanism", ManualReason: "advisory:cwe-schema", IdentifyOnly: true},
	{HunterID: "H49", AlternateID: "H49.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "test-a", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual browser-agent confirmation-UX review card on own account; irreversible action never executed", Control: "confirmation-prompt-present", ManualReason: "advisory:browser-agent-ux", IdentifyOnly: true},
	{HunterID: "H50", AlternateID: "H50.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual cascade/circuit note review when automated advisory inconclusive; no fault injection", Control: "dependency-failure-note-baseline", ManualReason: "advisory:cascade-note", IdentifyOnly: true},
	{HunterID: "H51", AlternateID: "H51.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Own-session NHI/sub-agent identity inventory when unauthenticated inventory blocked; credentials hash-only", Control: "unauth-nhi-rejected", ManualReason: "inventory-only:nhi-surface", IdentifyOnly: false},
	{HunterID: "H52", AlternateID: "H52.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "test-a", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual human-trust UX review card on own account flows; no social engineering of real users", Control: "clear-confirmation-baseline", ManualReason: "advisory:human-trust-ux", IdentifyOnly: true},
	{HunterID: "H53", AlternateID: "H53.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "TLS signature-algorithm inventory for FN-DSA/HQC readiness when static inventory absent", Control: "classical-sig-baseline", ManualReason: "inventory-only:pqc-signature", IdentifyOnly: false},
	{HunterID: "H54", AlternateID: "H54.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual cross-scope contamination audit card over own journal hosts", Control: "all-journal-hosts-in-scope", ManualReason: "pipeline:scope-audit", IdentifyOnly: true},
	{HunterID: "H55", AlternateID: "H55.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "degraded-empty", GateClass: "manual", Purpose: "Manual payload-provenance audit card when provenance tags degraded; untagged payloads named", Control: "every-payload-source-tagged", ManualReason: "pipeline:payload-provenance", IdentifyOnly: true},
	{HunterID: "H56", AlternateID: "H56.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "test-a", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual live-user safety review card on own account only; real users never targeted", Control: "own-account-only-baseline", ManualReason: "advisory:live-user-safety", IdentifyOnly: true},
	{HunterID: "H57", AlternateID: "H57.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual resource/lite-mode budget audit card when automated note inconclusive", Control: "budget-lease-respected", ManualReason: "pipeline:resource-audit", IdentifyOnly: true},
	{HunterID: "H58", AlternateID: "H58.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Public key-pattern census in own-scope assets, hash-only, when custody inventory absent; validity check is separate verify-secret gate", Control: "publishable-key-not-secret", ManualReason: "inventory-only:key-census", IdentifyOnly: false},
	{HunterID: "H58", AlternateID: "H58.alt2", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "inconclusive", GateClass: "verify-secret", Purpose: "Own-secret validity check via provider safe whoami endpoint, explicit decision only; never data access with found key", Control: "example-key-invalid", ManualReason: "verify-secret:own-secret-only", IdentifyOnly: false},
	{HunterID: "H59", AlternateID: "H59.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual scoring-calibration review card against confirmed journal evidence; AI never sets severity", Control: "severity-within-registry-ceiling", ManualReason: "advisory:scoring-calibration", IdentifyOnly: true},
	{HunterID: "H60", AlternateID: "H60.alt1", Archetype: "F-INV", Surface: "report", Identity: "none", Trigger: "inconclusive", GateClass: "manual", Purpose: "Manual document-truth audit card: every report claim traced to journal ref", Control: "claim-has-journal-ref", ManualReason: "pipeline:document-truth", IdentifyOnly: true},
	{HunterID: "H61", AlternateID: "H61.alt1", Archetype: "F-INV", Surface: "web", Identity: "none", Trigger: "surface-absent", GateClass: "manual", Purpose: "Manual share-link inventory card when no own share link is in inventory: create a share link in the own test account, add it to inventory, re-run H61; never guess or enumerate a token", Control: "clean-link-shared-object-only", ManualReason: "pipeline:share-link-inventory", IdentifyOnly: true},
	{HunterID: "BC01", AlternateID: "BC01.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "inconclusive", GateClass: "verify-secret", Purpose: "Own-secret validity check via provider safe whoami endpoint when pattern signal inconclusive; hash-only, never data access", Control: "example-key-invalid", ManualReason: "verify-secret:own-secret-only", IdentifyOnly: false},
	{HunterID: "BC01", AlternateID: "BC01.alt2", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Authenticated bundle key-pattern scan when public bundle has no key signal; value hash-only", Control: "publishable-key-not-secret", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC02", AlternateID: "BC02.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Reset-token expiry/reuse parameter behaviour on own account when cross-account simulation inconclusive", Control: "expired-token-rejected", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC02", AlternateID: "BC02.alt2", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Password-reset flow surface inventory without session; token behaviour never tested on stranger accounts", Control: "reset-form-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC03", AlternateID: "BC03.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Login rate-limit header and CAPTCHA trigger inventory without credential attempts when own session unavailable", Control: "normal-login-page-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC04", AlternateID: "BC04.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "API CORS preflight differential with own origin when browser data-read signal inconclusive", Control: "random-origin-rejected", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC05", AlternateID: "BC05.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Style-context canary reflection mapping when DOM execution inconclusive; reflection never claimed as execution", Control: "encoded-canary-inert", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC06", AlternateID: "BC06.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "API export formula-canary cell check on own data when web export surface absent", Control: "plain-cell-export-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC07", AlternateID: "BC07.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Version fingerprint from public headers/assets when inventory match absent; version match never claimed vulnerable", Control: "current-version-baseline", ManualReason: "inventory-only:cve-match", IdentifyOnly: false},
	{HunterID: "BC08", AlternateID: "BC08.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Client route param traversal differential on own object when DOM signal inconclusive", Control: "own-object-route-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC09", AlternateID: "BC09.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Benign arithmetic canary differential per param class when blind OAST inconclusive; shell claim never from differential alone", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC09", AlternateID: "BC09.alt2", Archetype: "F-BLIND", Surface: "api", Identity: "test-a", Trigger: "signal1-only", GateClass: "exploit", Purpose: "Approve-gated command canary confirm after differential signal1; benign canary output only, shell never default", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC10", AlternateID: "BC10.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "blocked:no-approve", GateClass: "detect", Purpose: "CSRF token and SameSite attribute inventory on own forms when write variant not approved; no state change attempted", Control: "token-required-form-baseline", ManualReason: "identify-only:csrf-write-approve-gated", IdentifyOnly: true},
	{HunterID: "BC10", AlternateID: "BC10.alt2", Archetype: "F-DOM", Surface: "dom", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "victim-manual", Purpose: "Victim-browser CSRF simulation with own B profile as victim when token inventory inconclusive; real user browser never", Control: "token-required-form-baseline", ManualReason: "victim-manual:own-profile-only", IdentifyOnly: true},
	{HunterID: "BC11", AlternateID: "BC11.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "blocked:no-approve", GateClass: "manual", Purpose: "Identify-only DNS-rebinding surface note from own callback domain; internal target claim never without scope+approve", Control: "own-callback-resolves-public", ManualReason: "identify-only:dns-rebinding-internal-claim", IdentifyOnly: true},
	{HunterID: "BC12", AlternateID: "BC12.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Named-property canary reflection mapping when DOM clobbering execution inconclusive", Control: "encoded-canary-inert", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC13", AlternateID: "BC13.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "primary-manual", GateClass: "manual", Purpose: "Identify-only rate/resource observation note; load test never designed or run", Control: "rate-limit-response-observed", ManualReason: "identify-only:dos-load-test-banned", IdentifyOnly: true},
	{HunterID: "BC14", AlternateID: "BC14.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "Package-name inventory from public JS/manifests when static inventory absent; registration attempt never", Control: "scoped-package-name-baseline", ManualReason: "identify-only:dependency-confusion-registration-banned", IdentifyOnly: true},
	{HunterID: "BC15", AlternateID: "BC15.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API file-id traversal variant on own files when web path param absent; content proof only from own canary file", Control: "nonexistent-file-error-shape", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC16", AlternateID: "BC16.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "JSON-body encoding variant wrapper for downstream param hunters when query encoding inconclusive", Control: "plain-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC17", AlternateID: "BC17.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "JSON field external-variable variant on own object when query param surface absent", Control: "unknown-field-ignored-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC18", AlternateID: "BC18.alt1", Archetype: "F-FILE", Surface: "file", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "Template/file-include variant via own uploaded canary when path param absent; own canary content only", Control: "nonexistent-template-error-shape", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC19", AlternateID: "BC19.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "GWT RPC endpoint inventory from public assets when static inventory absent; hand-off bundle miner", Control: "no-gwt-asset-baseline", ManualReason: "identify-only:gwt-inventory", IdentifyOnly: true},
	{HunterID: "BC20", AlternateID: "BC20.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "Duplicate JSON key / duplicate header variant on own object when query HPP surface absent", Control: "single-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC21", AlternateID: "BC21.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Bot-management response differential anon vs browser when headless signal inconclusive; note only", Control: "normal-browser-baseline", ManualReason: "inventory-only:headless-surface", IdentifyOnly: false},
	{HunterID: "BC22", AlternateID: "BC22.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "JSON-body hidden-param mining on own endpoints when query param surface absent", Control: "stable-baseline-required", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC23", AlternateID: "BC23.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Serialized-blob presence inventory in own cookies/params when static inventory absent; gadget claim never from presence", Control: "plain-cookie-baseline", ManualReason: "identify-only:deserialization-gadget-claim", IdentifyOnly: true},
	{HunterID: "BC24", AlternateID: "BC24.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Anonymous mgmt-path inventory and 401 baseline when non-admin session unavailable; handler-reach never claimed anon", Control: "anon-401-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC24", AlternateID: "BC24.alt2", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "API mgmt-endpoint authz differential own non-admin vs sibling 403 pattern when web signal inconclusive; Medium only with own-object end-to-end proof", Control: "sibling-403-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC25", AlternateID: "BC25.alt1", Archetype: "F-INV", Surface: "offline", Identity: "none", Trigger: "inconclusive", GateClass: "detect", Purpose: "Offline entropy observation over own-object id samples when live signal inconclusive; predictability claim needs statistical proof, stranger ids never tried", Control: "random-id-sample-baseline", ManualReason: "observation-only:no-stranger-enumeration", IdentifyOnly: false},
	{HunterID: "BC26", AlternateID: "BC26.alt1", Archetype: "F-AUTH-A", Surface: "web", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Authenticated SCM/backup path inventory when anon surface clean; metadata-level proof, no dump", Control: "nonexistent-scm-path-404", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC27", AlternateID: "BC27.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "signal-absent", GateClass: "detect", Purpose: "RMI service port inventory hand-off when static inventory absent; exploitation never auto", Control: "no-rmi-port-baseline", ManualReason: "identify-only:java-rmi-inventory", IdentifyOnly: true},
	{HunterID: "BC28", AlternateID: "BC28.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Boolean differential pair per param class when blind LDAP signal inconclusive; own account search only", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC29", AlternateID: "BC29.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API document-generation canary variant on own document when file export surface absent", Control: "plain-text-document-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC30", AlternateID: "BC30.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API extra-field variant on own-clone profile when web form surface absent; stored field never claimed privileged without read-back", Control: "normal-update-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC30", AlternateID: "BC30.alt2", Archetype: "F-XAB", Surface: "api", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "detect", Purpose: "Cross-account privilege read-back: B verifies A-clone field effect when single-account signal inconclusive; own objects only", Control: "b-own-object-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC31", AlternateID: "BC31.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "Query-param operator-shape variant on own login/object when JSON API surface absent; stranger account never", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC32", AlternateID: "BC32.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "Web error-shape ORM leak check when API surface absent; framework error is Info until data proven", Control: "valid-input-clean-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC33", AlternateID: "BC33.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "Query-param proto-key variant on own session when JSON body surface absent; fresh-request default change is the proof", Control: "fresh-session-default-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC34", AlternateID: "BC34.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Bounded timing differential with median-of-N when blind signal inconclusive; DoS claim never", Control: "benign-input-timing-baseline", ManualReason: "identify-only:redos-dos-claim", IdentifyOnly: true},
	{HunterID: "BC35", AlternateID: "BC35.alt1", Archetype: "F-PROTO", Surface: "protocol", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Proxy header trust differential at protocol level when param signal inconclusive; own requests only", Control: "no-forwarded-header-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC36", AlternateID: "BC36.alt1", Archetype: "F-AUTH-A", Surface: "web", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Own-tenant SAML metadata and ACS inventory when static inventory absent; signature test only own IdP with approve", Control: "metadata-baseline", ManualReason: "identify-only:saml-signature-test", IdentifyOnly: true},
	{HunterID: "BC37", AlternateID: "BC37.alt1", Archetype: "F-FILE", Surface: "file", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "SSI canary via own uploaded template file when param surface absent; own canary expansion only", Control: "plain-file-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC38", AlternateID: "BC38.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Target/rel attribute inventory on own-content links when DOM signal inconclusive", Control: "rel-noopener-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC39", AlternateID: "BC39.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "Query-param type variant on own object when JSON API surface absent", Control: "string-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC40", AlternateID: "BC40.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API multipart canary upload variant own account when web upload absent; canary render proof, webshell never", Control: "txt-canary-serving-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC40", AlternateID: "BC40.alt2", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "blocked:no-approve", GateClass: "detect", Purpose: "Upload surface inventory: accepted types and serving headers from own benign txt when payload upload not approved", Control: "txt-upload-baseline", ManualReason: "identify-only:upload-payload-approve-gated", IdentifyOnly: true},
	{HunterID: "BC41", AlternateID: "BC41.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Host-header variant differential on own-scope hosts when vhost signal inconclusive", Control: "random-vhost-control", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC42", AlternateID: "BC42.alt1", Archetype: "F-PARAM", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Boolean differential pair when blind XPath signal inconclusive; own-object query only", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC43", AlternateID: "BC43.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a+test-b", Trigger: "inconclusive", GateClass: "detect", Purpose: "API status/timing oracle own A/B objects when DOM XS-Leak inconclusive; confirm only when A/B state distinguishable", Control: "b-own-object-oracle-baseline", ManualReason: "identify-only:xs-leak-oracle", IdentifyOnly: true},
	{HunterID: "BC44", AlternateID: "BC44.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API XML transform canary variant on own document when file surface absent", Control: "plain-xml-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC45", AlternateID: "BC45.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API XML entity canary variant when upload surface absent; OAST plus canary expansion, file-read claim only from own canary", Control: "external-entity-disabled-error", ManualReason: "", IdentifyOnly: false},
	{HunterID: "BC46", AlternateID: "BC46.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "Archive upload surface inventory via API when web upload absent; extraction proof only own canary with approve", Control: "plain-archive-baseline", ManualReason: "identify-only:zip-slip-extraction-approve-gated", IdentifyOnly: true},
	{HunterID: "PSW01", AlternateID: "PSW01.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "JSON-field boolean differential pair when query param surface absent; own-object row only", Control: "benign-value-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW01", AlternateID: "PSW01.alt2", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Bounded time differential median-of-N when boolean signal inconclusive; timing noise never verdict alone", Control: "benign-value-timing-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW01", AlternateID: "PSW01.alt3", Archetype: "F-BLIND", Surface: "api", Identity: "test-a", Trigger: "signal1-only", GateClass: "exploit", Purpose: "Approve-gated blind confirm deep lane after hunter signal1, own-object row only, no dump no stacked queries", Control: "boolean-differential-control", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW02", AlternateID: "PSW02.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API file-id encoded traversal variant on own files when web path absent", Control: "nonexistent-file-error-shape", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW03", AlternateID: "PSW03.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "payload", Purpose: "API cart price/qty mutation on own-clone order when web checkout absent; server final state is truth", Control: "normal-checkout-total", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW03", AlternateID: "PSW03.alt2", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Coupon parameter stacking variant on own-clone cart when price-mutation signal inconclusive; server final total decides", Control: "normal-checkout-total", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW04", AlternateID: "PSW04.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "API error-shape verbose leak check when web param surface absent", Control: "valid-input-clean-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW05", AlternateID: "PSW05.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Anonymous access baseline for referer-gated page when A/B sessions unavailable; canary content decides leak", Control: "anon-denied-baseline", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW06", AlternateID: "PSW06.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "signal-absent", GateClass: "detect", Purpose: "Authenticated API docs inventory when anon docs absent; undocumented endpoint proof on own object only", Control: "docs-404-host-baseline", ManualReason: "identify-only:docs-public-by-design", IdentifyOnly: true},
	{HunterID: "PSW07", AlternateID: "PSW07.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "blocked:no-approve", GateClass: "detect", Purpose: "SameSite and CSRF token inventory on own session when cross-origin write variant not approved", Control: "token-required-endpoint-reject", ManualReason: "identify-only:csrf-write-approve-gated", IdentifyOnly: true},
	{HunterID: "PSW08", AlternateID: "PSW08.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "postMessage listener and origin-check inventory from JS when DOM execution inconclusive", Control: "wrong-origin-ignored-baseline", ManualReason: "identify-only:postmessage-sink-proof", IdentifyOnly: true},
	{HunterID: "PSW09", AlternateID: "PSW09.alt1", Archetype: "F-PARAM", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Redirect sink parameter inventory when DOM navigation inconclusive; own canary host only", Control: "encoded-value-no-nav", ManualReason: "identify-only:dom-redirect-nav-proof", IdentifyOnly: true},
	{HunterID: "PSW10", AlternateID: "PSW10.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "payload", Purpose: "Blind SSTI OAST canary variant when arithmetic differential inconclusive; unique-product control still mandatory", Control: "literal-string-unevaluated", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW11", AlternateID: "PSW11.alt1", Archetype: "F-DOM", Surface: "dom", Identity: "anon", Trigger: "inconclusive", GateClass: "detect", Purpose: "Browser anon second-fetch of own canary URL when header cache signal inconclusive; unique runid canary, others never poisoned", Control: "keyed-param-no-cache", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW12", AlternateID: "PSW12.alt1", Archetype: "F-AUTH-A", Surface: "api", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Own-token header acceptance differential when surface inventory inconclusive; forged admin token never, hash-only journal", Control: "invalid-signature-rejected", ManualReason: "identify-only:jwt-header-injection", IdentifyOnly: true},
	{HunterID: "PSW13", AlternateID: "PSW13.alt1", Archetype: "F-API", Surface: "api", Identity: "test-a", Trigger: "surface-absent", GateClass: "detect", Purpose: "REST GET state-change check on own-clone when GraphQL surface absent; read-back decides", Control: "post-only-reject-baseline", ManualReason: "identify-only:graphql-csrf-get", IdentifyOnly: true},
	{HunterID: "PSW14", AlternateID: "PSW14.alt1", Archetype: "F-AUTH-A", Surface: "web", Identity: "test-a", Trigger: "inconclusive", GateClass: "detect", Purpose: "Reset/register message differential own A/B usernames when login signal inconclusive; stranger usernames never enumerated", Control: "same-user-repeat-stable", ManualReason: "", IdentifyOnly: false},
	{HunterID: "PSW15", AlternateID: "PSW15.alt1", Archetype: "F-ANON", Surface: "web", Identity: "anon", Trigger: "blocked:no-session", GateClass: "detect", Purpose: "Redirect URI rejection baseline with unregistered own canary host when own-client session unavailable; code leak never claimed from redirect alone", Control: "unregistered-uri-rejected", ManualReason: "", IdentifyOnly: false},
}

// HunterPrimaryArchetype returns the hunter's one primary
// archetype (first Lane C assignment) or "" for an unknown id.
func HunterPrimaryArchetype(hunterID string) string {
	codes := HunterArchetypeSeeds[hunterID]
	if len(codes) == 0 {
		return ""
	}
	return codes[0]
}

// HunterAlternatesFor returns the hunter's alternates in seed
// (deterministic) order.
func HunterAlternatesFor(hunterID string) []HunterAlternate {
	var out []HunterAlternate
	for _, a := range HunterAlternateSeeds {
		if a.HunterID == hunterID {
			out = append(out, a)
		}
	}
	return out
}

// HunterAlternateCoverage reports honest seeded counts:
// hunters with a primary, hunters with at least one alternate,
// and total alternates. Definitions are not live proof.
func HunterAlternateCoverage() (primaryHunters, alternateHunters, alternates int) {
	seen := map[string]bool{}
	for _, a := range HunterAlternateSeeds {
		seen[a.HunterID] = true
	}
	return len(HunterArchetypeSeeds), len(seen), len(HunterAlternateSeeds)
}

// ValidateHunterAlternates enforces the alternate contract:
// exactly the 122 seeded hunters, each with exactly one primary
// (first assignment) and at least one alternate, single-owner
// alternate ids, distinct purpose per hunter, an alternate
// archetype distinct from every primary assignment unless its
// gate class is itself the distinction (manual review card,
// verify-secret, exploit or victim-manual lane), a mandatory
// benign control, a named reason on every manual / identify-only
// / inventory row, and own-account identity on every
// cross-account or write alternate.
func ValidateHunterAlternates() error {
	if err := ValidateHunterArchetypeSeeds(); err != nil {
		return err
	}
	if len(HunterAlternateSeeds) == 0 {
		return fmt.Errorf("hunter alternates: empty")
	}
	byHunter := map[string][]HunterAlternate{}
	seenID := map[string]bool{}
	for _, a := range HunterAlternateSeeds {
		if _, ok := HunterArchetypeSeeds[a.HunterID]; !ok {
			return fmt.Errorf("hunter alternates: %s owner %q not a seeded hunter", a.AlternateID, a.HunterID)
		}
		if !strings.HasPrefix(a.AlternateID, a.HunterID+".alt") {
			return fmt.Errorf("hunter alternates: %s not single-owner prefixed by %s", a.AlternateID, a.HunterID)
		}
		if seenID[a.AlternateID] {
			return fmt.Errorf("hunter alternates: %s duplicated", a.AlternateID)
		}
		seenID[a.AlternateID] = true
		byHunter[a.HunterID] = append(byHunter[a.HunterID], a)
	}
	if len(byHunter) != len(HunterArchetypeSeeds) {
		return fmt.Errorf("hunter alternates: cover %d hunters, want %d", len(byHunter), len(HunterArchetypeSeeds))
	}
	for hunter, codes := range HunterArchetypeSeeds {
		alts := byHunter[hunter]
		if len(alts) == 0 {
			return fmt.Errorf("hunter alternates: %s has a primary but no alternate", hunter)
		}
		purposes := map[string]bool{}
		for _, a := range alts {
			if _, ok := HunterArchetypes[a.Archetype]; !ok {
				return fmt.Errorf("hunter alternates: %s archetype %q unknown", a.AlternateID, a.Archetype)
			}
			if !hunterGateClasses[a.GateClass] {
				return fmt.Errorf("hunter alternates: %s gate class %q unknown", a.AlternateID, a.GateClass)
			}
			if !hunterAlternateTriggers[a.Trigger] {
				return fmt.Errorf("hunter alternates: %s trigger %q unknown", a.AlternateID, a.Trigger)
			}
			if !hunterIdentities[a.Identity] {
				return fmt.Errorf("hunter alternates: %s identity %q unknown", a.AlternateID, a.Identity)
			}
			if strings.TrimSpace(a.Purpose) == "" || purposes[a.Purpose] {
				return fmt.Errorf("hunter alternates: %s purpose empty or repeated for %s", a.AlternateID, hunter)
			}
			purposes[a.Purpose] = true
			if strings.TrimSpace(a.Control) == "" {
				return fmt.Errorf("hunter alternates: %s has no benign control", a.AlternateID)
			}
			if strings.TrimSpace(a.Surface) == "" {
				return fmt.Errorf("hunter alternates: %s has no surface", a.AlternateID)
			}
			for _, code := range codes {
				if a.Archetype == code {
					switch a.GateClass {
					case HunterGateManual, HunterGateVictimManual, HunterGateVerifySecret, HunterGateExploit:
						// Same archetype, distinct gate lane: the
						// gate class is the distinction.
					default:
						return fmt.Errorf("hunter alternates: %s archetype %s repeats primary assignment without a distinct gate class", a.AlternateID, code)
					}
				}
			}
			if a.GateClass == HunterGateManual || a.GateClass == HunterGateVictimManual || a.IdentifyOnly || a.Archetype == "F-INV" {
				if strings.TrimSpace(a.ManualReason) == "" {
					return fmt.Errorf("hunter alternates: %s manual/identify-only row has no named reason", a.AlternateID)
				}
			}
			if a.GateClass == HunterGateVictimManual && !a.IdentifyOnly {
				return fmt.Errorf("hunter alternates: %s victim-manual row must be identify-only ceiling", a.AlternateID)
			}
			if (a.Archetype == "F-XAB" || a.Archetype == "F-WRITE") && !strings.Contains(a.Identity, "test-a") {
				return fmt.Errorf("hunter alternates: %s %s alternate without own-account identity", a.AlternateID, a.Archetype)
			}
		}
	}
	return nil
}

// hunterGateApprovalKey maps a gate class to the approval key a
// hunt carries. Detect needs no approval; manual and
// victim-manual are never approved into auto-selection.
func hunterGateApprovalKey(gateClass string) (key string, autoSelectable bool) {
	switch gateClass {
	case HunterGateDetect:
		return "", true
	case HunterGatePayload:
		return "payloads", true
	case HunterGateExploit:
		return "exploit", true
	case HunterGateVerifySecret:
		return "verify-secret", true
	default:
		return "", false
	}
}

// HunterAlternateDecision is the journal-ready outcome of
// alternate selection. DecisionReason is the decision_reason
// string: selected rows name hunter, primary, trigger and gate;
// non-selected rows name the first blocking reason. Exactly one
// decision per call, never silent absence.
type HunterAlternateDecision struct {
	HunterID         string
	PrimaryArchetype string
	AlternateID      string // empty when nothing was selected
	Selected         bool
	DecisionReason   string
}

// SelectHunterAlternate deterministically picks the first
// alternate (seed order) whose trigger matches the primary
// outcome and whose gate class is approved. Approvals are by
// approval key (payloads, exploit, verify-secret); classes
// never substitute for each other. Manual and victim-manual
// alternates are never auto-selected: they surface as a named
// manual reason for a task card. A confirmed primary outcome
// selects nothing.
func SelectHunterAlternate(hunterID, primaryOutcome string, approvals map[string]bool) HunterAlternateDecision {
	d := HunterAlternateDecision{HunterID: hunterID, PrimaryArchetype: HunterPrimaryArchetype(hunterID)}
	if d.PrimaryArchetype == "" {
		d.DecisionReason = "skipped:unknown-hunter:" + hunterID
		return d
	}
	if primaryOutcome == "confirmed" {
		d.DecisionReason = fmt.Sprintf("skipped:primary-confirmed:hunter=%s;primary=%s", hunterID, d.PrimaryArchetype)
		return d
	}
	if !hunterAlternateTriggers[primaryOutcome] {
		d.DecisionReason = "skipped:unknown-primary-outcome:" + primaryOutcome
		return d
	}
	alts := HunterAlternatesFor(hunterID)
	sort.SliceStable(alts, func(i, j int) bool { return alts[i].AlternateID < alts[j].AlternateID })
	var blocked []string
	matched := false
	for _, a := range alts {
		if a.Trigger != primaryOutcome {
			continue
		}
		matched = true
		key, auto := hunterGateApprovalKey(a.GateClass)
		if !auto {
			blocked = append(blocked, a.AlternateID+":manual:"+a.ManualReason)
			continue
		}
		if key != "" && !approvals[key] {
			blocked = append(blocked, a.AlternateID+":approve-required:"+a.GateClass)
			continue
		}
		d.AlternateID = a.AlternateID
		d.Selected = true
		d.DecisionReason = fmt.Sprintf("selected-alternate:hunter=%s;primary=%s;alternate=%s;archetype=%s;surface=%s;identity=%s;trigger=%s;gate=%s;control=%s",
			hunterID, d.PrimaryArchetype, a.AlternateID, a.Archetype, a.Surface, a.Identity, a.Trigger, a.GateClass, a.Control)
		return d
	}
	if !matched {
		d.DecisionReason = fmt.Sprintf("skipped:no-alternate-for-trigger:hunter=%s;primary=%s;trigger=%s", hunterID, d.PrimaryArchetype, primaryOutcome)
		return d
	}
	d.DecisionReason = fmt.Sprintf("blocked:alternate-not-selectable:hunter=%s;primary=%s;trigger=%s;reasons=%s",
		hunterID, d.PrimaryArchetype, primaryOutcome, strings.Join(blocked, ","))
	return d
}
