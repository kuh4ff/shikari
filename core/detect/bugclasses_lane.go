package detect

import "strings"

// bugclasses_lane.go — dedicated registry rows for bug classes
// that previously collapsed into hunter-probe/injection-other
// (lane: xss-deep, 2026-12-25, from the sab-bug-classes audit).
// Generic differential+reprobe language cannot name the class-
// specific proof a triager needs: CORS needs a credentialed
// read, CSRF a state change read back, JWT an accepted-token
// sentinel, cmd-injection an approve-gated timing/OAST pair.
// Each row names signal-1, an independent signal-2, and the
// benign control that must NOT fire — same contract as
// registry.go. Rows append via init so this lane touches no
// shared file; merge step: add the DeepClassForModule keywords
// into ClassForModule's keyword table (order: before the
// generic "-injection" entries).

func init() {
	registry = append(registry,
		HunterClass{"cors", SignalDifferential, SignalProtectedAction, "second unrelated origin must not be reflected; reflected origin without credentials is not a credentialed read", true, true, ""},
		HunterClass{"csrf", SignalProtectedAction, SignalSecondAccountReRead, "same request with valid token / same-site context must be the only one that changes state; state read-back on own account required", true, true, ""},
		HunterClass{"jwt", SignalProtectedAction, SignalIdentitySentinel, "original token and garbage-signature token must not reach the sentinel identity", true, true, ""},
		HunterClass{"race-condition", SignalDifferential, SignalProtectedAction, "sequential same requests must not over-issue; pre/post state counts must prove the excess", true, true, "approve-gated stateful burst on own account only"},
		HunterClass{"command-injection", SignalTiming, SignalOASTCallback, "benign value and no-separator value must show no timing differential and no callback", true, true, "approve-gated exploit class: timing/OAST marker only, never command output exfiltration"},
		HunterClass{"lfi-traversal", SignalContentMarker, SignalLiveReprobe, "in-scope public file (robots.txt) alone is not impact; sensitive-file shape marker must differ from baseline", true, true, ""},
		HunterClass{"ssti", SignalDifferential, SignalErrorOracle, "plain arithmetic text and wrong-delimiter probe must not evaluate; unique math pair must", true, true, ""},
		HunterClass{"crlf", SignalContentMarker, SignalLiveReprobe, "unique injected header must be absent on benign-value control response", true, true, ""},
		HunterClass{"prototype-pollution", SignalContentMarker, SignalDifferential, "fresh object property must be absent before the merge probe and present only after, own session", true, true, ""},
		HunterClass{"subdomain-takeover", SignalShapeAnomaly, SignalContentMarker, "dangling CNAME alone is a candidate; provider claimable-error fingerprint must match and live host must not serve real content", true, true, "claiming the resource is out of scope: fingerprint only"},
		HunterClass{"deserialization", SignalContentMarker, SignalOASTCallback, "benign serialized value must not trigger the canary; gadget chains are never sent", true, true, "approve-gated: benign canary property/OAST marker only"},
		HunterClass{"request-smuggling", SignalDifferential, SignalSecondRequester, "normal request pair must not desync; own second requester only, never another user's response", true, true, "twin-proof + approve-gated: native probe blocked until lab twin proof exists"},
		HunterClass{"dom-xss", SignalReflection, SignalExecutableContext, "static source/sink co-presence is a lead; tainted value must reach the sink live in a browser, static-content pairs never count", true, true, ""},
	)
}

// DeepClassForModule maps module slugs onto the deep rows.
// Returns "" when no deep row applies (caller falls back to
// ClassForModule). Order matters: specific before generic.
func DeepClassForModule(module string) string {
	m := strings.ToLower(strings.TrimSpace(module))
	for _, kw := range []struct{ sub, class string }{
		{"dom-xss", "dom-xss"}, {"dom_xss", "dom-xss"},
		{"cors", "cors"}, {"csrf", "csrf"},
		{"jwt", "jwt"},
		{"race", "race-condition"},
		{"command-injection", "command-injection"}, {"command_injection", "command-injection"}, {"cmdi", "command-injection"},
		{"traversal", "lfi-traversal"}, {"lfi", "lfi-traversal"}, {"file-inclusion", "lfi-traversal"},
		{"ssti", "ssti"}, {"crlf", "crlf"},
		{"prototype-pollution", "prototype-pollution"}, {"proto-pollution", "prototype-pollution"},
		{"takeover", "subdomain-takeover"},
		{"deserialization", "deserialization"},
		{"smuggling", "request-smuggling"}, {"desync", "request-smuggling"},
	} {
		if strings.Contains(m, kw.sub) {
			return kw.class
		}
	}
	return ""
}
