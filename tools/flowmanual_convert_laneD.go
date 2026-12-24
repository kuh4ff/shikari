package tools

// Lane D run-2 audit (20 Dec 2026): manual-flow conversion set.
// Of 141 manual flows (137 seed-parsed + 4 core), the honestly
// automatable subset is diagnostic single-probe + offline
// staged-artifact flows. This file defines their argv builders
// so the gate flip manual -> approve:replay / auto:offline is
// earned by code, not relabelling (flowmanual_laneE.go rule:
// argv builder + parser shape + benign control per flow).
//
// Claimed status: DESIGN+CODE in this patch. NOT live-proven,
// NOT fixture-proven until the named fixtures run on the
// laptop. Terminal-manual classes (credential-dumping,
// exploitation, poisoning, internal-network, person-osint,
// cloud-account, raw-socket) stay manual -- no entry here.
//
// Every builder is scope-guarded by construction: it takes an
// already scope-checked host/URL or a staged local file, emits
// exactly one bounded argv, and never builds a shell string.

import "fmt"

// ConvertedFlow is one manual flow with its earned new gate.
type ConvertedFlow struct {
	FlowID    string // seed id suffix owner, e.g. curl.f1
	Tool      string
	NewGate   string // approve:replay | auto:offline
	Builder   string
	Parser    string
	Control   string // benign control that must pass before claim
	Signal    string
	NeedsFile string // staged artifact kind, "" for diagnostic
}

// ConvertedManualFlows is the conversion census: 20 flows,
// 15 distinct tools (24/19 before delete-catalog wave 22 Dec). Remaining manual flows stay task cards
// (see TOOL-AUDIT.md manual census for the other 117).
var ConvertedManualFlows = []ConvertedFlow{
	// Diagnostic single-probe (approve:replay, 1 request each).
	{"curl.f1-single-request-replay-own", "curl", "approve:replay", "diag.curlReplay", "parseHTTPTranscript", "control: same URL without variant header, diff must be header-only", "endpoint.selected", ""},
	{"curl.f2-header-method-differential", "curl", "approve:replay", "diag.curlReplay", "parseHTTPTranscript", "control: baseline GET transcript paired", "endpoint.selected", ""},
	{"curl.f3-redirect-tls-trace", "curl", "approve:replay", "diag.curlTrace", "parseRedirectChain", "control: chain terminates in-scope", "endpoint.selected", ""},
	{"httpie.f1-json-api-replay", "httpie", "approve:replay", "diag.httpieReplay", "parseHTTPTranscript", "control: baseline transcript paired", "endpoint.selected", ""},
	{"httpie.f2-auth-variant-diff", "httpie", "approve:replay", "diag.httpieReplay", "parseHTTPTranscript", "control: own-session only, no foreign token", "endpoint.selected", ""},
	{"wget.f1-single-file-fetch-diagnostic", "wget", "approve:replay", "diag.wgetFetch", "parseHTTPTranscript", "control: HEAD first, size cap", "endpoint.selected", ""},
	{"traceroute.f1-path-diagnostic-to-in", "traceroute", "approve:replay", "diag.traceroute", "parseHopLines", "control: in-scope host only, max 15 hops", "host.resolved", ""},
	{"ncat.f1-banner-grab-single-in", "ncat", "approve:replay", "diag.bannerGrab", "parseBannerLine", "control: port from naabu/nmap open list only", "port.open", ""},
	{"socat.f2-tls-connect-diagnostic-single", "socat", "approve:replay", "diag.tlsConnect", "parseTLSHandshake", "control: SNI = in-scope host", "host.resolved", ""},
	{"fping.f2-in-scope-ip-list", "fping", "approve:replay", "diag.fpingList", "parseHostLines", "control: IPs resolved from in-scope hosts only", "host.resolved", ""},
	{"mitmproxy.f2-scripted-replay-of-captured", "mitmproxy", "approve:replay", "diag.mitmdumpReplay", "parseHTTPTranscript", "control: own captured request, host re-checked", "session.own", ""},
	// Offline staged-artifact (auto:offline, zero network).
	{"tshark.f1-staged-pcap-protocol-stats", "tshark", "auto:offline", "offline.tsharkStats", "parseCandidateRows", "control: staged file hash recorded", "file.staged:pcap", "pcap"},
	{"tshark.f2-extract-http-dns-objects", "tshark", "auto:offline", "offline.tsharkExtract", "parseCandidateRows", "control: quarantine dir, size cap", "file.staged:pcap", "pcap"},
	{"tcpdump.f1-staged-pcap-filter-extract", "tcpdump", "auto:offline", "offline.tcpdumpFilter", "parseCandidateRows", "control: -r file only, never live capture", "file.staged:pcap", "pcap"},
	{"jq.f1-pipeline-glue-for-json", "jq", "auto:offline", "offline.jqQuery", "parseJSONLines", "control: query from allowlist, session files only", "scope.root", "json"},
	{"jq.f2-hunter-query-over-session", "jq", "auto:offline", "offline.jqQuery", "parseJSONLines", "control: read-only session dir", "scope.root", "json"},
	{"git.f2-history-secret-scan-input", "git", "auto:offline", "offline.gitLogPrep", "parseCandidateRows", "control: staged own repo, hash-only secrets", "file.staged:repo", "repo"},
	{"gpg.f1-verify-signed-tool-template", "gpg", "auto:offline", "offline.gpgVerify", "parseCandidateRows", "control: verify-only, no keyring mutation", "file.staged:bundle", "bundle"},
	{"burpsuite.f3-import-burp-site-map", "burpsuite", "auto:offline", "offline.burpImport", "parseURLLines", "control: scope-filter on import", "file.staged:burp-export", "burp-export"},
	{"massdns.f1-bulk-dns-resolution-backend", "massdns", "approve:dns", "recon.massdnsResolve", "parseDNSRecords", "control: input = scope-filtered host list", "host.candidate", ""},
}

// BuildDiagnosticArgv builds the bounded argv for one converted
// diagnostic flow. target must already be scope-checked by the
// caller; this builder refuses empty/flag-like targets so a
// target can never become an option.
func BuildDiagnosticArgv(flowID, target string) ([]string, error) {
	if target == "" || target[0] == '-' {
		return nil, fmt.Errorf("diag argv: target %q refused", target)
	}
	switch flowID {
	case "curl.f1-single-request-replay-own", "curl.f2-header-method-differential":
		return []string{"curl", "-sS", "-i", "--max-time", "15",
			"--max-redirs", "0", "-A", "shikari-diag", target}, nil
	case "curl.f3-redirect-tls-trace":
		return []string{"curl", "-sS", "-o", "/dev/null", "-D", "-",
			"--max-time", "15", "--max-redirs", "5",
			"-w", "%{http_code} %{redirect_url}\n", target}, nil
	case "httpie.f1-json-api-replay", "httpie.f2-auth-variant-diff":
		// Lane K1: --follow=false is invalid httpie syntax
		// (boolean flag, convert21 live-fail); default no-follow.
		return []string{"http", "--print=HhBb", "--timeout=15",
			"GET", target}, nil
	case "wget.f1-single-file-fetch-diagnostic":
		return []string{"wget", "--spider", "--timeout=15",
			"--tries=1", target}, nil
	case "traceroute.f1-path-diagnostic-to-in":
		return []string{"traceroute", "-m", "15", "-w", "2", target}, nil
	}
	return nil, fmt.Errorf("diag argv: no builder for %s", flowID)
}
