package tools

// Lane E2 (20 Dec 2026): manual-flow conversion, deep per-flow audit
// of all 141 manual flows (137 seed + 4 core; 103 distinct tools).
// 34 flows converted with argv builder + parser + fixture + benign
// control (registry/fixtures generated from classifications.json);
// 107 stay manual task cards. Claimed status: FIXTURE-PROVEN in VM,
// NOT live-proven. Gate flip per flow only after laptop go test +
// live benign control on own/in-scope/staged input passes; until
// then the seed gate stays manual. Terminal classes (credential,
// exploitation, poisoning, internal, person-osint, cloud-account,
// raw-socket) have no entry here and no approve class unlocks them.
//
// Builders never build shell strings and refuse flag-like targets,
// so a target can never become an option. Scope checking the target
// remains the caller's duty; this layer enforces bounded shape.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// LaneE2Flow is one converted manual flow with its earned new gate.
type LaneE2Flow struct {
	FlowID       string
	Tool         string
	NewGate      string // approve:replay | approve:dns | approve:offline | auto:offline
	Parser       string
	Signal       string
	ControlNote  string
	ArgvTemplate []string // {target} {port} {file} {out} {extra}
}

// LaneE2Manual is one flow that stays a manual task card.
type LaneE2Manual struct {
	FlowID     string
	Tool       string
	Class      string
	SeedReason string
}

// LaneE2Input carries the already scope-checked / staged values a
// builder may substitute. Extra is a per-flow validated token
// (query-id, fingerprint, wordlist path, resolver path, kernel,
// marker file, core path), never free text.
type LaneE2Input struct {
	Target string // scope-checked host/URL/BSSID
	Port   int
	File   string // staged artefact path
	Out    string // quarantine output path
	Extra  string
}

// LaneE2Record is one parsed record. Kind is context or candidate;
// only candidate records may feed findings, and a benign control
// must yield zero candidates.
type LaneE2Record struct {
	Kind   string
	Value  string
	Fields map[string]string
}

// LaneE2ParseResult mirrors the flowparser status vocabulary.
type LaneE2ParseResult struct {
	Records []LaneE2Record
	Status  string // parsed | no-records | degraded-empty
}

func laneE2Flow(flowID string) (LaneE2Flow, bool) {
	for _, f := range LaneE2ConvertedFlows {
		if f.FlowID == flowID {
			return f, true
		}
	}
	return LaneE2Flow{}, false
}

var (
	laneE2FingerprintRe = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)
	laneE2SecretRe      = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]`)
)

// laneE2JQQueries is the jq allowlist: query-id -> expression.
// Arbitrary jq programs are refused; session files only.
var laneE2JQQueries = map[string]string{
	"hosts":   ".host // empty",
	"urls":    ".url // empty",
	"params":  ".params[]? // empty",
	"status":  ".status // empty",
	"records": ".",
}

// BuildLaneE2Argv builds the bounded argv for one converted flow.
// Missing/flag-like inputs are named errors, never silent defaults.
func BuildLaneE2Argv(flowID string, in LaneE2Input) ([]string, error) {
	f, ok := laneE2Flow(flowID)
	if !ok {
		return nil, fmt.Errorf("laneE2 argv: %s is not a converted flow (manual task card)", flowID)
	}
	extra := in.Extra
	switch flowID {
	case "jq.f1-pipeline-glue-for-json", "jq.f2-hunter-query-over-session":
		q, ok := laneE2JQQueries[in.Extra]
		if !ok {
			return nil, fmt.Errorf("laneE2 argv: jq query-id %q not in allowlist", in.Extra)
		}
		extra = q
	case "gpg.f2-encrypt-evidence-bundle-for":
		if !laneE2FingerprintRe.MatchString(in.Extra) {
			return nil, fmt.Errorf("laneE2 argv: recipient fingerprint must be 40 hex")
		}
	case "git.f1-clone-staged-own-repo":
		if strings.Contains(in.File, "://") || strings.Contains(in.File, "@") {
			return nil, fmt.Errorf("laneE2 argv: git clone source must be a local staged path, not a URL")
		}
	}
	subs := map[string]string{
		"{target}": in.Target,
		"{port}":   strconv.Itoa(in.Port),
		"{file}":   in.File,
		"{out}":    in.Out,
		"{extra}":  extra,
	}
	argv := make([]string, 0, len(f.ArgvTemplate))
	for _, a := range f.ArgvTemplate {
		for ph, val := range subs {
			if strings.Contains(a, ph) {
				if val == "" || val == "0" && ph == "{port}" {
					return nil, fmt.Errorf("laneE2 argv: %s needs %s input", flowID, ph)
				}
				if strings.HasPrefix(val, "-") {
					return nil, fmt.Errorf("laneE2 argv: %s input %q refused (flag-like)", flowID, val)
				}
				a = strings.ReplaceAll(a, ph, val)
			}
		}
		// Lane H2: curl.f3 template carries /dev/null, which
		// does not exist on Windows -- the flow could never
		// execute there. NUL is the Windows null device.
		if a == "/dev/null" && runtime.GOOS == "windows" {
			a = "NUL"
		}
		argv = append(argv, a)
	}
	return argv, nil
}

func laneE2Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "hash:" + hex.EncodeToString(h[:])[:12]
}

func laneE2Lines(raw string) []string {
	var out []string
	for _, l := range strings.Split(raw, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func laneE2Rec(kind, value string) LaneE2Record {
	if laneE2SecretRe.MatchString(value) {
		value = laneE2Hash(value)
	}
	return LaneE2Record{Kind: kind, Value: value, Fields: map[string]string{}}
}

var (
	laneE2HTTPStatusRe = regexp.MustCompile(`^HTTP/[0-9.]+ ([0-9]{3})`)
	laneE2DNSRe        = regexp.MustCompile(`(?i)^(\S+)\.?\s+\d+\s+IN\s+(A|AAAA|CNAME|MX|NS|TXT|SOA|SRV|PTR)\s+(\S+)`)
	laneE2HopRe        = regexp.MustCompile(`^\s*\d+\s+(\S+)`)
)

// ParseLaneE2 parses one converted flow's output. Empty input is
// degraded-empty, never a clean result. Secret-bearing values are
// hash-only. Candidate records are emitted only by the named rules
// (dnswalk dangling CNAME, LES CVE row, aircrack key-found,
// steghide extracted); everything else is context.
func ParseLaneE2(flowID, raw string) LaneE2ParseResult {
	f, ok := laneE2Flow(flowID)
	if !ok {
		return LaneE2ParseResult{Status: "no-records"}
	}
	if strings.TrimSpace(raw) == "" {
		return LaneE2ParseResult{Status: "degraded-empty"}
	}
	var recs []LaneE2Record
	lines := laneE2Lines(raw)
	switch f.Parser {
	case "httpTranscript":
		for _, l := range lines {
			if m := laneE2HTTPStatusRe.FindStringSubmatch(l); m != nil {
				recs = append(recs, laneE2Rec("context", "http-status:"+m[1]))
				break
			}
		}
	case "redirectChain":
		for _, l := range lines {
			if m := laneE2HTTPStatusRe.FindStringSubmatch(l); m != nil {
				recs = append(recs, laneE2Rec("context", "http-status:"+m[1]))
			}
			if strings.HasPrefix(strings.ToLower(l), "location:") {
				recs = append(recs, laneE2Rec("context", strings.TrimSpace(l[len("location:"):])))
			}
		}
	case "hopLines":
		for _, l := range lines {
			if m := laneE2HopRe.FindStringSubmatch(l); m != nil {
				recs = append(recs, laneE2Rec("context", m[1]))
			}
		}
	case "bannerLine":
		recs = append(recs, laneE2Rec("context", lines[0]))
	case "tlsHandshake":
		for _, l := range lines {
			if strings.HasPrefix(l, "subject=") || strings.HasPrefix(l, "Verify return code:") {
				recs = append(recs, laneE2Rec("context", l))
			}
		}
	case "hostLines", "urlLines":
		for _, l := range lines {
			recs = append(recs, laneE2Rec("context", l))
		}
	case "dnsRecords":
		for _, l := range lines {
			m := laneE2DNSRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			kind := "context"
			r := laneE2Rec(kind, m[1]+" "+strings.ToUpper(m[2])+" "+m[3])
			r.Fields["type"] = strings.ToUpper(m[2])
			recs = append(recs, r)
		}
	case "jsonLines":
		for _, l := range lines {
			if l == "null" {
				continue
			}
			recs = append(recs, laneE2Rec("context", l))
		}
	case "statusLines":
		for _, l := range lines {
			if strings.Contains(l, "[GNUPG:]") {
				recs = append(recs, laneE2Rec("context", l))
			}
		}
	case "hashOnlyFound":
		for _, l := range lines {
			switch {
			case strings.Contains(l, "KEY FOUND"):
				// Recovered key value is hashed, never recorded.
				r := laneE2Rec("candidate", "key-found:"+laneE2Hash(l))
				recs = append(recs, r)
			case strings.Contains(l, "wrote extracted data"):
				recs = append(recs, laneE2Rec("candidate", "extracted:"+laneE2Hash(l)))
			case strings.Contains(l, "done"):
				recs = append(recs, laneE2Rec("context", "done"))
			}
		}
	default: // candidateRows
		for _, l := range lines {
			if strings.HasPrefix(l, "0 packets") || strings.HasPrefix(l, "fatal:") ||
				l == "No stack." || strings.HasPrefix(l, "No exploits") {
				continue
			}
			kind := "context"
			if strings.Contains(l, "CVE-") {
				kind = "candidate"
			}
			recs = append(recs, laneE2Rec(kind, l))
		}
	}
	if len(recs) == 0 {
		return LaneE2ParseResult{Status: "no-records"}
	}
	return LaneE2ParseResult{Records: recs, Status: "parsed"}
}

// LaneE2CandidateCount counts candidate records (benign control = 0).
func LaneE2CandidateCount(r LaneE2ParseResult) int {
	n := 0
	for _, rec := range r.Records {
		if rec.Kind == "candidate" {
			n++
		}
	}
	return n
}
