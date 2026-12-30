package external

// Lane N4 runners for the 14 naye tools (21 Dec 2026).
// Auto wave: graphw00f, corsy, graphql-cop (light), paramspider,
// wafw00f, retire, xnlinkfinder, titus (scan only).
// Approve wave: schemathesis, clairvoyance, jwt_tool (live),
// crlfuzz, xsstrike -- payloadMode gate, named blocked otherwise.
// Smuggler: twin proof bina real target kabhi nahi; hunt runner
// hamesha blocked:twin-proof-pending deta hai jab tak twin
// fixture proof file na ho. Titus --validate kabhi yahan nahi.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

type LaneN4Stats struct {
	Tool       string   `json:"tool"`
	Targets    []string `json:"targets,omitempty"`
	Records    int      `json:"records"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
	Parse      string   `json:"parse,omitempty"`
}

var laneN4ApproveTools = map[string]bool{
	"schemathesis": true, "clairvoyance": true, "crlfuzz": true,
	"xsstrike": true, "jwt_tool": true, "smuggler": true,
}

// LaneN4ToolNames is the hunt wiring order: auto pehle, approve
// baad me, smuggler sabse aakhir.
var LaneN4ToolNames = []string{
	"graphw00f", "corsy", "graphql-cop", "paramspider", "wafw00f",
	"retire", "xnlinkfinder", "titus",
	"schemathesis", "clairvoyance", "jwt_tool", "crlfuzz", "xsstrike",
	"smuggler",
}

func laneN4Skip(tool, reason string, stats *LaneN4Stats) ([]core.Candidate, LaneN4Stats, []string) {
	stats.Skipped = true
	stats.Reason = reason
	journalRunnerSkip(tool, reason)
	return nil, *stats, []string{reason}
}

// graphqlEndpoints mines GraphQL endpoints from inventory
// protocol/path evidence. NEXT129 differential: it used to
// filter param-URLs only, and the twin /graphql row carries
// no Params, so graphw00f journalled blocked:no-surface
// while the endpoint sat in the inventory (NEXT123 hunt).
// In-scope only, deduped, inventory order (deep endpoint
// before its strict negative control in twin setup).
func graphqlEndpoints(inv discovery.Inventory, scope *core.Scope) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		isGQL := ep.Protocol == "graphql" ||
			strings.Contains(strings.ToLower(ep.Path), "graphql")
		if !isGQL {
			continue
		}
		if scope != nil {
			host := ep.Subdomain
			if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
			if !scope.HostAllowed(host) {
				continue
			}
		}
		seen[ep.URL] = true
		out = append(out, ep.URL)
	}
	return out
}

func stagedJSFiles(outDir string) []string {
	var out []string
	_ = filepath.Walk(outDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(strings.ToLower(p), ".js") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// RunLaneN4Tool runs one naye tool with its gate + surface rules.
// Missing binary / no surface / no approval are named skips,
// never silent and never a clean result.
func RunLaneN4Tool(tool string, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, LaneN4Stats, []string) {
	stats := LaneN4Stats{Tool: tool}
	if tool == "smuggler" {
		// Content-verified twin proof (P0 2026-12-22): mere
		// existence of the file proves nothing. The proof must
		// be valid JSON naming the twin desync result and the
		// program-rule check, with a sha256 of the twin
		// evidence, before smuggler may touch a real target.
		if err := verifySmugglerTwinProof(filepath.Join(outDir, "smuggler-twin-proof.json")); err != nil {
			return laneN4Skip(tool, "smuggler: blocked:twin-proof-pending - "+err.Error()+" - twin desync proof + program-rule check bina real target kabhi nahi", &stats)
		}
	}
	if laneN4ApproveTools[tool] && !approved {
		return laneN4Skip(tool, tool+": payload-gated - needs --approve payloads", &stats)
	}
	bin, hint := resolveNative(toolBinary(tool))
	if bin == "" {
		return laneN4Skip(tool, tool+": binary not found - "+hint, &stats)
	}
	roots := scopeRoots(inv, scope)
	var argv []string
	var extraArgv [][]string // NEXT129: per-endpoint runs (deep+strict)
	var extraTargets []string
	var extraOutFiles []string // NEXT137: per-run output file (corsy)
	var target string
	outFile := filepath.Join(outDir, tool+"-output.txt")
	switch tool {
	case "graphw00f", "graphql-cop", "clairvoyance":
		eps := graphqlEndpoints(inv, scope)
		if len(eps) == 0 {
			return laneN4Skip(tool, tool+": blocked:no-surface - no GraphQL endpoint in inventory", &stats)
		}
		target = eps[0]
		if tool == "graphw00f" || tool == "graphql-cop" {
			// Per-endpoint tailored: every mined endpoint is
			// measured (cap 4, named in summary targets), so
			// a hardened strict endpoint is a counted
			// negative beside the deep one, not invisible.
			mkArgv := func(ep string) []string {
				if tool == "graphw00f" {
					return []string{bin, "-d", "-t", ep}
				}
				return []string{bin, "-t", ep, "-o", "json"} // graphql-cop has no --format; -o/--output (lab --help 24 Dec 2026)
			}
			argv = mkArgv(target)
			for _, ep := range eps[1:] {
				if len(extraArgv) >= 3 {
					break
				}
				extraArgv = append(extraArgv, mkArgv(ep))
				extraTargets = append(extraTargets, ep)
			}
		} else {
			// clairvoyance: first endpoint only (wordlist
			// schema reconstruction is the expensive arm),
			// concurrency pinned 1 per pipelines contract.
			argv = []string{bin, target, "-o", outFile, "--concurrent-requests", "1"}
		}
	case "corsy":
		if len(roots) == 0 {
			return laneN4Skip(tool, tool+": no in-scope roots in the inventory", &stats)
		}
		// NEXT137 per-root tailored: roots[0] sorted pehla
		// root tha (twin me WordPress 18081), asal API surface
		// wala root kabhi measure hi nahi hua. Har root cap 4,
		// har run ki apni output file, negative counted.
		target = roots[0]
		argv = []string{bin, "-u", target, "-o", outFile}
		for i, root := range roots[1:] {
			if len(extraArgv) >= 3 {
				break
			}
			xout := filepath.Join(outDir, fmt.Sprintf("%s-output-%d.txt", tool, i+1))
			extraArgv = append(extraArgv, []string{bin, "-u", root, "-o", xout})
			extraTargets = append(extraTargets, root)
			extraOutFiles = append(extraOutFiles, xout)
		}
	case "wafw00f":
		if len(roots) == 0 {
			return laneN4Skip(tool, tool+": no in-scope roots in the inventory", &stats)
		}
		target = roots[0]
		argv = []string{bin, target, "-f", "json", "-o", "-"}
	case "paramspider":
		if scope == nil || scope.Target == "" {
			return laneN4Skip(tool, tool+": blocked:no-surface - no target domain", &stats)
		}
		target = scope.Target
		argv = []string{bin, "-d", target, "-s"} // laneN6: pinned paramspider has no --output; -s streams URLs to stdout
	case "retire", "xnlinkfinder", "titus":
		js := stagedJSFiles(outDir)
		if len(js) == 0 {
			return laneN4Skip(tool, tool+": blocked:no-surface - no staged JS files in run dir", &stats)
		}
		target = outDir
		if tool == "retire" {
			argv = []string{bin, "--path", outDir, "--outputformat", "json", "--outputpath", outFile, "--exitwith", "0"}
		} else if tool == "xnlinkfinder" {
			argv = []string{bin, "-i", outDir, "-o", outFile, "-ow"}
		} else {
			argv = []string{bin, "scan", outDir, "--format", "json"}
		}
	case "schemathesis":
		schema := ""
		for _, cand := range []string{"openapi.json", "openapi.yaml", "swagger.json", "schema.graphql"} {
			p := filepath.Join(outDir, cand)
			if _, err := os.Stat(p); err == nil {
				schema = p
				break
			}
		}
		if schema == "" || len(roots) == 0 {
			return laneN4Skip(tool, tool+": blocked:no-surface - no OpenAPI/GraphQL schema staged", &stats)
		}
		target = roots[0]
		argv = []string{bin, "run", schema, "--url", target, "--checks", "not_a_server_error,ignored_auth",
			"--rate-limit", "5/s", "--max-examples", "50", "--workers", "1", "--seed", "42",
			"--exclude-method", "DELETE", "--report", "json", "--report-dir", filepath.Join(outDir, "schemathesis"),
			"--output-sanitize", "true"}
	case "jwt_tool":
		tokenFile := filepath.Join(outDir, "own-jwt.txt")
		if _, err := os.Stat(tokenFile); err != nil {
			return laneN4Skip(tool, tool+": blocked:no-surface - no own test JWT staged (own-jwt.txt)", &stats)
		}
		target = tokenFile
		argv = []string{bin, tokenFile}
	case "crlfuzz", "xsstrike":
		urls := scopeParamURLs(inv, scope, 20)
		if len(urls) == 0 {
			return laneN4Skip(tool, tool+": blocked:no-surface - no param URLs in inventory", &stats)
		}
		target = urls[0]
		if tool == "crlfuzz" {
			list := filepath.Join(outDir, "crlfuzz-urls.txt")
			_ = os.WriteFile(list, []byte(strings.Join(urls, "\n")+"\n"), 0o644)
			argv = []string{bin, "-l", list, "-o", outFile, "-c", "2"}
		} else {
			argv = []string{bin, "-u", target, "--skip", "--skip-dom"}
		}
	case "smuggler":
		if len(roots) == 0 {
			return laneN4Skip(tool, tool+": no in-scope roots in the inventory", &stats)
		}
		target = roots[0]
		argv = []string{bin, "-u", target, "-x", "--no-color"}
	default:
		return laneN4Skip(tool, tool+": unknown laneN4 tool", &stats)
	}
	stats.Targets = append([]string{target}, extraTargets...)
	out, _, timedOut, err := runReconWithStrategy("", 10*time.Minute, -1, strat, argv...)
	// next2 failed-1 root-cause: xsstrike crashes with
	// "Unable to connect" + ValueError when its first probe
	// gets no status (0.148 muse.ai, exit 1 in <1s while
	// every other tool reached the target). One retry for
	// the transient; a second connect failure is degraded
	// named, never a bare failed and never a clean scan.
	if tool == "xsstrike" && err != nil && strings.Contains(string(out), "Unable to connect") {
		out, _, timedOut, err = runReconWithStrategy("", 10*time.Minute, -1, strat, argv...)
		if err != nil && strings.Contains(string(out), "Unable to connect") {
			return laneN4Skip(tool, tool+": degraded: could not connect to target after retry (tool-side connect failure, not a clean scan)", &stats)
		}
	}
	raw := string(out)
	if data, rerr := os.ReadFile(outFile); rerr == nil && len(data) > 0 {
		raw += "\n" + string(data)
	}
	if timedOut {
		return laneN4Skip(tool, tool+": timed out on "+target, &stats)
	}
	if err != nil && strings.TrimSpace(raw) == "" {
		return laneN4Skip(tool, fmt.Sprintf("%s: %s failed on %s: %v", tool, bin, target, err), &stats)
	}
	// NEXT123: ".laneN4" uppercase suffix failed flowShapeGap
	// id validation, so every laneN4 runner parse was
	// shape-invalid records 0 (wafw00f live proof). Lowercase.
	flow := tools.ToolFlow{ID: tool + ".lanen4", Parser: "parseLaneN4", Gate: "auto"}
	if laneN4ApproveTools[tool] {
		flow.Gate = "approve:payloads"
	}
	res := tools.ParseFlowOutput(tool, flow, raw)
	// NEXT129 per-endpoint runs: parse each endpoint's own
	// output (two graphql-cop JSON documents concatenated
	// would parse as neither) and merge records; a failed
	// extra endpoint is named, never silently dropped.
	var extraNotes []string
	for i, xargv := range extraArgv {
		xout, _, xTimedOut, xerr := runReconWithStrategy("", 10*time.Minute, -1, strat, xargv...)
		xraw := string(xout)
		if i < len(extraOutFiles) {
			if data, rerr := os.ReadFile(extraOutFiles[i]); rerr == nil && len(data) > 0 {
				xraw += "\n" + string(data)
			}
		}
		if xTimedOut || (xerr != nil && strings.TrimSpace(xraw) == "") {
			extraNotes = append(extraNotes, fmt.Sprintf("%s: extra endpoint %s degraded (timeout=%v err=%v), negative not counted", tool, extraTargets[i], xTimedOut, xerr))
			continue
		}
		xres := tools.ParseFlowOutput(tool, flow, xraw)
		res.Records = append(res.Records, xres.Records...)
	}
	stats.Parse = res.Status
	stats.Records = len(res.Records)
	var cands []core.Candidate
	n := 0
	for _, r := range res.Records {
		if !strings.HasPrefix(r.Kind, "candidate:") {
			continue
		}
		n++
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-N4-%s-%03d", strings.ToUpper(tool), n),
			Module:     "tools_" + tool,
			Title:      tool + ": " + r.Value,
			URL:        target,
			Severity:   "Low",
			Confidence: "Low",
			Proof:      fmt.Sprintf("%s sha256:%s record %s | benign twin control pending, impact unproven", tool, proofHash(r.Value), r.Kind),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{"tool": tool, "targets": stats.Targets, "records": stats.Records,
		"candidates": stats.Candidates, "parse": stats.Parse, "skipped": false}
	if werr := writeReconSummary(outDir, tool+".json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("%s: could not write %s.json: %v", tool, tool, werr)}
	}
	if res.Status == tools.FlowParseDegradedEmpty && len(res.Records) == 0 {
		stats.Reason = tool + ": degraded-empty output, not a clean result"
		return cands, stats, append([]string{stats.Reason}, extraNotes...)
	}
	if len(res.Records) > 0 && res.Status == tools.FlowParseDegradedEmpty {
		stats.Parse = "parsed"
	}
	return cands, stats, extraNotes
}

func toolBinary(tool string) string {
	if tool == "xnlinkfinder" {
		return "xnLinkFinder"
	}
	return tool
}

// verifySmugglerTwinProof validates smuggler-twin-proof.json
// content: {"twin_desync":"confirmed","program_rule":"checked",
// "evidence_sha256":"<64 hex>"}. Anything else is not a proof.
func verifySmugglerTwinProof(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("twin proof file missing")
	}
	var proof struct {
		TwinDesync     string `json:"twin_desync"`
		ProgramRule    string `json:"program_rule"`
		EvidenceSHA256 string `json:"evidence_sha256"`
	}
	if err := json.Unmarshal(data, &proof); err != nil {
		return fmt.Errorf("twin proof is not valid JSON")
	}
	if proof.TwinDesync != "confirmed" {
		return fmt.Errorf("twin proof twin_desync != confirmed")
	}
	if proof.ProgramRule != "checked" {
		return fmt.Errorf("twin proof program_rule != checked")
	}
	if len(proof.EvidenceSHA256) != 64 {
		return fmt.Errorf("twin proof evidence_sha256 missing/not 64 hex")
	}
	for _, c := range proof.EvidenceSHA256 {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return fmt.Errorf("twin proof evidence_sha256 not hex")
		}
	}
	return nil
}
