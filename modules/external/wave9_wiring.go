package external

// Wave9 Phase 1 wiring: formerly dead-end tool outputs become
// candidates / routed inventory / nuclei targets.

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/detect"
	"shikari/discovery"
	"shikari/tools"
)

// NucleiTargets: roots PLUS discovered endpoints (wave9 — nuclei
// was roots-only, discovered surface never templated). Endpoints
// are non-static, deduped, capped; roots first.
// NucleiTargetsScoped is NucleiTargets scope-filtered (batch10:
// inventory can hold out-of-scope rows; nuclei must never scan
// them). nil scope = unfiltered (legacy wrappers/tests only).
func NucleiTargetsScoped(inv discovery.Inventory, s *core.Scope) []string {
	all := NucleiTargets(inv)
	if s == nil {
		return all
	}
	var out []string
	for _, u := range all {
		if pu, err := url.Parse(u); err == nil && s.HostAllowed(pu.Hostname()) {
			out = append(out, u)
		}
	}
	return out
}

func NucleiTargets(inv discovery.Inventory) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range inventoryRoots(inv) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	// next20261222: 200 alphabetical endpoint targets priced
	// the nuclei shard down to ~4 templates (budget/targets).
	// laneB 20261222: even 30 targets collapsed coverage -
	// 0.149 live shard was 24 templates because budget
	// 5/s x 300s x 0.75 / 30 targets = 37 cost (est_req
	// 35x30=1050, 0 findings), vs 0.148 single-root shard
	// 727 templates for the same ~1100 requests. Templates
	// are root-oriented ({{BaseURL}}/path); re-running each
	// against 29 deep endpoints multiplies cost without
	// multiplying template coverage. Roots (distinct hosts)
	// always kept; scored endpoints (api/param/auth first)
	// only fill up to maxNucleiTargets total.
	type scored struct {
		u     string
		score int
	}
	var eps []scored
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || ep.URL == "" {
			continue
		}
		if u, err := url.Parse(ep.URL); err != nil || u.Host == "" || u.Path == "/" || u.Path == "" {
			continue
		}
		if !seen[ep.URL] {
			seen[ep.URL] = true
			score := 0
			if ep.Kind == "api" || strings.Contains(strings.ToLower(ep.Path), "/api/") {
				score += 2
			}
			if len(ep.Params) > 0 {
				score += 2
			}
			if ep.Auth {
				score++
			}
			eps = append(eps, scored{ep.URL, score})
		}
	}
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].score != eps[j].score {
			return eps[i].score > eps[j].score
		}
		return eps[i].u < eps[j].u
	})
	const maxNucleiTargets = 6
	for _, e := range eps {
		if len(out) >= maxNucleiTargets {
			break
		}
		out = append(out, e.u)
	}
	return out
}

// LoadGraveyardCandidates reads discovery/<tool>.json from a run
// dir and converts it to candidates (s3scanner public bucket,
// tlsx cert issue). Missing file = error skip line, like subjack.
func LoadGraveyardCandidates(runDir, tool string, s *core.Scope, start int) ([]core.Candidate, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", tool+".json"))
	if err != nil {
		return nil, fmt.Errorf("%s: no discovery/%s.json (%w) — run `shikari discover` first", tool, tool, err)
	}
	r := discovery.ParseGraveyardSummary(tool, data, s)
	out := r.Candidates
	for i := range out {
		out[i].ID = fmt.Sprintf("EV-W9-%s-%03d", strings.ToUpper(tool), start+i+1)
	}
	return out, nil
}

// DalfoxCrossConfirmed: a dalfox candidate confirms only with
// corroboration — dalfox "verified" (headless) proof, or an
// h16_payload scenario candidate on the same host+path+param
// (DOM/executable-context proof). Reflection alone still rejects.
func DalfoxCrossConfirmed(cd core.Candidate, all []core.Candidate) bool {
	if strings.Contains(cd.Proof, "dalfox verified") {
		return true
	}
	param := ""
	for _, tok := range strings.Fields(cd.Proof) {
		if strings.HasPrefix(tok, "param=") {
			param = strings.TrimPrefix(tok, "param=")
		}
	}
	du, err := url.Parse(cd.URL)
	if err != nil {
		return false
	}
	for _, other := range all {
		if other.Module != "h16_payload" || !strings.Contains(other.Proof, "scenario=") {
			continue
		}
		ou, err := url.Parse(other.URL)
		if err != nil || ou.Host != du.Host || ou.Path != du.Path {
			continue
		}
		// FP lane 2026-12-17: corroboration must name the SAME
		// param exactly. An empty param used to wildcard-match
		// any h16 scenario on the path, and the substring check
		// matched param=q inside param=query. Exact token only
		// (proof token or URL query key on both sides).
		if param == "" {
			continue
		}
		exact := false
		for _, tok := range strings.Fields(other.Proof) {
			if tok == "param="+param {
				exact = true
			}
		}
		if exact || (du.Query().Has(param) && ou.Query().Has(param)) {
			return true
		}
	}
	return false
}

var ffufCommonPaths = []string{
	"robots.txt", "sitemap.xml", ".well-known/security.txt",
	"api", "api/v1", "api/v1/users", "api/v1/users/me",
	"admin", "login", "forgot-password", "graphql",
	".git/HEAD", "favicon.ico", "manifest.json", "search", "debug",
}

// ffufCalibrationPath is the guaranteed-nonexistent path whose
// response shape is recorded as the catch-all baseline for a
// base (wiring gap 1: ffuf -ac calibrates internally but never
// exported the shape, so the two-signal registry's
// content-discovery baseline had no production feed).
const ffufCalibrationPath = "/shikari-calibration-nonexistent-7x9"

// ffufBaselineShape fetches the catch-all calibration shape for
// one base: status/size/words/lines/hash of a nonexistent-path
// response (soft-404 / SPA shell fingerprint). ok=false when
// the calibration request fails - no shape is invented.
func ffufBaselineShape(c *core.Client, base string) (detect.ResponseShape, bool) {
	if c == nil {
		return detect.ResponseShape{}, false
	}
	res, err := c.Get(strings.TrimSuffix(base, "/") + ffufCalibrationPath)
	if err != nil || res == nil {
		return detect.ResponseShape{}, false
	}
	return detect.ShapeOf(res.Status, res.Body), true
}

// RunFFUFDiscover runs ffuf content discovery in discover --deep
// (wave9: ffuf was DAG-fallback-only) and merges found paths into
// the inventory. Payload-gated like dirsearch; rate capped.
func RunFFUFDiscover(s *core.Scope, inv *discovery.Inventory, bases []string, payloads bool, outDir string) discovery.ToolStatus {
	st := discovery.ToolStatus{Tool: "ffuf", Feed: discovery.ToolFeedLabel("ffuf")}
	if !payloads {
		st.Note = "ffuf needs --payloads --approve payloads (content discovery sends probes)"
		return st
	}
	path, _, ok := tools.Resolve("ffuf")
	if !ok {
		st.Note = "ffuf not installed - run `shikari tools install ffuf`"
		return st
	}
	st.Found = true
	var urls []string
	var baseFailures []string
	basesRun := 0
	baselineShapes := map[string]detect.ResponseShape{}
	var calibClient *core.Client
	if s != nil {
		calibClient = core.NewClient(s)
	}
	for _, base := range bases {
		u, err := url.Parse(base)
		if err != nil || s == nil || !s.HostAllowed(u.Hostname()) {
			continue
		}
		if shape, ok := ffufBaselineShape(calibClient, base); ok {
			baselineShapes[base] = shape
		}
		argv := []string{path, "-u", strings.TrimSuffix(base, "/") + "/FUZZ", "-w", "-",
			"-mc", "200,301,302,403", "-s", "-rate", fmt.Sprint(discovery.SubprocessRate(s)),
			"-t", "2", "-ac", "-timeout", "5", "-noninteractive", "-maxtime", "110"} // batch09: vendor -t 40; -ac auto-calibration (soft-404 lab: 6 FP -> 0); NEXT21: no stdin-console wait, self-bound inside the 120s runner cap
		out, _, timedOut, runErr := runRecon(strings.Join(ffufCommonPaths, "\n")+"\n", 120*time.Second, -1, argv...)
		if timedOut || runErr != nil {
			// Root-cause lane B: a failed/timed-out base was
			// silently dropped and the run still claimed Ran.
			reason := "error"
			if timedOut {
				reason = "timeout after 120s"
			} else if runErr != nil {
				reason = runErr.Error()
			}
			baseFailures = append(baseFailures, base+": "+reason)
			continue
		}
		basesRun++
		for _, line := range strings.Split(string(out), "\n") {
			p := strings.TrimSpace(line)
			if p != "" {
				urls = append(urls, strings.TrimSuffix(base, "/")+"/"+strings.TrimPrefix(p, "/"))
			}
		}
	}
	st.Ran = basesRun > 0
	if !st.Ran {
		st.Status = "failed"
	}
	st.Funnel = discovery.MergeURLs(inv, s, "GET", urls, "ffuf")
	st.Note = st.Funnel.Line("ffuf") + " — found paths merged into inventory"
	if len(baseFailures) > 0 {
		st.Note += fmt.Sprintf(" (%d/%d base(s) failed: %s)", len(baseFailures), len(bases), strings.Join(baseFailures, "; "))
		if st.Ran {
			st.Status = "degraded-empty"
		}
	}
	if st.Ran && len(urls) == 0 && len(baseFailures) == 0 {
		st.Status = "degraded-empty"
		st.Note += " (0 paths found on the 16-path common list; not a wordlist scan, not proof of no hidden paths)"
	}
	_ = writeReconSummary(outDir, "ffuf.json", map[string]any{
		"tool": "ffuf", "found": true, "ran": true, "note": st.Note,
		"urls": urls, "funnel": st.Funnel, "base_failures": baseFailures, "bases_run": basesRun,
		// Wiring gap 1: per-base catch-all calibration shape
		// (ffuf -ac style), the registry content-discovery
		// baseline feed. A hit matching this shape is the
		// soft-404/SPA shell, not a find.
		"baseline_shapes": baselineShapes,
	})
	return st
}
