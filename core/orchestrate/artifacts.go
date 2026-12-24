// Info-flow artifacts + multi-target fan-out (plan/64).
//
// The DAG's in-memory State is not the product — the on-disk
// per-target folder is. Every step READS the previous step's
// structured artifacts and WRITES its own, so a later tool (or a
// later run, or the AI correlation layer) can pick up exactly where
// the pipeline left off without re-running anything:
//
//	target-dir/
//	  subdomains.txt     step 1: subfinder/amass/assetfinder
//	  live-hosts.txt     step 2: httpx/httpx/builtin probe
//	  ports.json         step 3: naabu/nmap (+ the VM egress caveat)
//	  urls.txt           step 4: katana/gau/waybackurls/js-chunk-parse
//	  endpoints.txt      step 5: merge (+ ffuf/gobuster fallbacks)
//	  fingerprint.json   step 6: webanalyze/httpx -td/builtin headers
//	  headers.json       step 6: per-host response headers
//	  js-inventory.json  step 4: JS chunks fetched
//	  inventory.json     step 5: structured endpoint inventory
//	  targettype-plan.json step 6b: classification + strategy plan (plan/68)
//	  findings.json      steps 7-8: candidates/confirmed counts
//	  flow.json          the run audit: every step, status, counts
//
// A run that yields 0 at a step writes the empty artifact WITH the
// reason (or a named SKIP in flow.json) — never silent, never a
// missing file that looks like "not run yet".
//
// Multi-target: RunTargets fans a targets list out per target into
// per-target state dirs under one root, each with the same layout.
// One target failing never aborts the others; the summary names
// every target's outcome.
package orchestrate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core/strategy"
	"shikari/core/targettype"
)

// ArtifactFile names, one per artifact. Tests and the correlation
// layer (core/ai) read these exact names — do not rename without
// updating both.
const (
	ArtSubdomains     = "subdomains.txt"
	ArtLiveHosts      = "live-hosts.txt"
	ArtPorts          = "ports.json"
	ArtURLs           = "urls.txt"
	ArtEndpoints      = "endpoints.txt"
	ArtFingerprint    = "fingerprint.json"
	ArtHeaders        = "headers.json"
	ArtJSInventory    = "js-inventory.json"
	ArtInventory      = "inventory.json"
	ArtTargetTypePlan = "targettype-plan.json"
	// ArtStrategy is the Brain v2 strategy audit (Phase B):
	// every strategy the engine selected during the run, with
	// its context and outcome (strategy.json). Always written
	// (empty array when no strategy was selected).
	ArtStrategy     = "strategy.json"
	ArtFindings     = "findings.json"
	ArtFlow         = "flow.json"
	ArtStateSummary = "state.json"
)

// TargetDir returns the per-target state dir under root. The slug
// is host, or host-port when a port was given — the same rule as
// targets.Entry.Slug, so `shikari flow` and `shikari auto` agree.
func TargetDir(root, target string, port int) string {
	slug := strings.ToLower(strings.TrimSpace(target))
	slug = strings.TrimPrefix(slug, "https://")
	slug = strings.TrimPrefix(slug, "http://")
	if i := strings.Index(slug, "/"); i >= 0 {
		slug = slug[:i]
	}
	if h, p, ok := strings.Cut(slug, ":"); ok && p != "" {
		slug = h + "-" + p
	} else if port != 0 {
		slug = slug + "-" + itoa(port)
	}
	return filepath.Join(root, slug)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// inventoryEndpoint is the structured form of one endpoint URL in
// inventory.json — the same shape discovery.Inventory rows carry
// (method GET, source orchestrate), so downstream hunters can read
// either file.
type inventoryEndpoint struct {
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"`
	URL    string `json:"url"`
	Source string `json:"source"`
}

// flowArtifact is flow.json: the run audit in the target dir.
type flowArtifact struct {
	Target    string       `json:"target"`
	OK        bool         `json:"ok"`
	Error     string       `json:"error,omitempty"`
	Steps     []StepResult `json:"steps"`
	Generated string       `json:"generated_utc"`
}

// findingsArtifact is findings.json: what steps 7-8 produced.
type findingsArtifact struct {
	Target     string `json:"target"`
	Candidates int    `json:"candidates"`
	Confirmed  int    `json:"confirmed"`
	Note       string `json:"note"`
}

// stateSummary is state.json: the whole collected state, re-readable
// by the correlation layer without re-running the pipeline.
type stateSummary struct {
	Target      string            `json:"target"`
	BaseURL     string            `json:"base_url"`
	Subdomains  []string          `json:"subdomains"`
	LiveHosts   []string          `json:"live_hosts"`
	Ports       []PortRow         `json:"ports"`
	PortsCaveat string            `json:"ports_caveat,omitempty"`
	URLs        []string          `json:"urls"`
	Endpoints   []string          `json:"endpoints"`
	Fingerprint map[string]string `json:"fingerprint"`
	Headers     map[string]string `json:"headers,omitempty"`
	JSChunks    []string          `json:"js_chunks,omitempty"`
	Candidates  int               `json:"candidates"`
	Confirmed   int               `json:"confirmed"`
	// TargetType is the plan/68 classification ("" when the
	// targettype step never ran — e.g. no endpoints discovered).
	TargetType           string `json:"target_type,omitempty"`
	TargetTypeConfidence string `json:"target_type_confidence,omitempty"`
}

func writeFile(dir, name, data string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644)
}

func writeJSON(dir, name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(dir, name, string(b)+"\n")
}

func joinLines(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return strings.Join(items, "\n") + "\n"
}

// WriteArtifacts writes every artifact for one finished DAG run
// into dir (created if needed). It is called even when the run
// FAILED: the empty artifacts plus flow.json (with the named
// blocking step) are the audit trail. An artifact is never
// silently absent — a step that yielded 0 writes its file empty
// (for .txt) or as an empty collection (for .json) plus the reason
// recorded in flow.json.
func WriteArtifacts(dir string, st *State, res *RunResult) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeFile(dir, ArtSubdomains, joinLines(st.Subdomains)); err != nil {
		return err
	}
	if err := writeFile(dir, ArtLiveHosts, joinLines(st.LiveHosts)); err != nil {
		return err
	}
	ports := st.Ports
	if ports == nil {
		ports = []PortRow{}
	}
	portDoc := struct {
		Ports  []PortRow `json:"ports"`
		Caveat string    `json:"caveat,omitempty"`
	}{Ports: ports, Caveat: st.PortsCaveat}
	if err := writeJSON(dir, ArtPorts, portDoc); err != nil {
		return err
	}
	if err := writeFile(dir, ArtURLs, joinLines(st.URLs)); err != nil {
		return err
	}
	if err := writeFile(dir, ArtEndpoints, joinLines(st.Endpoints)); err != nil {
		return err
	}
	fp := st.Fingerprint
	if fp == nil {
		fp = map[string]string{}
	}
	if err := writeJSON(dir, ArtFingerprint, fp); err != nil {
		return err
	}
	hdr := st.Headers
	if hdr == nil {
		hdr = map[string]string{}
	}
	if err := writeJSON(dir, ArtHeaders, hdr); err != nil {
		return err
	}
	chunks := st.JSChunks
	if chunks == nil {
		chunks = []string{}
	}
	if err := writeJSON(dir, ArtJSInventory, struct {
		Chunks []string `json:"js_chunks"`
		Count  int      `json:"count"`
	}{Chunks: chunks, Count: len(chunks)}); err != nil {
		return err
	}
	inv := struct {
		Target    string              `json:"target"`
		Endpoints []inventoryEndpoint `json:"endpoints"`
		Count     int                 `json:"count"`
	}{Target: st.Target, Endpoints: []inventoryEndpoint{}, Count: len(st.Endpoints)}
	for _, raw := range st.Endpoints {
		host, path := splitHostPath(raw)
		inv.Endpoints = append(inv.Endpoints, inventoryEndpoint{
			Host: host, Method: "GET", Path: path, URL: raw, Source: "orchestrate",
		})
	}
	if err := writeJSON(dir, ArtInventory, inv); err != nil {
		return err
	}
	// Plan/68: the targettype plan is always written — from the
	// step when it ran, else an "unknown" plan built from the
	// same state, so the artifact is never silently absent and
	// the reason for an unknown class is on disk.
	plan := st.TargetTypePlan
	if plan == nil {
		in := targettype.Input{Target: st.Target, Fingerprint: fp, Headers: hdr, JSChunks: chunks}
		for _, raw := range st.Endpoints {
			_, path := splitHostPath(raw)
			in.Endpoints = append(in.Endpoints, targettype.EndpointInput{Path: path, URL: raw})
		}
		plan = targettype.BuildPlan(in)
	}
	if err := writeJSON(dir, ArtTargetTypePlan, plan); err != nil {
		return err
	}
	// Brain v2 Phase B: the strategy audit is always written —
	// the DAG's selections when any were made, an empty array
	// when none were (so the artifact is never silently absent).
	// The audit is append-only: WriteSelections appends to an
	// existing strategy.json (e.g. a previous DAG run in the
	// same dir), and the hunt phase appends its own selections
	// to the same file. An empty selection list writes the
	// empty array only when the file does not exist yet, so a
	// re-run never clobbers an existing audit trail.
	if len(st.StrategySelections) > 0 {
		if err := strategy.WriteSelections(dir, st.StrategySelections); err != nil {
			return err
		}
	} else if _, err := os.Stat(filepath.Join(dir, ArtStrategy)); os.IsNotExist(err) {
		if err := writeFile(dir, ArtStrategy, "[]\n"); err != nil {
			return err
		}
	}
	if err := writeJSON(dir, ArtFindings, findingsArtifact{
		Target: st.Target, Candidates: st.Candidates, Confirmed: st.Confirmed,
		Note: "candidates/confirmed from the hunters/validate steps; 0 means those steps skipped or found nothing — see flow.json",
	}); err != nil {
		return err
	}
	steps := res.Steps
	if steps == nil {
		steps = []StepResult{}
	}
	if err := writeJSON(dir, ArtFlow, flowArtifact{
		Target: res.Target, OK: res.OK, Error: res.Err, Steps: steps,
		Generated: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return err
	}
	sum := stateSummary{
		Target: st.Target, BaseURL: st.BaseURL,
		Subdomains:           nonNilStrings(st.Subdomains),
		LiveHosts:            nonNilStrings(st.LiveHosts),
		Ports:                ports,
		PortsCaveat:          st.PortsCaveat,
		URLs:                 nonNilStrings(st.URLs),
		Endpoints:            nonNilStrings(st.Endpoints),
		Fingerprint:          fp,
		Headers:              hdr,
		JSChunks:             chunks,
		Candidates:           st.Candidates,
		Confirmed:            st.Confirmed,
		TargetType:           plan.Class,
		TargetTypeConfidence: plan.Confidence,
	}
	return writeJSON(dir, ArtStateSummary, sum)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func splitHostPath(raw string) (host, path string) {
	rest := strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	if i := strings.Index(rest, "/"); i >= 0 {
		return rest[:i], rest[i:]
	}
	return rest, "/"
}

// TargetConfig is one target in a multi-target run.
type TargetConfig struct {
	Config Config // Config.Target / BaseURL / Safe / Scope / Client
	Port   int    // 0 = default; used only for the state-dir slug
	// Build overrides DAG construction (tests only): when set,
	// RunTargets calls it instead of DefaultDAG so a multi-target
	// run can be tested with fake runners. Production leaves it nil.
	Build func(Config) (*DAG, error)
}

// TargetRunResult is one target's outcome in a multi-target run.
type TargetRunResult struct {
	Target string
	Dir    string
	Result *RunResult
	Err    error // run-level error (DAG build failure); per-step failure is in Result.OK/Err
}

// RunTargets fans a targets list out per target into per-target
// state dirs under outRoot, each with the same artifact layout.
// Targets run sequentially (one at a time, in list order) — the
// tools are rate-limited per target and parallel runs would
// multiply load on shared infrastructure. One target failing
// (bad DAG config, required step empty) never aborts the others:
// its dir still gets its artifacts + flow.json naming the block,
// and the summary lists it as failed.
func RunTargets(ctx context.Context, cfgs []TargetConfig, outRoot string) []TargetRunResult {
	results := make([]TargetRunResult, 0, len(cfgs))
	for _, tc := range cfgs {
		tr := TargetRunResult{Target: tc.Config.Target, Dir: TargetDir(outRoot, tc.Config.Target, tc.Port)}
		build := DefaultDAG
		if tc.Build != nil {
			build = tc.Build
		}
		d, err := build(tc.Config)
		if err != nil {
			tr.Err = err
			results = append(results, tr)
			continue
		}
		st := NewState(tc.Config.Target, tc.Config.BaseURL)
		res := d.Run(ctx, st)
		tr.Result = res
		if werr := WriteArtifacts(tr.Dir, st, res); werr != nil {
			tr.Err = fmt.Errorf("orchestrate: writing artifacts for %s: %w", tc.Config.Target, werr)
		}
		results = append(results, tr)
	}
	return results
}

// SortedTargetDirs lists the per-target state dirs under outRoot.
func SortedTargetDirs(outRoot string) ([]string, error) {
	entries, err := os.ReadDir(outRoot)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, filepath.Join(outRoot, e.Name()))
		}
	}
	sort.Strings(dirs)
	return dirs, nil
}
