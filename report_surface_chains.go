package main

// Surface + chains rendering (integration pass, 18 Dec 2026).
//
// Lane C writes surface-coverage.json (surface cells, param-class
// cells, runner selections, root-cause groups) and chains.json
// (ready/blocked next hops) at hunt/validate end, but nothing
// rendered either into the report: the bundle still claimed
// coverage from module counts and candidate rows, so 17 params of
// one page read as 17 bugs and queued chain hops were invisible.
// This file folds both into the bundle model: coverage line,
// how-it-worked sections, findings.json, manifest counts, journal
// artifacts and the session-book coverage chapter. Missing files
// are named as gaps, never silently zero.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type surfaceChainsData struct {
	Surface *surfaceLedger
	Chains  *chainLoopReport
	Ready   []chainNextHop
	Blocked []chainNextHop
	// HostOf maps a flattened hop back to its host for display.
	HopHost map[string]string
}

// loadSurfaceChains reads surface-coverage.json + chains.json
// from the run dir. Either may be absent (older run, hunt never
// reached the ledger): the model keeps nil and renderers name
// the gap instead of inventing zeros.
func loadSurfaceChains(runDir string) *surfaceChainsData {
	d := &surfaceChainsData{HopHost: map[string]string{}}
	// NEXT139: bundle regen me journal/ copy padho, warna
	// chain/surface gin-ti regen par gayab ho jaayegi.
	surfaceData, surfaceErr := os.ReadFile(filepath.Join(runDir, "surface-coverage.json"))
	if surfaceErr != nil {
		surfaceData, surfaceErr = os.ReadFile(filepath.Join(runDir, "journal", "surface-coverage.json"))
	}
	if data, err := surfaceData, surfaceErr; err == nil {
		var led surfaceLedger
		if json.Unmarshal(data, &led) == nil {
			led.Target = redactBundleText(led.Target)
			for i := range led.RootCauseTop {
				led.RootCauseTop[i] = redactBundleText(led.RootCauseTop[i])
			}
			d.Surface = &led
		}
	}
	rep, ok := loadChainLoopReport(runDir)
	if !ok {
		// Bundle journal/ copy (regen).
		if data, err := os.ReadFile(filepath.Join(runDir, "journal", "chains.json")); err == nil {
			var jr chainLoopReport
			if json.Unmarshal(data, &jr) == nil {
				rep, ok = &jr, true
			}
		}
	}
	if ok {
		rep.Target = redactBundleText(rep.Target)
		for i := range rep.Hosts {
			rep.Hosts[i].Host = redactBundleText(rep.Hosts[i].Host)
			for j := range rep.Hosts[i].Feedback {
				rep.Hosts[i].Feedback[j] = redactBundleText(rep.Hosts[i].Feedback[j])
			}
			for _, nh := range rep.Hosts[i].NextHops {
				d.HopHost[nh.ChainID+"/"+nh.StepID] = rep.Hosts[i].Host
			}
		}
		d.Chains = rep
		d.Ready, d.Blocked = queuedNextHops(rep)
	}
	return d
}

// coverageSuffix is the surface+chains part of the bundle
// coverage line: candidate rows next to root-cause groups (the
// honest denominator), surface cells, chain hop states.
func (d *surfaceChainsData) coverageSuffix() string {
	if d == nil {
		return " | surface: no surface-coverage.json in run dir (gap, not zero) | chains: no chains.json in run dir"
	}
	var b strings.Builder
	if d.Surface == nil {
		b.WriteString(" | surface: no surface-coverage.json in run dir (gap, not zero)")
	} else {
		apiAuth, guestRoute, totalEP := 0, 0, 0
		for _, c := range d.Surface.Cells {
			totalEP += c.Endpoints
			if c.Kind == "api" && c.AuthState != "guest" {
				apiAuth += c.Endpoints
			}
			if c.Kind == "route" && c.AuthState == "guest" {
				guestRoute += c.Endpoints
			}
		}
		fmt.Fprintf(&b, " | surface: %d distinct endpoints in %d cells (api+auth %d, guest-route %d), %d candidate rows in %d root-cause groups, %d runner selections",
			totalEP, len(d.Surface.Cells), apiAuth, guestRoute,
			d.Surface.Candidates, d.Surface.RootCauseGroups, len(d.Surface.Selections))
	}
	if d.Chains == nil {
		b.WriteString(" | chains: no chains.json in run dir")
	} else {
		fmt.Fprintf(&b, " | chains: %d distinct hops evidenced, %d confirmed, %d refuted, %d ready next hops, %d blocked hops, %d cell-evidenced hops, %d chain hypotheses planned",
			d.Chains.DistinctHopsEvidenced, d.Chains.DistinctHopsConfirmed, d.Chains.DistinctHopsRefuted, len(d.Ready), len(d.Blocked), d.Chains.DistinctHopsCellEvid, d.Chains.ChainHypothesesPlanned)
	}
	return b.String()
}

func (d *surfaceChainsData) counts() map[string]int {
	out := map[string]int{}
	if d == nil {
		return out
	}
	if d.Surface != nil {
		out["surface_cells"] = len(d.Surface.Cells)
		out["surface_candidate_rows"] = d.Surface.Candidates
		out["surface_root_cause_groups"] = d.Surface.RootCauseGroups
		out["surface_runner_selections"] = len(d.Surface.Selections)
		ep := 0
		for _, c := range d.Surface.Cells {
			ep += c.Endpoints
		}
		out["surface_endpoints_distinct"] = ep
	}
	if d.Chains != nil {
		out["chains_hops_evidenced"] = d.Chains.DistinctHopsEvidenced
		out["chains_hops_confirmed"] = d.Chains.DistinctHopsConfirmed
		out["chains_ready_hops"] = len(d.Ready)
		out["chains_blocked_hops"] = len(d.Blocked)
		out["chains_touched"] = d.Chains.DistinctChainsTouched
		out["chains_hops_refuted"] = d.Chains.DistinctHopsRefuted
		out["chains_hops_cell_evidenced"] = d.Chains.DistinctHopsCellEvid
		out["chain_hypotheses_planned"] = d.Chains.ChainHypothesesPlanned
	}
	return out
}

// surfaceLines renders the surface ledger as plain lines for the
// how-it-worked PDF (cells, param classes, selections with
// offered/selected/deferred/skipped-why, root-cause groups).
func (d *surfaceChainsData) surfaceLines() []string {
	if d == nil || d.Surface == nil {
		return []string{"No surface-coverage.json in this run dir: surface-cell coverage was not recorded (older run or hunt ended before the ledger). Module counts are NOT surface coverage; treat the tested surface as unproven."}
	}
	s := d.Surface
	lines := []string{
		fmt.Sprintf("Candidates: %d distinct rows in %d root-cause groups (module|host|path; param variants of one root cause collapse). Rows are not bugs; groups are the honest count next to the candidate count.", s.Candidates, s.RootCauseGroups),
	}
	for _, top := range s.RootCauseTop {
		lines = append(lines, "root-cause group: "+top)
	}
	for _, c := range s.Cells {
		lines = append(lines, fmt.Sprintf("cell %s/%s: %d distinct endpoints, %d with params, %d distinct params", c.Kind, c.AuthState, c.Endpoints, c.WithParams, c.Params))
	}
	classes := make([]string, 0, len(s.ParamClassEndpoints))
	for k := range s.ParamClassEndpoints {
		classes = append(classes, k)
	}
	sort.Strings(classes)
	for _, k := range classes {
		lines = append(lines, fmt.Sprintf("param class %s: %d distinct endpoints", k, s.ParamClassEndpoints[k]))
	}
	for _, sel := range s.Selections {
		lines = append(lines, fmt.Sprintf("runner %s: offered %d endpoints/%d params, selected %d/%d, deferred %d params, skipped-why: static %d, duplicate rows %d, secret params %d (never sprayed)",
			sel.Runner, sel.EndpointsOffered, sel.ParamsOffered, sel.EndpointsSelected, sel.ParamsSelected,
			sel.ParamsDeferred, sel.StaticSkipped, sel.DuplicateRows, sel.SecretParamsSkipped))
	}
	if len(s.Selections) == 0 {
		lines = append(lines, "No runner selection records: deep runners did not record offered/selected/deferred in this run (gap, named).")
	}
	return lines
}

// chainLines renders ready/blocked hops with missing
// preconditions, for the how-it-worked PDF.
func (d *surfaceChainsData) chainLines() []string {
	if d == nil || d.Chains == nil {
		return []string{"No chains.json in this run dir: chain state was not recorded for this run."}
	}
	c := d.Chains
	lines := []string{
		fmt.Sprintf("Phase %s: %d distinct candidates, %d mapped to chain hops, %d unmapped; %d distinct chains touched, %d hops evidenced, %d hops confirmed, %d hops refuted. Cells %d distinct (candidate-mapped %d, shape-off %d, proven-clean %d, gap %d, unmapped %d), cell-evidenced hops %d, chain hypotheses planned %d (deduped %d). Only validate-confirmed candidates confirm a hop; candidate cell evidences, proven-clean cell refutes, cell kabhi confirm nahi karta; info-severity notes never evidence one.",
			c.Phase, c.DistinctCandidates, c.MappedCandidates, c.UnmappedCandidates,
			c.DistinctChainsTouched, c.DistinctHopsEvidenced, c.DistinctHopsConfirmed, c.DistinctHopsRefuted,
			c.DistinctCells, c.CellCandidateMapped, c.CellCandidateShapeOff, c.CellClean, c.CellGap, c.CellUnmapped,
			c.DistinctHopsCellEvid, c.ChainHypothesesPlanned, c.ChainHypothesesDeduped),
	}
	for _, nh := range d.Ready {
		lines = append(lines, fmt.Sprintf("ready next hop: %s/%s hunter %s host %s (queued; runs only if its module is selected and approve gates pass)", nh.ChainID, nh.StepID, nh.Hunter, d.HopHost[nh.ChainID+"/"+nh.StepID]))
	}
	for _, nh := range d.Blocked {
		lines = append(lines, fmt.Sprintf("blocked hop: %s/%s hunter %s host %s missing: %s", nh.ChainID, nh.StepID, nh.Hunter, d.HopHost[nh.ChainID+"/"+nh.StepID], strings.Join(nh.Blocked, ", ")))
	}
	if len(d.Ready) == 0 && len(d.Blocked) == 0 {
		lines = append(lines, "No next hops queued: no evidenced hop unlocked a follow-up in this run.")
	}
	return lines
}

// surfaceChainsHTML is the session-book coverage-chapter block.
func surfaceChainsHTML(m *bundleModel) string {
	if m == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("<h2>Surface coverage -- cells, not module counts</h2><ul>")
	for _, l := range m.SurfaceChains.surfaceLines() {
		fmt.Fprintf(&b, "<li>%s</li>", esc(l))
	}
	b.WriteString("</ul><h2>Chains -- ready / blocked hops</h2><ul>")
	for _, l := range m.SurfaceChains.chainLines() {
		fmt.Fprintf(&b, "<li>%s</li>", esc(l))
	}
	b.WriteString("</ul><p>Full records: ../journal/surface-coverage.json and ../journal/chains.json in this bundle (when present in the run dir).</p>")
	return b.String()
}

// bundleFiles returns the redacted journal artifacts for the
// bundle (manifest-hashed like every other file).
func (d *surfaceChainsData) bundleFiles() map[string][]byte {
	out := map[string][]byte{}
	if d == nil {
		return out
	}
	if d.Surface != nil {
		if data, err := json.MarshalIndent(d.Surface, "", "  "); err == nil {
			out["journal/surface-coverage.json"] = append(data, '\n')
		}
	}
	if d.Chains != nil {
		if data, err := json.MarshalIndent(d.Chains, "", "  "); err == nil {
			out["journal/chains.json"] = append(data, '\n')
		}
	}
	return out
}
