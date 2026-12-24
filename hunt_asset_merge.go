package main

// Hunt-end asset-store merge (wiring gap 3, 18 Dec 2026).
//
// Next-wave A made the typed asset store the single truth and
// shipped MergeStore, but nothing in production called it: the
// store stayed a discover-time snapshot. Everything the hunt
// itself learned -- arjun/x8 hidden params merged into the final
// inventory, browse-JS enrichment, external-tool candidate URLs
// (nuclei/dalfox/nikto/wpscan/...), kiterunner routes and ZAP
// alert URLs (both record-only files) -- never landed back in
// discovery/assets.json, so chain predicates, the TUI funnel,
// the report and the session book all read a surface smaller
// than the one actually hunted.
//
// Now cmdHunt ends by folding its final inventory + candidate
// URLs + record-only tool routes into a hunt store and
// MergeStore-ing it into the canonical store (identity dedup,
// provenance union, funnels accumulate, cross-target refused),
// then RouteAll re-stamps scope verdicts so an out-of-scope
// endpoint can never carry routes. Coverage gains per-host
// hunt-surface cells (in-scope host ran, out-of-scope host oos
// with reason scope) -- attribution of surface and candidates
// per host. Hunters still run inventory-wide, so no per-hunter
// per-host claim is made; the apex hunter records stay as they
// were.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// huntMergeResult is the distinct-count outcome of one hunt-end
// merge. NewEndpoints/NewParams are distinct identities that
// were not in the store before this merge, never event totals.
type huntMergeResult struct {
	NewEndpoints   int
	NewParams      int
	TotalEndpoints int
	Hosts          int
	InScopeHosts   int
	OOSHosts       int
	CandidateURLs  int
	ToolRouteURLs  int
	Unparseable    int
	Created        bool // store file was missing; created from hunt surface
	Path           string
}

// endpointFromHuntURL turns a hunt-time URL (candidate or
// record-only tool route) into a store endpoint. Query VALUES
// are never stored -- candidate URLs carry payloads and tokens;
// only param names land in the store. Userinfo and fragment are
// dropped for the same reason.
func endpointFromHuntURL(raw, source string) (discovery.Endpoint, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return discovery.Endpoint{}, false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return discovery.Endpoint{}, false
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	params := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		params = append(params, k)
	}
	sort.Strings(params)
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: path}
	return discovery.Endpoint{
		Subdomain: strings.ToLower(u.Hostname()),
		Method:    "GET",
		Path:      path,
		URL:       clean.String(),
		Params:    params,
		Source:    source,
		Sources:   []string{source},
	}, true
}

// huntToolRouteURLs reads the record-only external-tool route
// files a hunt leaves in the run dir: kiterunner routes and ZAP
// alert URLs. Missing files are normal (tool gated off / not
// run); a present-but-unparseable file is named in notes, never
// silently treated as zero routes.
func huntToolRouteURLs(runDir string) (routes []struct{ URL, Source string }, notes []string) {
	var kr struct {
		Routes []string `json:"routes"`
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "kiterunner.json")); err == nil {
		if jerr := json.Unmarshal(data, &kr); jerr != nil {
			notes = append(notes, "kiterunner.json unparseable, its routes not merged: "+jerr.Error())
		} else {
			for _, r := range kr.Routes {
				routes = append(routes, struct{ URL, Source string }{r, "kiterunner"})
			}
		}
	}
	var zap struct {
		AlertList []struct {
			URL string `json:"url"`
		} `json:"alert_list"`
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "zap.json")); err == nil {
		if jerr := json.Unmarshal(data, &zap); jerr != nil {
			notes = append(notes, "zap.json unparseable, its alert URLs not merged: "+jerr.Error())
		} else {
			for _, a := range zap.AlertList {
				routes = append(routes, struct{ URL, Source string }{a.URL, "zaproxy"})
			}
		}
	}
	return routes, notes
}

// mergeHuntSurfaceIntoAssetStore folds the hunt's final surface
// into the canonical asset store and returns the coverage
// records describing the merge + per-host hunt surface. It
// refuses to overwrite an unparseable store or merge across
// targets; a missing store is created from the hunt surface and
// flagged Created so the caller names it.
func mergeHuntSurfaceIntoAssetStore(runDir string, s *core.Scope, inv discovery.Inventory, cands []core.Candidate) (huntMergeResult, []core.CoverageRecord, error) {
	var res huntMergeResult
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return res, nil, fmt.Errorf("hunt-end merge: scope target empty, refusing to merge into an unnamed store")
	}
	hunt := discovery.NewAssetStore(s.Target)
	in, parsed := 0, 0
	invIdentities := map[string]bool{}
	identity := func(ep discovery.Endpoint) string {
		m := strings.ToUpper(strings.TrimSpace(ep.Method))
		if m == "" {
			m = "GET"
		}
		p := ep.Path
		if p == "" {
			p = "/"
		}
		return strings.ToLower(ep.Subdomain) + " " + m + " " + p
	}
	for _, ep := range inv.Endpoints {
		in++
		if ep.Source == "" && len(ep.Sources) == 0 {
			ep.Source = "hunt-inventory"
		}
		hunt.AddEndpoint(ep)
		parsed++
		invIdentities[identity(ep)] = true
	}
	for _, cd := range cands {
		if strings.TrimSpace(cd.URL) == "" {
			continue
		}
		in++
		ep, ok := endpointFromHuntURL(cd.URL, "hunt:"+cd.Module)
		if !ok {
			res.Unparseable++
			continue
		}
		hunt.AddEndpoint(ep)
		parsed++
		res.CandidateURLs++
	}
	routes, notes := huntToolRouteURLs(runDir)
	for _, n := range notes {
		fmt.Println("assets: hunt-end merge note:", core.Redact(n))
	}
	for _, r := range routes {
		in++
		ep, ok := endpointFromHuntURL(r.URL, r.Source)
		if !ok {
			res.Unparseable++
			continue
		}
		hunt.AddEndpoint(ep)
		parsed++
		res.ToolRouteURLs++
	}
	// Host rows for every endpoint host, provenance named. Live
	// stays false for a host only seen in a URL -- observed is
	// not the same claim as probed-live; an existing store row
	// keeps its live verdict through the merge.
	seenHost := map[string]bool{}
	for _, ep := range hunt.Endpoints {
		if ep.Subdomain == "" || seenHost[ep.Subdomain] {
			continue
		}
		seenHost[ep.Subdomain] = true
		hunt.AddHost(discovery.HostAsset{Name: ep.Subdomain, Sources: []string{"hunt-endpoint"}})
	}
	// Funnel: routed = distinct in-scope endpoints; hunted =
	// distinct in-scope endpoints that were in the inventory the
	// hunters actually ran on. Routes found late in the hunt
	// (kiterunner/ZAP/candidates) are routed to the store, not
	// claimed as hunted.
	inScope, hunted := 0, 0
	for _, ep := range hunt.Endpoints {
		if s.HostAllowed(ep.Subdomain) {
			inScope++
			if invIdentities[identity(ep)] {
				hunted++
			}
		}
	}
	hunt.AddFunnel("hunt-end-merge", discovery.Funnel{
		In: in, Parsed: parsed, Deduped: len(hunt.Endpoints),
		InScope: inScope, Routed: inScope, Hunted: hunted,
		Orphaned: res.Unparseable,
	})

	path, found := discovery.AssetStorePath(runDir)
	var st *discovery.AssetStore
	if !found {
		st = discovery.NewAssetStore(s.Target)
		res.Created = true
	} else {
		loaded, loadedPath, err := discovery.LoadAssetStore(runDir)
		if err != nil {
			return res, nil, fmt.Errorf("hunt-end merge: existing store unreadable, refusing to overwrite it: %w", err)
		}
		st, path = loaded, loadedPath
	}
	res.Path = path
	_, _, beforeEP, beforeParams := st.DistinctCounts()
	if err := st.MergeStore(hunt); err != nil {
		return res, nil, fmt.Errorf("hunt-end merge: %w", err)
	}
	st.RouteAll(s)
	if err := st.Write(filepath.Dir(path)); err != nil {
		return res, nil, fmt.Errorf("hunt-end merge: store write failed: %w", err)
	}
	_, _, afterEP, afterParams := st.DistinctCounts()
	res.NewEndpoints = afterEP - beforeEP
	res.NewParams = afterParams - beforeParams
	res.TotalEndpoints = afterEP
	res.Hosts = len(st.Hosts)
	for _, h := range st.Hosts {
		if h.InScope {
			res.InScopeHosts++
		} else {
			res.OOSHosts++
		}
	}

	// Coverage: one merge record on the apex plus one
	// hunt-host-surface cell per host carrying endpoints.
	// CandidateCount is distinct candidates on that host (the
	// attribution), ExchangeCount the distinct endpoints on it.
	candsByHost := map[string]int{}
	for _, cd := range cands {
		if ep, ok := endpointFromHuntURL(cd.URL, ""); ok {
			candsByHost[ep.Subdomain]++
		}
	}
	epsByHost := map[string]int{}
	for _, ep := range st.Endpoints {
		epsByHost[strings.ToLower(ep.Subdomain)]++
	}
	hosts := make([]string, 0, len(epsByHost))
	for h := range epsByHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	recs := []core.CoverageRecord{{
		Stage: core.StageHunt, Host: s.Target, Family: "asset-store-merge",
		Hunter: "hunt-end-merge", Outcome: "ran", HuntersTotal: 1,
		CandidateCount: res.NewEndpoints, ExchangeCount: res.TotalEndpoints,
	}}
	for _, h := range hosts {
		rec := core.CoverageRecord{
			Stage: core.StageHunt, Host: h, Family: "hunt-host-surface",
			Hunter: "hunt-host-surface", HuntersTotal: 1,
			CandidateCount: candsByHost[h], ExchangeCount: epsByHost[h],
		}
		if s.HostAllowed(h) {
			rec.Outcome = "ran"
		} else {
			rec.Outcome, rec.Reason = "oos", "scope"
		}
		recs = append(recs, rec)
	}
	return res, recs, nil
}

// mergeHuntSurfaceBestEffort is the cmdHunt call site: a merge
// failure is loud and ledgered as blocked, but never fails a
// hunt that already wrote candidates.json + evidence.
func mergeHuntSurfaceBestEffort(runDir string, s *core.Scope, inv discovery.Inventory, cands []core.Candidate) {
	res, recs, err := mergeHuntSurfaceIntoAssetStore(runDir, s, inv, cands)
	if err != nil {
		fmt.Println("assets: hunt-end merge FAILED (store left as discover wrote it):", core.Redact(err.Error()))
		target := ""
		if s != nil {
			target = s.Target
		}
		if target != "" {
			appendCoverageBestEffort("hunt", runDir, []core.CoverageRecord{{
				Stage: core.StageHunt, Host: target, Family: "asset-store-merge",
				Hunter: "hunt-end-merge", Outcome: "blocked",
				Reason: "asset-store-merge-failed", HuntersTotal: 1,
			}})
		}
		return
	}
	created := ""
	if res.Created {
		created = " (store was missing, created from hunt surface)"
	}
	fmt.Printf("assets: hunt-end merge: %d new endpoint(s), %d new param(s), %d distinct endpoint(s) total, %d host(s) (%d in-scope, %d out-of-scope), %d candidate URL(s), %d tool route(s), %d unparseable%s -> %s\n",
		res.NewEndpoints, res.NewParams, res.TotalEndpoints, res.Hosts,
		res.InScopeHosts, res.OOSHosts, res.CandidateURLs, res.ToolRouteURLs,
		res.Unparseable, created, res.Path)
	appendCoverageBestEffort("hunt", runDir, recs)
}
