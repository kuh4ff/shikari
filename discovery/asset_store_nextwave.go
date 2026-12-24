package discovery

// Typed asset store as single truth (next-wave A, 18 Dec 2026).
//
// Before this lane the store was write-mostly and its readers
// disagreed about where it lived: discover wrote
// <run>/discovery/assets.json, cmdHunt read that path, but the
// chain loop and the TUI hunt-flow read <run>/assets.json -- a
// file nobody writes -- so chain predicates and funnel lines
// silently saw an empty store on every real run. Funnels were
// overwritten per tool instead of accumulated, endpoints carried
// no scope verdict, and nothing named the store's own gaps
// (orphan endpoints, provenance-free hosts, dead-end funnels).
//
// Now: one canonical resolver (LoadAssetStore), one merge that
// accumulates instead of overwriting, canonicalisation on load
// (dedup by identity, provenance merged), and Gaps() naming
// every honest hole. Recon writes it, crawl/hunt/validate/
// chain/report/TUI all read the same file through the resolver.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AssetStorePath resolves the canonical asset-store file for a
// run dir: <run>/discovery/assets.json (what discover writes),
// falling back to the legacy <run>/assets.json. The second
// return is false when neither exists -- callers must render
// that as a gap, never as an empty-but-clean store.
func AssetStorePath(runDir string) (string, bool) {
	for _, cand := range []string{
		filepath.Join(runDir, "discovery", "assets.json"),
		filepath.Join(runDir, "assets.json"),
	} {
		if _, err := os.Stat(cand); err == nil {
			return cand, true
		}
	}
	return filepath.Join(runDir, "discovery", "assets.json"), false
}

// LoadAssetStore reads the canonical store for a run dir and
// canonicalises it (identity dedup + provenance merge), so a
// hand-edited or double-written file cannot inflate counts.
// Returns the store, the path it came from, and an error when
// the file is missing or unparseable -- missing is a named gap
// for the caller, never a silent empty store.
func LoadAssetStore(runDir string) (*AssetStore, string, error) {
	path, found := AssetStorePath(runDir)
	if !found {
		return nil, path, fmt.Errorf("asset store missing: %s (run discover first; surface unknown, not zero)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, path, err
	}
	var st AssetStore
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, path, fmt.Errorf("asset store %s unparseable: %w", path, err)
	}
	st.Canonicalize()
	return &st, path, nil
}

// Canonicalize rebuilds the store through the Add* identity
// merges: duplicate host/service/endpoint/candidate rows fold
// into one with provenance merged, endpoints get canonical
// method/path/kind, and every slice is sorted for stable diffs.
func (st *AssetStore) Canonicalize() {
	fresh := NewAssetStore(st.Target)
	fresh.Generated = st.Generated
	for _, h := range st.Hosts {
		fresh.AddHost(h)
	}
	for _, sv := range st.Services {
		fresh.AddService(sv)
	}
	for _, ep := range st.Endpoints {
		fresh.AddEndpoint(ep)
	}
	for _, cd := range st.Candidates {
		fresh.AddCandidate(cd)
	}
	fresh.Funnels = st.Funnels
	if fresh.Funnels == nil {
		fresh.Funnels = map[string]Funnel{}
	}
	sort.Slice(fresh.Hosts, func(i, j int) bool { return fresh.Hosts[i].Name < fresh.Hosts[j].Name })
	sort.Slice(fresh.Services, func(i, j int) bool {
		if fresh.Services[i].Host != fresh.Services[j].Host {
			return fresh.Services[i].Host < fresh.Services[j].Host
		}
		return fresh.Services[i].Port < fresh.Services[j].Port
	})
	sort.Slice(fresh.Endpoints, func(i, j int) bool {
		a, b := fresh.Endpoints[i], fresh.Endpoints[j]
		if a.Subdomain != b.Subdomain {
			return a.Subdomain < b.Subdomain
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.Path < b.Path
	})
	sort.Slice(fresh.Candidates, func(i, j int) bool {
		a, b := fresh.Candidates[i], fresh.Candidates[j]
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Value < b.Value
	})
	*st = *fresh
}

// AddFunnel accumulates a tool funnel instead of overwriting it:
// a tool that runs twice (resume, second target base, graveyard
// merge after ingest) keeps both runs' counts. Overwriting made
// orphan rate and dead-end detection depend on write order.
func (st *AssetStore) AddFunnel(tool string, f Funnel) {
	if st.Funnels == nil {
		st.Funnels = map[string]Funnel{}
	}
	cur := st.Funnels[tool]
	cur.In += f.In
	cur.Parsed += f.Parsed
	cur.Deduped += f.Deduped
	cur.InScope += f.InScope
	cur.Routed += f.Routed
	cur.Hunted += f.Hunted
	cur.Orphaned += f.Orphaned
	st.Funnels[tool] = cur
}

// MergeStore folds another store into this one through the same
// identity merges (provenance unions, funnels accumulate). A
// target mismatch is refused: merging two targets' surfaces
// would manufacture cross-target coverage.
func (st *AssetStore) MergeStore(other *AssetStore) error {
	if other == nil {
		return nil
	}
	if st.Target != "" && other.Target != "" && !strings.EqualFold(st.Target, other.Target) {
		return fmt.Errorf("asset store target mismatch: %q vs %q - refusing cross-target merge", st.Target, other.Target)
	}
	if st.Target == "" {
		st.Target = other.Target
	}
	for _, h := range other.Hosts {
		st.AddHost(h)
	}
	for _, sv := range other.Services {
		st.AddService(sv)
	}
	for _, ep := range other.Endpoints {
		st.AddEndpoint(ep)
	}
	for _, cd := range other.Candidates {
		st.AddCandidate(cd)
	}
	for tool, f := range other.Funnels {
		st.AddFunnel(tool, f)
	}
	return nil
}

// Inventory projects the store's endpoints back to the inventory
// shape hunt consumes, so inventory.json and assets.json can be
// checked against each other instead of drifting as two truths.
func (st *AssetStore) Inventory() Inventory {
	eps := append([]Endpoint{}, st.Endpoints...)
	if eps == nil {
		eps = []Endpoint{}
	}
	return Inventory{Target: st.Target, Generated: st.Generated, Endpoints: eps}
}

// AssetGaps names every honest hole in the store. An empty
// result means the store is internally consistent -- it never
// means the target is clean.
func (st *AssetStore) AssetGaps() []string {
	var gaps []string
	if len(st.Hosts) == 0 {
		gaps = append(gaps, "asset store has 0 hosts - recon surface unknown, not zero")
	}
	if len(st.Endpoints) == 0 {
		gaps = append(gaps, "asset store has 0 endpoints - crawl surface unknown, not zero")
	}
	hostKnown := map[string]bool{}
	for _, h := range st.Hosts {
		hostKnown[strings.ToLower(h.Name)] = true
		if len(h.Sources) == 0 {
			gaps = append(gaps, fmt.Sprintf("host %s has no provenance (no source tool recorded)", h.Name))
		}
		if h.InScope && h.Live && len(h.Routes) == 0 {
			gaps = append(gaps, fmt.Sprintf("live in-scope host %s routes nowhere - crawl/hunt never fed", h.Name))
		}
		if !h.InScope && len(h.Routes) > 0 {
			gaps = append(gaps, fmt.Sprintf("out-of-scope host %s carries routes %v - scope leak in store, must never be probed", h.Name, h.Routes))
		}
	}
	orphanEP, oosEP, noSourceEP := 0, 0, 0
	for _, ep := range st.Endpoints {
		if ep.Subdomain != "" && !hostKnown[strings.ToLower(ep.Subdomain)] {
			orphanEP++
		}
		if !ep.InScope {
			oosEP++
			if len(ep.Routes) > 0 {
				gaps = append(gaps, fmt.Sprintf("out-of-scope endpoint %s %s%s carries routes %v - scope leak in store", ep.Method, ep.Subdomain, ep.Path, ep.Routes))
			}
		}
		if len(ep.Sources) == 0 && ep.Source == "" {
			noSourceEP++
		}
	}
	if orphanEP > 0 {
		gaps = append(gaps, fmt.Sprintf("%d endpoint(s) belong to hosts absent from the host store - recon/crawl truth diverged", orphanEP))
	}
	if oosEP > 0 {
		gaps = append(gaps, fmt.Sprintf("%d endpoint row(s) are out of scope - counted, never hunt surface", oosEP))
	}
	if noSourceEP > 0 {
		gaps = append(gaps, fmt.Sprintf("%d endpoint(s) have no provenance (no source tool recorded)", noSourceEP))
	}
	orphanSvc := 0
	for _, sv := range st.Services {
		if !hostKnown[strings.ToLower(sv.Host)] {
			orphanSvc++
		}
	}
	if orphanSvc > 0 {
		gaps = append(gaps, fmt.Sprintf("%d service(s) belong to hosts absent from the host store", orphanSvc))
	}
	tools := make([]string, 0, len(st.Funnels))
	for tool := range st.Funnels {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		f := st.Funnels[tool]
		if f.DeadEnd() {
			gaps = append(gaps, fmt.Sprintf("tool %s is a dead-end: parsed %d record(s), routed 0 - output does not feed hunt", tool, f.Parsed))
		} else if f.Orphaned > 0 {
			gaps = append(gaps, fmt.Sprintf("tool %s orphaned %d of %d parsed record(s) (%.0f%%)", tool, f.Orphaned, f.Parsed, f.OrphanRate()*100))
		}
	}
	return gaps
}

// AssetSummaryLine is the one-line distinct-count summary every
// surface renders from the same store.
func (st *AssetStore) AssetSummaryLine() string {
	h, svc, ep, prm := st.DistinctCounts()
	live, inScopeHosts, inScopeEP := 0, 0, 0
	for _, host := range st.Hosts {
		if host.Live {
			live++
		}
		if host.InScope {
			inScopeHosts++
		}
	}
	for _, e := range st.Endpoints {
		if e.InScope {
			inScopeEP++
		}
	}
	return fmt.Sprintf("assets: %d distinct host(s) (%d live, %d in-scope), %d service(s), %d endpoint(s) (%d in-scope), %d param(s), %d candidate asset(s); orphan rate %.0f%%",
		h, live, inScopeHosts, svc, ep, inScopeEP, prm, len(st.Candidates), st.OrphanRate()*100)
}
