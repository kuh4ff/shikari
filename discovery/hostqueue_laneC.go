package discovery

// Lane C (19 Dec 2026): hunt ALL live in-scope subdomains.
//
// Root cause this fixes: PlanMultiHost existed but had zero
// production callers; crawl bases were alphabetical, katana /
// deep-pages / hunter caps were first-come (apex first), and no
// per-host coverage ledger existed, so a hunt could spend itself
// on the apex while live subdomains starved silently, and an
// apex-only scope looked identical to a wildcard hunt in the
// report. This file is the one queue every phase consumes:
// discovery union -> live probe results -> scope filter
// (fail-closed, OOS wins) -> prioritised per-host hunt queue
// (admin/dev/api/staging first) -> fair interleave so caps hit
// every host before any host gets depth -> per-host coverage
// ledger for the report. Out-of-scope hosts are listed, never
// queued, never tested. Scope is never auto-widened: an
// apex-only scope produces a loud warning naming the live
// subdomains that were NOT hunted and the exact scope.yaml line
// the user must add if the program authorises a wildcard.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// HostQueueEntry is one host's row in the hunt queue / ledger.
type HostQueueEntry struct {
	Host          string   `json:"host"`
	Base          string   `json:"base,omitempty"`
	Live          bool     `json:"live"`
	Status        int      `json:"status,omitempty"`
	Priority      int      `json:"priority"`
	Reasons       []string `json:"reasons,omitempty"`
	Budget        int      `json:"budget"`         // planned requests, sum <= TotalBudget
	RateShare     float64  `json:"rate_share_rps"` // planned share of aggregate rate
	Mode          string   `json:"mode"`           // full | dedup-reduced | out-of-scope | not-live
	TemplateKey   string   `json:"template_key,omitempty"`
	ClusterRep    string   `json:"cluster_rep,omitempty"`
	Routes        []string `json:"routes,omitempty"`
	Sources       []string `json:"sources,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	Endpoints     int      `json:"endpoints"`
	APIEndpoints  int      `json:"api_endpoints"`
	AuthEndpoints int      `json:"auth_endpoints"`
	Params        int      `json:"params"`
	Candidates    int      `json:"candidates"`
	Reason        string   `json:"reason,omitempty"` // exclusion reason, OOS/not-live only
}

// HostQueue is the prioritised per-host hunt surface + honest
// exclusions + distinct counts (dedup first, never event totals).
type HostQueue struct {
	Target         string           `json:"target"`
	Generated      string           `json:"generated"`
	Hosts          []HostQueueEntry `json:"hosts"` // live in-scope, priority order
	OutOfScope     []HostQueueEntry `json:"out_of_scope"`
	NotLive        []HostQueueEntry `json:"not_live"`
	Discovered     int              `json:"discovered_distinct"`
	LiveDistinct   int              `json:"live_distinct"`
	Clusters       int              `json:"clusters_distinct"`
	DedupReduced   int              `json:"dedup_reduced"`
	TotalBudget    int              `json:"total_budget"`
	AggregateRate  int              `json:"aggregate_rate_rps"`
	ApexOnly       bool             `json:"apex_only_scope"`
	Warning        string           `json:"warning,omitempty"`
	BudgetAssigned int              `json:"budget_assigned"`
}

// extraNameTokens extends HostPriority's exact-label table with
// the tokens real programs use (console/sso/graphql/preprod...).
// Matched on hyphen/underscore-split label tokens, so
// staging-01, admin-panel and api-v2 score like their roots.
var extraNameTokens = map[string]int{
	"console": 48, "manage": 45, "management": 42, "backoffice": 45,
	"sso": 45, "oauth": 42, "saml": 42, "idp": 42, "accounts": 38,
	"graphql": 45, "gateway": 40, "kibana": 45, "grafana": 42,
	"preprod": 40, "sandbox": 38, "preview": 35, "demo": 25,
	"checkout": 40, "billing": 40, "payment": 40, "pay": 38,
	"wallet": 38, "kyc": 38, "crm": 35, "hr": 32, "payroll": 40,
	"upload": 35, "files": 30, "storage": 30, "partner": 28,
	"vendor": 28, "b2b": 28, "legacy": 30, "mobile": 28,
	"internal": 45, "intranet": 42, "corp": 32, "ops": 35,
	"monitor": 32, "metrics": 30, "elastic": 40, "redis": 38,
	"mysql": 38, "postgres": 38, "mongo": 38, "db": 40,
	"blog": 5, "careers": 5, "help": 8, "support": 10, "docs": 8,
	"cdn": 2, "static": 2, "img": 2, "assets": 8, "media": 12,
}

func canonicalHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(h), ".")))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if strings.ContainsAny(h, " \t") {
		return ""
	}
	return h
}

// hostQueuePriority = HostPriority + token-split name signals +
// observed inventory signals (api/auth/params), each reason named.
func hostQueuePriority(h HostAsset, ep, api, auth, params int) (int, []string) {
	score, reasons := HostPriority(h)
	seen := map[string]bool{}
	for _, r := range reasons {
		seen[r] = true
	}
	for _, label := range strings.Split(h.Name, ".") {
		for _, tok := range strings.FieldsFunc(label, func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			if p, ok := extraNameTokens[tok]; ok && !seen["name-token:"+tok] {
				// Cap name contribution: strongest token counts
				// full, the rest are already in HostPriority.
				if p > 20 {
					score += p - 20
				}
				reasons = append(reasons, "name-token:"+tok)
				seen["name-token:"+tok] = true
			}
			if p, ok := priorityNames[tok]; ok && tok != label && !seen["name-token:"+tok] {
				score += p / 2
				reasons = append(reasons, "name-token:"+tok)
				seen["name-token:"+tok] = true
			}
		}
	}
	if api > 0 {
		score += 15
		reasons = append(reasons, fmt.Sprintf("api-endpoints:%d", api))
	}
	if auth > 0 {
		score += 12
		reasons = append(reasons, fmt.Sprintf("auth-endpoints:%d", auth))
	}
	if params > 0 {
		add := params
		if add > 10 {
			add = 10
		}
		score += add
		reasons = append(reasons, fmt.Sprintf("params:%d", params))
	}
	if ep > 5 {
		score += 5
		reasons = append(reasons, fmt.Sprintf("endpoints:%d", ep))
	}
	return score, reasons
}

type hostMerge struct {
	asset HostAsset
	base  string
}

// BuildHostQueue unions subdomain results + inventory hosts,
// dedups by canonical host, scope-filters fail-closed, scores,
// clusters clones, and allocates the aggregate budget
// priority-weighted with a floor (no live host starves) and a
// cap (no host hammers). totalBudget<=0 defaults to a planned
// 10000 requests; aggregateRate<=0 defaults to the scope
// subprocess rate. Rate shares are planned allocation under the
// existing global per-host limiter + subprocess lease; they
// never raise any host above the aggregate cap.
func BuildHostQueue(results []SubdomainResult, inv Inventory, s *core.Scope, totalBudget, aggregateRate int) HostQueue {
	if totalBudget <= 0 {
		totalBudget = 10000
	}
	if aggregateRate <= 0 {
		aggregateRate = SubprocessRate(s)
	}
	target := ""
	if s != nil {
		target = canonicalHost(s.Target)
	}
	if target == "" {
		target = canonicalHost(inv.Target)
	}
	q := HostQueue{Target: target, Generated: time.Now().UTC().Format(time.RFC3339),
		TotalBudget: totalBudget, AggregateRate: aggregateRate,
		Hosts: []HostQueueEntry{}, OutOfScope: []HostQueueEntry{}, NotLive: []HostQueueEntry{}}

	merged := map[string]*hostMerge{}
	var order []string
	add := func(name string, live bool, status int, rawURL, title string, tech, cname, sources []string) {
		host := canonicalHost(name)
		if host == "" {
			return
		}
		m, ok := merged[host]
		if !ok {
			m = &hostMerge{asset: HostAsset{Name: host}}
			merged[host] = m
			order = append(order, host)
		}
		if live {
			m.asset.Live = true
		}
		if status != 0 && (m.asset.Status == 0 || live) {
			m.asset.Status = status
		}
		if m.asset.Title == "" {
			m.asset.Title = title
		}
		m.asset.Tech = mergeStrs(m.asset.Tech, tech...)
		m.asset.CNAME = mergeStrs(m.asset.CNAME, cname...)
		m.asset.Sources = mergeStrs(m.asset.Sources, sources...)
		if rawURL != "" {
			base := strings.TrimSuffix(rawURL, "/")
			if m.base == "" || (strings.HasPrefix(base, "https://") && !strings.HasPrefix(m.base, "https://")) {
				m.base = base
			}
		}
	}
	for _, r := range results {
		add(r.Name, r.Live, r.Status, r.URL, r.Title, r.Tech, r.CNAME, r.Sources)
	}
	// Inventory hosts join the union: a hunt with no
	// subdomains.json still queues every host it has rows for.
	type epStats struct{ ep, api, auth, params int }
	stats := map[string]*epStats{}
	for _, ep := range inv.Endpoints {
		host := endpointHost(ep)
		if host == "" {
			continue
		}
		st := stats[host]
		if st == nil {
			st = &epStats{}
			stats[host] = st
		}
		st.ep++
		kind := ep.Kind
		if kind == "" {
			kind = EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "api" || ep.Protocol == "graphql" {
			st.api++
		}
		if ep.Auth {
			st.auth++
		}
		st.params += len(ep.Params) + len(ep.JSONFields)
		if _, ok := merged[host]; !ok {
			base := ""
			if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
				base = u.Scheme + "://" + u.Host
			}
			add(host, true, 0, base, "", nil, nil, []string{"inventory"})
		}
	}
	_ = order
	q.Discovered = len(merged)

	var liveSubdomains []string
	for host, m := range merged {
		st := stats[host]
		var ep, api, auth, params int
		if st != nil {
			ep, api, auth, params = st.ep, st.api, st.auth, st.params
		}
		pri, reasons := hostQueuePriority(m.asset, ep, api, auth, params)
		base := m.base
		if base == "" && m.asset.Live {
			// NEXT22: fabricated queue base carries seed
			// origin scheme+port (see core.OriginForHost).
			base = s.OriginForHost(host)
		}
		e := HostQueueEntry{Host: host, Base: base, Live: m.asset.Live,
			Status: m.asset.Status, Priority: pri, Reasons: reasons,
			Sources: m.asset.Sources, Tech: m.asset.Tech,
			Endpoints: ep, APIEndpoints: api, AuthEndpoints: auth, Params: params}
		if m.asset.Live {
			q.LiveDistinct++
			if host != target {
				liveSubdomains = append(liveSubdomains, host)
			}
		}
		switch {
		case s == nil:
			e.Mode, e.Reason = "out-of-scope", "no scope loaded: fail-closed, never tested"
			q.OutOfScope = append(q.OutOfScope, e)
		case !s.HostAllowed(host):
			e.Mode, e.Reason = "out-of-scope", "not in scope.yaml in_scope (out_of_scope wins): listed, never tested"
			q.OutOfScope = append(q.OutOfScope, e)
		case !m.asset.Live:
			e.Mode, e.Reason = "not-live", "enumerated but no live HTTP answer in probe"
			q.NotLive = append(q.NotLive, e)
		default:
			e.Mode = "full"
			e.Routes = append([]string{"crawl", "endpoint-discovery", "hunter-chains", "external-tools"},
				TechRoutes(m.asset.Tech, m.asset.CNAME)...)
			// Cluster only on evidence: bare hosts with no
			// endpoints/title/tech are not clones of each other.
			if ep > 0 || (m.asset.Title != "" && len(m.asset.Tech) > 0) {
				e.TemplateKey = TemplateKey(m.asset, inv.Endpoints)
			} else {
				e.TemplateKey = "host:" + host
			}
			q.Hosts = append(q.Hosts, e)
		}
	}
	sort.Slice(q.Hosts, func(i, j int) bool {
		if q.Hosts[i].Priority != q.Hosts[j].Priority {
			return q.Hosts[i].Priority > q.Hosts[j].Priority
		}
		return q.Hosts[i].Host < q.Hosts[j].Host
	})
	sort.Slice(q.OutOfScope, func(i, j int) bool { return q.OutOfScope[i].Host < q.OutOfScope[j].Host })
	sort.Slice(q.NotLive, func(i, j int) bool { return q.NotLive[i].Host < q.NotLive[j].Host })

	// Clone clusters: representative hunts full; clones stay
	// queued dedup-reduced (authz/IDOR + config still checked,
	// never zero coverage on a live in-scope host).
	rep := map[string]string{}
	for i := range q.Hosts {
		if first, dup := rep[q.Hosts[i].TemplateKey]; dup {
			q.Hosts[i].Mode = "dedup-reduced"
			q.Hosts[i].ClusterRep = first
			q.Hosts[i].Reasons = append(q.Hosts[i].Reasons,
				"same-template-as:"+first+" (authz/idor+config still checked)")
			q.DedupReduced++
		} else {
			rep[q.Hosts[i].TemplateKey] = q.Hosts[i].Host
			q.Hosts[i].ClusterRep = q.Hosts[i].Host
		}
	}
	q.Clusters = len(rep)

	// Budget: priority-weighted, floor + cap, leftover
	// redistributed in priority order. Sum never exceeds total.
	if n := len(q.Hosts); n > 0 {
		totalW := 0
		weights := make([]int, n)
		for i := range q.Hosts {
			weights[i] = 10 + q.Hosts[i].Priority
			if weights[i] < 10 {
				weights[i] = 10
			}
			totalW += weights[i]
		}
		floor := totalBudget / (n * 4)
		if floor < 1 && totalBudget >= n {
			floor = 1
		}
		capPer := totalBudget / 2
		if n == 1 {
			capPer = totalBudget
		}
		assigned := 0
		for i := range q.Hosts {
			b := totalBudget * weights[i] / totalW
			if b < floor {
				b = floor
			}
			if b > capPer {
				b = capPer
			}
			if assigned+b > totalBudget {
				b = totalBudget - assigned
			}
			if b < 0 {
				b = 0
			}
			q.Hosts[i].Budget = b
			assigned += b
		}
		for assigned < totalBudget {
			progressed := false
			for i := range q.Hosts {
				if assigned >= totalBudget {
					break
				}
				if q.Hosts[i].Budget < capPer {
					q.Hosts[i].Budget++
					assigned++
					progressed = true
				}
			}
			if !progressed {
				break
			}
		}
		q.BudgetAssigned = assigned
		for i := range q.Hosts {
			if totalBudget > 0 {
				q.Hosts[i].RateShare = float64(aggregateRate) * float64(q.Hosts[i].Budget) / float64(totalBudget)
			}
		}
	}

	// Apex-only honesty: live subdomains exist, scope grants
	// none of them, and there is no wildcard entry. Say so
	// loudly instead of letting the report imply full surface.
	if s != nil && !s.HasWildcard() && len(liveSubdomains) > 0 {
		queuedSub := 0
		for _, h := range q.Hosts {
			if h.Host != target {
				queuedSub++
			}
		}
		if queuedSub == 0 {
			q.ApexOnly = true
			sort.Strings(liveSubdomains)
			q.Warning = fmt.Sprintf("APEX-ONLY SCOPE: %d live subdomain(s) discovered (%s) but scope.yaml grants only %s; they were listed, NOT hunted. If the program authorises a wildcard, add \"*.%s\" to in_scope in scope.yaml and re-run discover+hunt; SHIKARI never widens scope itself.",
				len(liveSubdomains), strings.Join(liveSubdomains, ", "), target, target)
		}
	}
	if s == nil && q.Discovered > 0 {
		q.Warning = "NO SCOPE: fail-closed, 0 hosts queued, every discovered host listed as out-of-scope."
	}
	return q
}

// Bases returns prioritised crawl bases for queued hosts.
func (q HostQueue) Bases() []string {
	var out []string
	for _, h := range q.Hosts {
		if h.Base != "" {
			out = append(out, h.Base)
		}
	}
	return out
}

// OrderBasesByQueue sorts existing bases (apex port bases etc.)
// into queue priority order; unknown bases keep relative order
// after known ones. This is what stops apex-first starvation in
// every sequential per-base crawl/tool loop.
func OrderBasesByQueue(bases []string, q HostQueue) []string {
	rank := map[string]int{}
	for i, h := range q.Hosts {
		rank[h.Host] = i
	}
	type item struct {
		base string
		rank int
		idx  int
	}
	items := make([]item, len(bases))
	for i, b := range bases {
		r := len(q.Hosts) + i
		if u, err := url.Parse(b); err == nil {
			if v, ok := rank[canonicalHost(u.Hostname())]; ok {
				r = v
			}
		}
		items[i] = item{b, r, i}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].rank != items[j].rank {
			return items[i].rank < items[j].rank
		}
		return items[i].idx < items[j].idx
	})
	out := make([]string, len(bases))
	for i, it := range items {
		out[i] = it.base
	}
	return out
}

// InterleaveEndpoints fair-orders inventory rows round-robin
// per host in queue priority order (api/auth/param rows first
// within a host), so any downstream cap (deep-pages, hunter
// top-N, external-tool URL caps) covers every live in-scope
// host before any host gets depth. Rows are never dropped.
func InterleaveEndpoints(inv Inventory, q HostQueue) []Endpoint {
	byHost := map[string][]Endpoint{}
	var unknown []string
	known := map[string]bool{}
	for _, h := range q.Hosts {
		known[h.Host] = true
	}
	for _, ep := range inv.Endpoints {
		host := endpointHost(ep)
		if _, ok := byHost[host]; !ok && !known[host] {
			unknown = append(unknown, host)
		}
		byHost[host] = append(byHost[host], ep)
	}
	sort.Strings(unknown)
	var hosts []string
	for _, h := range q.Hosts {
		if len(byHost[h.Host]) > 0 {
			hosts = append(hosts, h.Host)
		}
	}
	hosts = append(hosts, unknown...)
	score := func(ep Endpoint) int {
		s := 0
		kind := ep.Kind
		if kind == "" {
			kind = EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "api" || ep.Protocol == "graphql" {
			s += 4
		}
		if ep.Auth {
			s += 3
		}
		if len(ep.Params)+len(ep.JSONFields) > 0 {
			s += 2
		}
		if len(ep.Forms) > 0 {
			s++
		}
		if kind == "static" {
			s -= 4
		}
		return s
	}
	for _, host := range hosts {
		rows := byHost[host]
		sort.SliceStable(rows, func(i, j int) bool { return score(rows[i]) > score(rows[j]) })
		byHost[host] = rows
	}
	out := make([]Endpoint, 0, len(inv.Endpoints))
	for round := 0; len(out) < len(inv.Endpoints); round++ {
		progressed := false
		for _, host := range hosts {
			if round < len(byHost[host]) {
				out = append(out, byHost[host][round])
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

// CountCandidatesByHost stamps per-host candidate counts (hunt
// end ledger). Candidates on OOS hosts are counted on their OOS
// row, never silently merged into a queued host.
func (q *HostQueue) CountCandidatesByHost(cands []core.Candidate) {
	counts := map[string]int{}
	for _, cd := range cands {
		if u, err := url.Parse(cd.URL); err == nil && u.Hostname() != "" {
			counts[canonicalHost(u.Hostname())]++
		}
	}
	for i := range q.Hosts {
		q.Hosts[i].Candidates = counts[q.Hosts[i].Host]
	}
	for i := range q.OutOfScope {
		q.OutOfScope[i].Candidates = counts[q.OutOfScope[i].Host]
	}
	for i := range q.NotLive {
		q.NotLive[i].Candidates = counts[q.NotLive[i].Host]
	}
}

// RenderHostCoverage is the per-host ledger lines for console,
// host-coverage.md and the report. Distinct counts first.
func RenderHostCoverage(q HostQueue) []string {
	lines := []string{
		fmt.Sprintf("subdomain hunt surface: %d distinct discovered, %d live distinct, %d live in-scope queued (%d cluster(s), %d dedup-reduced), %d out-of-scope listed never tested, %d not-live; aggregate budget %d/%d planned req @ %d/s aggregate",
			q.Discovered, q.LiveDistinct, len(q.Hosts), q.Clusters, q.DedupReduced,
			len(q.OutOfScope), len(q.NotLive), q.BudgetAssigned, q.TotalBudget, q.AggregateRate),
	}
	if q.Warning != "" {
		lines = append(lines, "WARNING: "+q.Warning)
	}
	for _, h := range q.Hosts {
		lines = append(lines, fmt.Sprintf("- %s pri=%d mode=%s budget=%d rate-share=%.2f/s endpoints=%d api=%d auth=%d params=%d candidates=%d routes=%s reasons=%s",
			h.Host, h.Priority, h.Mode, h.Budget, h.RateShare, h.Endpoints,
			h.APIEndpoints, h.AuthEndpoints, h.Params, h.Candidates,
			strings.Join(h.Routes, ","), strings.Join(h.Reasons, ",")))
	}
	for _, h := range q.OutOfScope {
		lines = append(lines, fmt.Sprintf("- %s OUT-OF-SCOPE listed, never tested (%s)", h.Host, h.Reason))
	}
	for _, h := range q.NotLive {
		lines = append(lines, fmt.Sprintf("- %s NOT-LIVE listed, not hunted (%s)", h.Host, h.Reason))
	}
	return lines
}

// WriteHostQueue writes host-queue.json + host-coverage.md
// under dir (run dir root, where report/bundle pick them up).
func WriteHostQueue(dir string, q HostQueue) error {
	if err := WriteJSON(dir, "host-queue.json", q); err != nil {
		return err
	}
	md := "# Per-host hunt coverage\n\n" + strings.Join(RenderHostCoverage(q), "\n") + "\n"
	return os.WriteFile(filepath.Join(dir, "host-coverage.md"), []byte(md), 0o644)
}

// LoadSubdomainResults reads discovery/subdomains.json (or
// subdomains.json) written by RunSubdomains. Missing file is an
// error the caller names; it never invents hosts.
func LoadSubdomainResults(runDir string) ([]SubdomainResult, error) {
	for _, p := range []string{
		filepath.Join(runDir, "discovery", "subdomains.json"),
		filepath.Join(runDir, "subdomains.json"),
	} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var wrap struct {
			Subdomains []SubdomainResult `json:"subdomains"`
		}
		if err := json.Unmarshal(data, &wrap); err == nil && wrap.Subdomains != nil {
			return wrap.Subdomains, nil
		}
		var bare []SubdomainResult
		if err := json.Unmarshal(data, &bare); err == nil {
			return bare, nil
		}
		return nil, fmt.Errorf("subdomains file %s unparseable", p)
	}
	return nil, fmt.Errorf("no subdomains.json under %s (run discover first)", runDir)
}
