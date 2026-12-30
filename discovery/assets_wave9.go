package discovery

// Wave9 Phase 1: typed asset store + provenance + funnel counts.
// Every external-tool record either routes to a named next stage,
// is dropped with a counted reason (out of scope), or is counted
// orphaned. "Tool ran, exit 0" is never proof of feeding the hunt.

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/tools"
)

// Funnel is the per-tool dataflow count chain:
// in -> parsed -> deduped -> in-scope -> routed -> hunted, plus
// orphaned (parsed but never routed and not dropped for scope).
type Funnel struct {
	In       int `json:"in"`
	Parsed   int `json:"parsed"`
	Deduped  int `json:"deduped"`
	InScope  int `json:"in_scope"`
	Routed   int `json:"routed"`
	Hunted   int `json:"hunted"`
	Orphaned int `json:"orphaned"`
}

func (f Funnel) OrphanRate() float64 {
	if f.Parsed == 0 {
		return 0
	}
	return float64(f.Orphaned) / float64(f.Parsed)
}

// DeadEnd: records were parsed but none routed — the tool ran and
// fed nothing. TUI must show this as WARN/FAIL, never green.
func (f Funnel) DeadEnd() bool { return f.Parsed > 0 && f.Routed == 0 }

func (f Funnel) Line(tool string) string {
	return fmt.Sprintf("%s: in %d -> parsed %d -> deduped %d -> in-scope %d -> routed %d -> hunted %d (orphan %d, %.0f%%)",
		tool, f.In, f.Parsed, f.Deduped, f.InScope, f.Routed, f.Hunted, f.Orphaned, f.OrphanRate()*100)
}

// ToolFeedLabel is the honest per-tool wiring label, derived
// from the tool contract (batch12-16: default-CONNECTED arm
// deleted; manual tools were labelled CONNECTED/green).
// CONNECTED = contract feeds hunt; DEAD-END = manual superseded;
// MANUAL = justified manual-only or unknown (never green).
func ToolFeedLabel(name string) string {
	c, ok, err := tools.ContractByName(strings.TrimSpace(name))
	if err != nil || !ok {
		return "MANUAL"
	}
	if c.FeedsHunt {
		return "CONNECTED"
	}
	if c.ManualJust == tools.JustSuperseded {
		return "DEAD-END"
	}
	return "MANUAL"
}

// HostAsset is one typed host record with provenance.
type HostAsset struct {
	Name    string   `json:"name"`
	Live    bool     `json:"live"`
	Status  int      `json:"status,omitempty"`
	URL     string   `json:"url,omitempty"`
	Title   string   `json:"title,omitempty"`
	Tech    []string `json:"tech,omitempty"`
	CNAME   []string `json:"cname,omitempty"`
	IPs     []string `json:"ips,omitempty"`
	Sources []string `json:"sources,omitempty"` // tools that found this host
	InScope bool     `json:"in_scope"`
	Routes  []string `json:"routes,omitempty"` // hunter/queue names this host feeds
}

// ServiceAsset is one typed host:port service record.
type ServiceAsset struct {
	Host    string   `json:"host"`
	Port    int      `json:"port"`
	Proto   string   `json:"proto,omitempty"`
	Service string   `json:"service,omitempty"`
	Product string   `json:"product,omitempty"`
	Version string   `json:"version,omitempty"`
	CPE     string   `json:"cpe,omitempty"`
	Sources []string `json:"sources,omitempty"`
	InScope bool     `json:"in_scope"`
	Routes  []string `json:"routes,omitempty"`
}

// AssetStore is the shared typed store (assets.json). Flat JSON,
// no graph DB. Dedup is by canonical identity; provenance merges.
type AssetStore struct {
	Target     string            `json:"target"`
	Generated  string            `json:"generated"`
	Hosts      []HostAsset       `json:"hosts"`
	Services   []ServiceAsset    `json:"services"`
	Endpoints  []Endpoint        `json:"endpoints"`
	Candidates []CandidateAsset  `json:"candidates,omitempty"`
	Funnels    map[string]Funnel `json:"funnels,omitempty"`
}

func NewAssetStore(target string) *AssetStore {
	return &AssetStore{Target: target, Hosts: []HostAsset{}, Services: []ServiceAsset{},
		Endpoints: []Endpoint{}, Funnels: map[string]Funnel{}}
}

func mergeStrs(dst []string, add ...string) []string {
	seen := map[string]bool{}
	for _, v := range dst {
		seen[strings.ToLower(v)] = true
	}
	for _, v := range add {
		v = strings.TrimSpace(v)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		dst = append(dst, v)
	}
	return dst
}

func (st *AssetStore) AddHost(h HostAsset) {
	h.Name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h.Name, ".")))
	if h.Name == "" {
		return
	}
	for i := range st.Hosts {
		if st.Hosts[i].Name == h.Name {
			e := &st.Hosts[i]
			e.Live = e.Live || h.Live
			e.InScope = e.InScope || h.InScope
			e.Routes = mergeStrs(e.Routes, h.Routes...)
			if h.Status != 0 && (e.Status == 0 || h.Live) {
				e.Status = h.Status
			}
			if e.URL == "" {
				e.URL = h.URL
			}
			if e.Title == "" {
				e.Title = h.Title
			}
			e.Tech = mergeStrs(e.Tech, h.Tech...)
			e.CNAME = mergeStrs(e.CNAME, h.CNAME...)
			e.IPs = mergeStrs(e.IPs, h.IPs...)
			e.Sources = mergeStrs(e.Sources, h.Sources...)
			return
		}
	}
	h.Tech = mergeStrs(nil, h.Tech...)
	h.CNAME = mergeStrs(nil, h.CNAME...)
	h.IPs = mergeStrs(nil, h.IPs...)
	h.Sources = mergeStrs(nil, h.Sources...)
	h.Routes = mergeStrs(nil, h.Routes...)
	st.Hosts = append(st.Hosts, h)
}

func (st *AssetStore) AddService(sv ServiceAsset) {
	sv.Host = strings.ToLower(strings.TrimSpace(sv.Host))
	if sv.Host == "" || sv.Port <= 0 {
		return
	}
	if sv.Proto == "" {
		sv.Proto = "tcp"
	}
	for i := range st.Services {
		e := &st.Services[i]
		if e.Host == sv.Host && e.Port == sv.Port && e.Proto == sv.Proto {
			if e.Service == "" {
				e.Service = sv.Service
			}
			if e.Product == "" {
				e.Product = sv.Product
			}
			if e.Version == "" {
				e.Version = sv.Version
			}
			if e.CPE == "" {
				e.CPE = sv.CPE
			}
			e.InScope = e.InScope || sv.InScope
			e.Routes = mergeStrs(e.Routes, sv.Routes...)
			e.Sources = mergeStrs(e.Sources, sv.Sources...)
			return
		}
	}
	sv.Sources = mergeStrs(nil, sv.Sources...)
	sv.Routes = mergeStrs(nil, sv.Routes...)
	st.Services = append(st.Services, sv)
}

func (st *AssetStore) AddEndpoint(ep Endpoint) {
	// Canonical identity (next-wave A): host lowercased, method
	// uppercased (default GET), path defaulted -- "get /x" and
	// "GET /x" from two tools are one endpoint, not two rows
	// inflating the surface count.
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.Subdomain), "."))
	if host == "" {
		if u, err := url.Parse(ep.URL); err == nil {
			host = strings.ToLower(u.Hostname())
		}
	}
	ep.Subdomain = host
	ep.Method = strings.ToUpper(strings.TrimSpace(ep.Method))
	if ep.Method == "" {
		ep.Method = "GET"
	}
	if ep.Path == "" {
		if u, err := url.Parse(ep.URL); err == nil && u.Path != "" {
			ep.Path = u.Path
		} else {
			ep.Path = "/"
		}
	}
	if ep.Kind == "" {
		ep.Kind = EndpointKind(ep.Path, ep.Protocol)
	}
	for i := range st.Endpoints {
		e := &st.Endpoints[i]
		if strings.ToLower(e.Subdomain) == host && strings.ToUpper(e.Method) == ep.Method && e.Path == ep.Path {
			e.Params = MergeParams(e.Params, ep.Params)
			e.JSONFields = mergeStrs(e.JSONFields, ep.JSONFields...)
			e.Sources = mergeStrs(e.Sources, ep.Sources...)
			if ep.Source != "" {
				e.Sources = mergeStrs(e.Sources, ep.Source)
			}
			if e.Source == "" {
				e.Source = ep.Source
			}
			if e.URL == "" {
				e.URL = ep.URL
			}
			if e.Protocol == "" {
				e.Protocol = ep.Protocol
			}
			e.Auth = e.Auth || ep.Auth
			e.AuthRoles = mergeStrs(e.AuthRoles, ep.AuthRoles...)
			if e.Operation == "" {
				e.Operation = ep.Operation
			}
			e.InScope = e.InScope || ep.InScope
			e.Routes = mergeStrs(e.Routes, ep.Routes...)
			for _, f := range ep.Forms {
				found := false
				for _, ef := range e.Forms {
					if ef.Action == f.Action && strings.EqualFold(ef.Method, f.Method) {
						found = true
						break
					}
				}
				if !found {
					e.Forms = append(e.Forms, f)
				}
			}
			return
		}
	}
	if ep.Source != "" {
		ep.Sources = mergeStrs(ep.Sources, ep.Source)
	}
	ep.Routes = mergeStrs(nil, ep.Routes...)
	st.Endpoints = append(st.Endpoints, ep)
}

// DistinctCounts returns distinct (deduped) host/service/endpoint/
// param counts — never event totals.
func (st *AssetStore) DistinctCounts() (hosts, services, endpoints, params int) {
	hosts = len(st.Hosts)
	services = len(st.Services)
	endpoints = len(st.Endpoints)
	seen := map[string]bool{}
	for _, ep := range st.Endpoints {
		for _, p := range ep.Params {
			k := strings.ToLower(ep.Subdomain) + " " + strings.ToUpper(ep.Method) + " " + ep.Path + "?" + p
			if !seen[k] {
				seen[k] = true
				params++
			}
		}
	}
	return
}

// TechRoutes maps detected tech / CNAME signals to hunter queues.
// Deterministic rules (nuclei-workflow matcher style), unit-tested.
func TechRoutes(tech, cname []string) []string {
	var routes []string
	joined := strings.ToLower(strings.Join(tech, " "))
	add := func(r string) { routes = mergeStrs(routes, r) }
	switch {
	case strings.Contains(joined, "wordpress"):
		add("wordpress-hunters")
		add("nuclei:wordpress")
	}
	if strings.Contains(joined, "next.js") || strings.Contains(joined, "nextjs") {
		add("nextjs-routes")
	}
	if strings.Contains(joined, "graphql") {
		add("graphql-hunters")
	}
	if strings.Contains(joined, "php") {
		add("php-hunters")
	}
	if strings.Contains(joined, "tomcat") {
		add("nuclei:tomcat")
	}
	if strings.Contains(joined, "jenkins") {
		add("nuclei:jenkins")
	}
	if strings.Contains(joined, "gitlab") {
		add("nuclei:gitlab")
	}
	if len(cname) > 0 {
		add("takeover-check")
	}
	return routes
}

var unclaimedCNAME = []string{".github.io", ".herokuapp.com", ".s3.amazonaws.com",
	".azurewebsites.net", ".cloudfront.net", ".fastly.net", ".pantheonsite.io",
	".wpengine.com", ".bitbucket.io", ".ghost.io", ".surge.sh", ".netlify.app"}

// DanglingCNAMECandidates: host with CNAME to a known claimable
// service suffix and no live HTTP answer = takeover candidate
// (candidate only; subjack corroborates, manual proof decides).
func DanglingCNAMECandidates(hosts []HostAsset, start int) []core.Candidate {
	var out []core.Candidate
	for _, h := range hosts {
		if !h.InScope || h.Live {
			continue
		}
		for _, c := range h.CNAME {
			cl := strings.ToLower(strings.TrimSuffix(c, "."))
			for _, suf := range unclaimedCNAME {
				if strings.HasSuffix(cl, suf) {
					out = append(out, core.Candidate{
						ID: fmt.Sprintf("EV-W9-CNAME-%03d", start+len(out)+1), Module: "tools_dnsx_cname",
						Title: "Dangling CNAME takeover candidate (candidate)", URL: "https://" + h.Name,
						Severity: "Medium", Confidence: "Low", OWASP: "A05", CWE: "CWE-350",
						Proof: fmt.Sprintf("dnsx CNAME %s -> %s (claimable-service suffix %s), host not live; provenance %s; fingerprint/manual claim check still required (candidate)",
							h.Name, cl, suf, strings.Join(h.Sources, ",")),
					})
				}
			}
		}
	}
	return out
}

// RouteAll applies scope-at-ingest + routing rules to every asset.
func (st *AssetStore) RouteAll(s *core.Scope) {
	for i := range st.Hosts {
		h := &st.Hosts[i]
		h.InScope = s != nil && s.HostAllowed(h.Name)
		h.Routes = nil
		if h.InScope {
			if h.Live {
				h.Routes = mergeStrs(h.Routes, "crawl-base", "hunt-surface")
			}
			h.Routes = mergeStrs(h.Routes, TechRoutes(h.Tech, h.CNAME)...)
		}
	}
	for i := range st.Services {
		sv := &st.Services[i]
		sv.InScope = s != nil && s.HostAllowed(sv.Host)
		sv.Routes = nil
		if sv.InScope {
			if WebPortSet[sv.Port] || strings.Contains(sv.Service, "http") {
				sv.Routes = mergeStrs(sv.Routes, "crawl-base")
			}
			if sv.Product != "" {
				sv.Routes = mergeStrs(sv.Routes, "nuclei:"+strings.ToLower(strings.Fields(sv.Product)[0]))
			}
			sv.Routes = mergeStrs(sv.Routes, "service-hunters")
		}
	}
	// Endpoints carry scope verdict + routes too (next-wave A):
	// before this only hosts/services were stamped, so a reader
	// could not tell an OOS endpoint row from hunt surface.
	for i := range st.Endpoints {
		ep := &st.Endpoints[i]
		ep.InScope = s != nil && s.HostAllowed(ep.Subdomain)
		ep.Routes = nil
		if ep.InScope {
			kind := ep.Kind
			if kind == "" {
				kind = EndpointKind(ep.Path, ep.Protocol)
				ep.Kind = kind
			}
			switch {
			case kind == "static":
				ep.Routes = mergeStrs(ep.Routes, "js-mining")
			case kind == "api" || ep.Protocol == "graphql":
				ep.Routes = mergeStrs(ep.Routes, "api-hunters", "hunt-surface")
			default:
				ep.Routes = mergeStrs(ep.Routes, "hunt-surface")
			}
			if len(ep.Params) > 0 || len(ep.JSONFields) > 0 {
				ep.Routes = mergeStrs(ep.Routes, "param-hunters")
			}
			if ep.Auth {
				ep.Routes = mergeStrs(ep.Routes, "auth-hunters")
			}
		}
	}
	for i := range st.Candidates {
		cd := &st.Candidates[i]
		if cd.Host != "" {
			cd.InScope = s != nil && s.HostAllowed(cd.Host)
		}
	}
	sort.Slice(st.Hosts, func(i, j int) bool { return st.Hosts[i].Name < st.Hosts[j].Name })
	sort.Slice(st.Endpoints, func(i, j int) bool {
		if st.Endpoints[i].Subdomain != st.Endpoints[j].Subdomain {
			return st.Endpoints[i].Subdomain < st.Endpoints[j].Subdomain
		}
		if st.Endpoints[i].Method != st.Endpoints[j].Method {
			return st.Endpoints[i].Method < st.Endpoints[j].Method
		}
		return st.Endpoints[i].Path < st.Endpoints[j].Path
	})
	sort.Slice(st.Services, func(i, j int) bool {
		if st.Services[i].Host != st.Services[j].Host {
			return st.Services[i].Host < st.Services[j].Host
		}
		return st.Services[i].Port < st.Services[j].Port
	})
}

// Write persists assets.json + funnel.json under dir.
func (st *AssetStore) Write(dir string) error {
	st.Generated = time.Now().UTC().Format(time.RFC3339)
	if err := WriteJSON(dir, "assets.json", st); err != nil {
		return err
	}
	return WriteJSON(dir, "funnel.json", map[string]any{
		"target": st.Target, "generated": st.Generated, "funnels": st.Funnels,
		"orphan_rate": st.OrphanRate(),
	})
}

func (st *AssetStore) OrphanRate() float64 {
	parsed, orphan := 0, 0
	for _, f := range st.Funnels {
		parsed += f.Parsed
		orphan += f.Orphaned
	}
	if parsed == 0 {
		return 0
	}
	return float64(orphan) / float64(parsed)
}

// MergeURLs is the exported scope-guarded inventory merge every
// tool adapter uses (dirsearch/ffuf/gau/wayback/archive/crawl).
// Host-aware dedup: same path on two hosts = two endpoints.
func MergeURLs(inv *Inventory, s *core.Scope, method string, urls []string, source string) Funnel {
	f := Funnel{In: len(urls), Parsed: len(urls)}
	seen := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			f.Orphaned++
			continue
		}
		key := endpointOrigin(raw) + " " + method + " " + u.Path // NEXT125 origin-aware
		// param-name set is part of template identity for counting
		// deduped, but inventory merge still folds params.
		if seen[key] {
			// still merge new params via addURL, count as deduped
			_ = addURL(inv, s, method, raw, source)
			continue
		}
		seen[key] = true
		f.Deduped++
		if s == nil || !s.HostAllowed(u.Hostname()) {
			continue // counted drop: out of scope, not orphan
		}
		f.InScope++
		addURL(inv, s, method, raw, source)
		f.Routed++
	}
	// Orphaned = parsed records neither routed nor scope-dropped
	// nor deduped into an existing row.
	scopeDropped := f.Deduped - f.InScope
	dupes := f.Parsed - f.Deduped
	f.Orphaned = f.Parsed - f.Routed - scopeDropped - dupes
	if f.Orphaned < 0 {
		f.Orphaned = 0
	}
	return f
}

// LiveInScopeBases turns live in-scope subdomains into crawl
// bases in hunt-priority order (admin/dev/api/staging first,
// lane C): sequential per-base crawl/tool loops must not spend
// themselves alphabetically/apex-first while high-value hosts
// starve. One base per host:port, https preferred over http
// (the http+https duplicate crawl in the 19 Dec audit).
func LiveInScopeBases(results []SubdomainResult, s *core.Scope) []string {
	type cand struct {
		base string
		host string
		pri  int
	}
	byHostPort := map[string]cand{}
	for _, r := range results {
		if !r.Live || s == nil || !s.HostAllowed(r.Name) {
			continue
		}
		base := strings.TrimSuffix(r.URL, "/")
		if base == "" {
			// NEXT22: fabricated base carries the seed
			// origin scheme+port, never bina-port default.
			base = s.OriginForHost(r.Name)
		} else if s.SeedOrigin != "" {
			// NEXT22: a probed row for the SEED host on a
			// default port (http://host / https://host) is
			// the bina-port secondary base beside the pinned
			// seed base; the user named the port, so that
			// row collapses onto the seed origin. Evidence
			// bases for other hosts / explicit ports stay.
			if u, perr := url.Parse(base); perr == nil &&
				strings.EqualFold(u.Hostname(), s.Target) &&
				(u.Port() == "" || u.Port() == "80" || u.Port() == "443") {
				base = s.SeedOrigin
			}
		}
		u, err := url.Parse(base)
		if err != nil || !s.HostAllowed(u.Hostname()) {
			continue
		}
		pri, _ := HostPriority(HostAsset{Name: canonicalHost(r.Name), Live: true,
			Status: r.Status, Title: r.Title, Tech: r.Tech, CNAME: r.CNAME})
		key := strings.ToLower(u.Host)
		if prev, ok := byHostPort[key]; !ok ||
			(strings.HasPrefix(base, "https://") && !strings.HasPrefix(prev.base, "https://")) {
			byHostPort[key] = cand{base, canonicalHost(u.Hostname()), pri}
		}
	}
	cands := make([]cand, 0, len(byHostPort))
	for _, c := range byHostPort {
		cands = append(cands, c)
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].pri != cands[j].pri {
			return cands[i].pri > cands[j].pri
		}
		return cands[i].host < cands[j].host
	})
	bases := make([]string, len(cands))
	for i, c := range cands {
		bases[i] = c.base
	}
	return bases
}

// SubprocessRate caps subprocess tools to the scope rate budget.
func SubprocessRate(s *core.Scope) int {
	if s == nil || s.RateLimitPerSec <= 0 {
		return 5
	}
	if s.RateLimitPerSec > 5 {
		return 5
	}
	return s.RateLimitPerSec
}

// RateArgs returns the rate-limit argv for a subprocess tool, or
// nil for passive/local tools. No tool runs at vendor-default rate.
func RateArgs(tool string, rate int) []string {
	if rate <= 0 {
		rate = 5
	}
	r := strconv.Itoa(rate)
	switch strings.ToLower(tool) {
	case "naabu", "ffuf":
		return []string{"-rate", r}
	case "katana", "httpx", "dnsx", "uncover", "favirecon":
		return []string{"-rl", r}
	case "tlsx":
		// batch08: tlsx has NO -rl flag (live FTL "flag provided
		// but not defined: -rl"); concurrency is the knob.
		return []string{"-c", "5", "-retry", "1", "-timeout", "5", "-duc"}
	case "gospider":
		// batch09: --delay is a gobuster flag, gospider has none
		// (copied wrong); -c is per-domain concurrency, -k delay
		// is whole seconds. Pin concurrency 1.
		return []string{"-t", "1", "-c", "1", "-m", "5"}
	case "hakrawler":
		// batch09: no --delay/rate flag exists; depth 1 is the
		// scope-safe bound (depth 2 fetches other-host links).
		return []string{"-u", "-t", "1", "-d", "1", "-timeout", "30", "-size", "1024"}
	case "urlfinder":
		return []string{"-rl", r, "-duc", "-fs", "fqdn", "-timeout", "15", "-max-time", "2"}
	case "gau":
		return []string{"--threads", "1", "--timeout", "15", "--retries", "1"}
	case "arjun":
		return []string{"-t", "1", "--rate-limit", r, "-T", "10"}
	case "x8":
		return []string{"-c", "1", "-W", "1", "-d", fmt.Sprint(1000 / rate), "--max", "64", "--timeout", "10", "--verify"} // flow P0.2 scope-rate delay
	case "nuclei":
		return []string{"-rate-limit", r, "-or", "-ot", "-retries", "0", "-ept", "headless,code,javascript,file"}
	// batch10 rate pins (live lab 16 Dec): subjs -c vendor 10;
	// page-fetch headless Chrome -c vendor 2 -d 0; bxss unpinned
	// cycles methods + headless-renders (32s) vs -X GET (1.6s);
	// afrog vendor rl 150/timeout 50/brute 5000; afrog has no
	// req/s flag and --no-db PANICS (nil DB, lab) - never pin it;
	// mapcidr/qsreplace/jsluice/trufflehog/sourcemapper offline
	// or single-fetch, bounded by caps named in contracts.
	case "subjs":
		return []string{"-c", "2", "-t", "10"}
	case "page-fetch":
		return []string{"-c", "1", "-d", "200", "--no-third-party"}
	case "bxss":
		return []string{"-c", "1", "-rl", r, "-X", "GET", "-a", "-t"}
	case "afrog":
		return []string{"-rl", r, "-rlt", r, "-c", "2", "-duc", "-doh", "-no-save-db", "-timeout", "10", "-retries", "0", "-brute-max-requests", "0", "-w-assets=0", "-w-favicon=false", "-nc", "-silent"}
	case "s3enum":
		return []string{"-workers", "5"}
	case "mapcidr":
		return []string{"-silent", "-duc"}
	case "qsreplace", "jsluice", "trufflehog", "sourcemapper":
		return nil // offline/staged/single-fetch; caps in contract deps
	// batch11 rate pins (live lab 16 Dec): takeover vendor
	// threads 10/20/10/10 -> 2; s3scanner threads vendor 4 -> 2;
	// cloudlist/sslyze/interactsh have no req/s flag -- bounds
	// are -duc/-ep, host cap 2 + explicit commands, poll 5s.
	case "subjack", "subover":
		return []string{"-ssl", "-t", "2", "-timeout", "10"}
	case "subzy":
		return []string{"--https", "--concurrency", "2", "--timeout", "10"}
	case "s3scanner":
		return []string{"-json", "-threads", "2"}
	case "cloudlist":
		return []string{"-silent", "-json", "-ep", "-duc"}
	case "sslyze":
		return []string{"--quiet", "--certinfo", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", "--heartbleed"}
	case "interactsh-client":
		return []string{"-n", "1", "-json", "-pi", "5", "-duc", "-auth=false"}
	case "kiterunner", "kr":
		// --delay is a Go duration upstream; 1 conn/host.
		return []string{"-x", "1", "-j", "1", "--delay", fmt.Sprintf("%dms", 1000/rate)}
	case "puredns":
		// DNS plane: resolver-politeness, scales with budget.
		return []string{"--rate-limit", fmt.Sprint(40 * rate), "--rate-limit-trusted", fmt.Sprint(4 * rate), "-t", "10"}
	case "shuffledns":
		return []string{"-t", "20", "-retries", "1", "-wt", "10", "-sw"}
	case "cariddi":
		return []string{"-c", "1", "-d", "1"}
	case "dirsearch":
		return []string{"--max-rate", r}
	case "gobuster":
		// --delay existence is conflicted in research (lane B);
		// emitting an unknown flag breaks the runner. Cap threads
		// until laptop -h capture proves a delay flag.
		return []string{"-t", "1", "--delay", "200ms"} // --delay verified live gobuster 3.8.2 dir --help 16 Dec 2026
	default:
		return nil
	}
}

// GFRouteOrder reorders inventory so gf-pattern-matched URLs route
// to payload hunters first (xss, then sqli, ssrf, redirect).
func GFRouteOrder(inv Inventory, patterns map[string][]string) Inventory {
	rank := map[string]int{}
	order := []string{"xss", "sqli", "ssrf", "redirect"}
	for i, p := range order {
		for _, u := range patterns[p] {
			if _, ok := rank[u]; !ok {
				rank[u] = i
			}
		}
	}
	out := inv
	out.Endpoints = append([]Endpoint{}, inv.Endpoints...)
	sort.SliceStable(out.Endpoints, func(i, j int) bool {
		ri, oki := rank[out.Endpoints[i].URL]
		rj, okj := rank[out.Endpoints[j].URL]
		if oki && okj {
			return ri < rj
		}
		return oki && !okj
	})
	return out
}

// FuzzableOrder reorders inventory so qsreplace fuzzable URLs
// (marker stripped for matching) route first — qsreplace output
// is consumed, not just written to a txt file.
func FuzzableOrder(inv Inventory, fuzzable []string) Inventory {
	set := map[string]bool{}
	for _, u := range fuzzable {
		set[strings.ReplaceAll(u, "[PAYLOAD]", "")] = true
		set[u] = true
	}
	match := func(ep Endpoint) bool {
		if set[ep.URL] {
			return true
		}
		// fuzzable URL carries marker as param value; match by
		// scheme://host/path prefix.
		for u := range set {
			if i := strings.Index(u, "?"); i > 0 && strings.HasPrefix(ep.URL, u[:i]) {
				return true
			}
		}
		return false
	}
	out := inv
	out.Endpoints = append([]Endpoint{}, inv.Endpoints...)
	sort.SliceStable(out.Endpoints, func(i, j int) bool {
		return match(out.Endpoints[i]) && !match(out.Endpoints[j])
	})
	return out
}

// GraveyardResult is parsed output of a formerly summary-only tool.
type GraveyardResult struct {
	Tool       string           `json:"tool"`
	Hosts      []string         `json:"hosts,omitempty"`
	URLs       []string         `json:"urls,omitempty"`
	Buckets    []string         `json:"buckets,omitempty"`
	Ranges     []string         `json:"ranges,omitempty"`
	Keys       []string         `json:"keys,omitempty"`
	Candidates []core.Candidate `json:"candidates,omitempty"`
	Funnel     Funnel           `json:"funnel"`
}

// ParseGraveyardSummary parses uncover/asnmap/cloudlist/mapcidr/
// tlsx/unfurl/s3scanner/dirsearch/gf/qsreplace summary JSON into
// typed records + candidates. Unknown fields are ignored; a
// record that cannot route is counted, never silently dropped.
func ParseGraveyardSummary(tool string, data []byte, s *core.Scope) GraveyardResult {
	r := GraveyardResult{Tool: tool}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return r
	}
	strs := func(key string) []string {
		var v []string
		_ = json.Unmarshal(raw[key], &v)
		return v
	}
	inScopeHost := func(h string) bool { return s != nil && s.HostAllowed(h) }
	switch tool {
	case "uncover":
		var hosts []struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		_ = json.Unmarshal(raw["hosts"], &hosts)
		for _, h := range hosts {
			r.Funnel.Parsed++
			r.Hosts = append(r.Hosts, h.Host)
			if inScopeHost(h.Host) {
				r.Funnel.InScope++
				r.URLs = append(r.URLs, "https://"+h.Host+"/")
				r.Funnel.Routed++
			}
		}
	case "cloudlist":
		var assets []struct {
			DNSName string `json:"dns_name"`
		}
		_ = json.Unmarshal(raw["assets"], &assets)
		for _, a := range assets {
			if a.DNSName == "" {
				continue
			}
			r.Funnel.Parsed++
			r.Hosts = append(r.Hosts, a.DNSName)
			if inScopeHost(a.DNSName) {
				r.Funnel.InScope++
				r.URLs = append(r.URLs, "https://"+a.DNSName+"/")
				r.Funnel.Routed++
			}
		}
	case "mapcidr":
		r.Ranges = strs("ips")
		if len(r.Ranges) == 0 {
			r.Ranges = strs("cidrs")
		}
		r.Funnel.Parsed = len(r.Ranges)
		// IPs are inventory context for port/service routing;
		// they are never probed without scope CIDR authorisation.
		r.Funnel.Routed = len(r.Ranges)
		r.Funnel.InScope = len(r.Ranges)
	case "asnmap":
		r.Ranges = strs("ranges")
		r.Funnel.Parsed = len(r.Ranges)
		r.Funnel.Routed = len(r.Ranges)
		r.Funnel.InScope = len(r.Ranges)
	case "unfurl":
		r.Keys = strs("keys")
		paths := strs("paths")
		r.Funnel.Parsed = len(r.Keys) + len(paths)
		// Param keys + paths route into param analysis.
		r.Funnel.Routed = r.Funnel.Parsed
		r.Funnel.InScope = r.Funnel.Parsed
	case "dirsearch":
		var results []struct {
			URL    string `json:"url"`
			Status int    `json:"status"`
		}
		_ = json.Unmarshal(raw["results"], &results)
		for _, res := range results {
			r.Funnel.Parsed++
			r.URLs = append(r.URLs, res.URL)
			if u, err := url.Parse(res.URL); err == nil && inScopeHost(u.Hostname()) {
				r.Funnel.InScope++
				r.Funnel.Routed++
			}
		}
	case "s3scanner":
		r.Buckets = strs("buckets")
		pub := strs("public_buckets")
		r.Funnel.Parsed = len(r.Buckets)
		if r.Funnel.Parsed < len(pub) {
			r.Funnel.Parsed = len(pub)
		}
		for i, b := range pub {
			r.Candidates = append(r.Candidates, core.Candidate{
				ID: fmt.Sprintf("EV-W9-S3-%03d", i+1), Module: "tools_s3scanner",
				Title: "Publicly readable S3 bucket (candidate)", URL: "https://" + b + ".s3.amazonaws.com/",
				Severity: "Medium", Confidence: "Medium", OWASP: "A05", CWE: "CWE-200",
				Proof: "s3scanner anonymous public-read check reported bucket " + b + " publicly readable; validate re-checks anonymous list before any finding (candidate)",
			})
		}
		r.Funnel.Routed = len(pub)
		r.Funnel.InScope = len(pub)
	case "tlsx":
		var hosts []struct {
			Host       string   `json:"host"`
			Expired    bool     `json:"expired"`
			SelfSigned bool     `json:"self_signed"`
			Mismatched bool     `json:"mismatched"`
			SANs       []string `json:"sans"`
		}
		_ = json.Unmarshal(raw["hosts"], &hosts)
		for _, h := range hosts {
			r.Funnel.Parsed++
			// batch08: SANs and cert candidates are scope-rechecked
			// -- an OOS SAN host or an expired cert on an OOS host
			// must never enter the store or candidate queue.
			if inScopeHost(h.Host) {
				r.Hosts = append(r.Hosts, h.Host)
				for _, san := range h.SANs {
					san = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(san, "*."), "."))
					if inScopeHost(san) {
						r.Hosts = append(r.Hosts, san)
					}
				}
				r.Funnel.InScope++
				r.Funnel.Routed++
			}
			if inScopeHost(h.Host) && (h.Expired || h.SelfSigned || h.Mismatched) {
				kind := "expired"
				if h.SelfSigned {
					kind = "self-signed"
				} else if h.Mismatched {
					kind = "hostname-mismatched"
				}
				r.Candidates = append(r.Candidates, core.Candidate{
					ID: fmt.Sprintf("EV-W9-TLSX-%03d", len(r.Candidates)+1), Module: "tools_tlsx",
					Title: "TLS certificate issue: " + kind + " (candidate)", URL: "https://" + h.Host + "/",
					Severity: "Low", Confidence: "Medium", OWASP: "A05", CWE: "CWE-295",
					Proof: "tlsx reported " + kind + " certificate for " + h.Host + "; validate re-checks before any finding (candidate)",
				})
				if r.Funnel.Routed == 0 {
					r.Funnel.Routed = 1
				}
			}
		}
	case "favirecon":
		// Tech/hash rows route as correlation context: in-scope
		// base host is recorded, tech+hash become Keys for the
		// correlate step. OOS bases never route; hash alone is
		// the shodan/censys pivot (manual, never auto-probed).
		var rows []struct {
			Base string `json:"base"`
			Host string `json:"host"`
			Hash string `json:"favicon_hash"`
			Tech string `json:"tech"`
		}
		_ = json.Unmarshal(raw["results"], &rows)
		for _, row := range rows {
			r.Funnel.Parsed++
			host := row.Host
			if u, err := url.Parse(row.Base); err == nil && u.Host != "" {
				host = u.Hostname()
			}
			host = strings.ToLower(strings.TrimSpace(host))
			if host == "" || !inScopeHost(host) {
				continue
			}
			r.Hosts = append(r.Hosts, host)
			if row.Tech != "" {
				r.Keys = append(r.Keys, "favirecon-tech:"+host+"="+row.Tech)
			}
			if row.Hash != "" {
				r.Keys = append(r.Keys, "favicon-hash:"+host+"="+row.Hash)
			}
			r.Funnel.InScope++
			r.Funnel.Routed++
		}
	case "cdncheck":
		var rows []struct {
			Host string `json:"host"`
			CDN  string `json:"cdn"`
			WAF  string `json:"waf"`
		}
		_ = json.Unmarshal(raw["hosts"], &rows)
		for _, row := range rows {
			r.Funnel.Parsed++
			host := strings.ToLower(strings.TrimSpace(row.Host))
			if host == "" || !inScopeHost(host) {
				continue
			}
			r.Hosts = append(r.Hosts, host)
			if row.CDN != "" && row.CDN != "no" && row.CDN != "false" {
				r.Keys = append(r.Keys, "cdn:"+host+"="+row.CDN)
			}
			if row.WAF != "" && row.WAF != "no" && row.WAF != "false" {
				r.Keys = append(r.Keys, "waf:"+host+"="+row.WAF)
			}
			r.Funnel.InScope++
			r.Funnel.Routed++
		}
	case "gf":
		var patterns map[string][]string
		_ = json.Unmarshal(raw["patterns"], &patterns)
		for _, urls := range patterns {
			r.Funnel.Parsed += len(urls)
			r.URLs = append(r.URLs, urls...)
		}
		r.Funnel.Routed = r.Funnel.Parsed
		r.Funnel.InScope = r.Funnel.Parsed
	case "qsreplace":
		var in, out int
		_ = json.Unmarshal(raw["input_urls"], &in)
		_ = json.Unmarshal(raw["output_urls"], &out)
		r.Funnel.Parsed = out
		r.Funnel.Routed = out
		r.Funnel.InScope = out
	}
	r.Funnel.In = r.Funnel.Parsed
	r.Funnel.Deduped = r.Funnel.Parsed
	r.Hosts = mergeStrs(nil, r.Hosts...)
	r.URLs = mergeStrs(nil, r.URLs...)
	if r.Funnel.Parsed > 0 && r.Funnel.Routed == 0 {
		r.Funnel.Orphaned = r.Funnel.Parsed - (r.Funnel.Deduped - r.Funnel.InScope)
		if r.Funnel.Orphaned < 0 {
			r.Funnel.Orphaned = 0
		}
	}
	return r
}

// MergeGraveyard parses + merges a summary into inventory/store.
func MergeGraveyard(inv *Inventory, st *AssetStore, s *core.Scope, tool string, data []byte) GraveyardResult {
	r := ParseGraveyardSummary(tool, data, s)
	if len(r.URLs) > 0 && inv != nil {
		f := MergeURLs(inv, s, "GET", r.URLs, tool)
		if f.Routed > 0 {
			r.Funnel.Routed = f.Routed
			r.Funnel.InScope = f.InScope
		}
	}
	if st != nil {
		for _, h := range r.Hosts {
			st.AddHost(HostAsset{Name: h, Sources: []string{tool}})
		}
		st.AddFunnel(tool, r.Funnel)
	}
	return r
}

// ParseNmapXML parses nmap -sV -oX output: service product/version/CPE.
func ParseNmapXML(data []byte) ([]PortResult, error) {
	type cpe struct {
		Value string `xml:",chardata"`
	}
	type service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		CPEs    []cpe  `xml:"cpe"`
	}
	type port struct {
		Proto  string `xml:"protocol,attr"`
		PortID int    `xml:"portid,attr"`
		State  struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service service `xml:"service"`
	}
	type host struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostnames>hostname"`
		Ports []port `xml:"ports>port"`
	}
	var doc struct {
		Hosts []host `xml:"host"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []PortResult
	for _, h := range doc.Hosts {
		name := ""
		if len(h.Hostnames) > 0 {
			name = h.Hostnames[0].Name
		}
		if name == "" && len(h.Addresses) > 0 {
			name = h.Addresses[0].Addr
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			pr := PortResult{Host: name, Port: p.PortID, Service: p.Service.Name,
				Product: p.Service.Product, Version: p.Service.Version, Sources: []string{"nmap"}}
			if len(p.Service.CPEs) > 0 {
				pr.CPE = strings.TrimSpace(p.Service.CPEs[0].Value)
			}
			out = append(out, pr)
		}
	}
	return out, nil
}

// endpointHost returns the host identity of an inventory row:
// Subdomain when set, else the URL host (legacy rows).
func endpointHost(ep Endpoint) string {
	if ep.Subdomain != "" {
		return strings.ToLower(ep.Subdomain)
	}
	if u, err := url.Parse(ep.URL); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}
