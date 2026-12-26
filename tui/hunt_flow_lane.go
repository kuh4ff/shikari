package tui

// Hunt-flow wiring lane (17 Dec 2026, side candidate): the hunt
// flow screens (recon / crawl / hunt / validate live, tool
// funnel, coverage, chain graph) read REAL backend state only:
//
//   - events.jsonl      the live event stream the scan writes
//                       (tool/hunter/request/payload/verdict)
//   - funnel.json       per-tool in->parsed->...->hunted counts
//                       (assets.json funnels as fallback)
//   - coverage.json     endpoints/params/tools counters
//   - graph.json        asset graph node/edge counts
//   - inventory.json / assets.json / candidates.json
//                       chain predicates, evidenced only
//   - checkpoints.jsonl via LoadSummary (phase done flags)
//
// Honest-label contract (same as lane-2): OK only with proof in
// hand, DEGRADED for reduced/unchecked, BLOCKED when the named
// surface cannot run/show at all. A missing artifact is never
// rendered as zero-work-done, a candidate is never a finding, a
// chain is a hypothesised next move, and counts are distinct
// (dedup stated) wherever a headline number is shown. The
// recon/crawl split inside step=discover is by tool class only
// and says so: the backend emits one discover step for both.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/hunters"
	"shikari/discovery"
)

// HuntPhaseLive is one pipeline phase projected from events.
type HuntPhaseLive struct {
	Key, Name, Status string // unknown|running|done|skipped|failed
	Events            int
	ToolsRunning      []string
	ToolsDone         int // distinct tool names finished
	ToolsFailed       int // distinct tools with non-zero exit
	HuntersRunning    []string
	HuntersDone       int // distinct hunters, verdict done
	HuntersSkipped    int // distinct hunters, verdict skipped
	Requests          int
	Payloads          int
	VerdictConfirmed  int
	VerdictRejected   int
	VerdictOther      int
	LastDetail        string
	LastAt            time.Time
}

// HuntFlowProjection is the full hunt-flow read model for one
// run dir. Every count traces to a named artifact above.
type HuntFlowProjection struct {
	Dir           string
	EventsPresent bool
	EventCount    int
	Malformed     int
	LastEventAt   time.Time
	Phases        []HuntPhaseLive // phaseNames order (7)

	// Recon/crawl tool-class split inside step=discover.
	ReconToolsDone, CrawlToolsDone       int
	ReconToolsRunning, CrawlToolsRunning []string
	OtherDiscoverToolsDone               int

	FunnelPresent bool
	FunnelSource  string // funnel.json | assets.json
	FunnelTools   int
	FunnelLines   []string
	DeadEnds      int
	OrphanParsed  int
	Orphaned      int

	CoveragePresent bool
	Coverage        discovery.Coverage
	GraphPresent    bool
	GraphNodes      int
	GraphEdges      int

	CandidatesDistinct int
	ConfirmedDistinct  int
	RejectedDistinct   int

	ChainLines     []string
	ChainsFile     ChainFileProjection
	Accounting     AccountingProjection
	LaneLines      []string
	ChainReady     int // chains with no blocked precondition
	ChainBlocked   int
	Predicates     map[string]int // evidenced chain predicates
	PredicateCount int            // distinct predicates evidenced
	Sessions       int

	FamilyLines []string // per-family hunter coverage from events

	// Next-wave A: coverage ledger (all stages) + asset store,
	// folded from the same files report/book read.
	LedgerLines []string
	AssetLines  []string
}

// huntToolClass splits discover-step tools into recon vs crawl
// by known binary name. Unknown tools stay "other" - never
// guessed into a lane.
func huntToolClass(name string) string {
	switch strings.ToLower(strings.TrimSuffix(filepath.Base(name), ".exe")) {
	case "subfinder", "amass", "assetfinder", "findomain", "dnsx",
		"httpx", "nmap", "naabu", "tlsx",
		"cdncheck", "asnmap", "uncover", "cloudlist", "mapcidr",
		"shodan", "censys", "theharvester", "chaos",
		"dnsrecon", "subjack", "subzy", "graphw00f", "wafw00f", "corsy", "graphql-cop":
		return "recon"
	case "katana", "gau", "waybackurls", "gospider", "hakrawler",
		"dirsearch", "ffuf", "feroxbuster", "gobuster", "arjun", "paramspider", "jsluice", "jsleak", "getallurls",
		"linkfinder", "secretfinder", "cariddi", "crawl", "xnlinkfinder", "retire", "titus",
		"schemathesis", "clairvoyance", "jwt_tool", "crlfuzz", "xsstrike", "smuggler":
		return "crawl"
	}
	return "other"
}

// LoadHuntFlow builds the projection for one run dir. sessions
// is the stored login-session count (test-a/b/c) the caller
// already read; it only feeds chain session predicates.
func LoadHuntFlow(dir string, sessions int) HuntFlowProjection {
	p := HuntFlowProjection{Dir: dir, Sessions: sessions,
		Predicates: map[string]int{}}
	sum := LoadSummary(dir)
	flags := phaseDoneFlags(sum, dir)

	// --- events.jsonl: stream, count everything, keep distinct
	// tool/hunter sets per phase (never event totals as people).
	accs := make([]*huntPhaseAcc, len(phaseNames))
	p.Phases = make([]HuntPhaseLive, len(phaseNames))
	for i := range p.Phases {
		p.Phases[i] = HuntPhaseLive{Key: phaseStepKeys[i],
			Name: phaseNames[i], Status: "unknown"}
		accs[i] = &huntPhaseAcc{map[string]bool{}, map[string]bool{},
			map[string]bool{}, map[string]bool{}, map[string]bool{},
			map[string]bool{}}
	}
	phaseIdx := map[string]int{}
	for i, k := range phaseStepKeys {
		phaseIdx[k] = i
	}
	// Backend steps that are not one of the 7 phases still count
	// as liveness; they are folded into their nearest phase and
	// the fold is named in the live lines.
	alias := map[string]string{"browse": "discover", "api": "hunt",
		"diff": "validate", "plan": "hunt", "proxy": "discover",
		"correlate": "report"}
	reconDone, crawlDone, otherDone := map[string]bool{}, map[string]bool{}, map[string]bool{}
	reconRun, crawlRun := map[string]bool{}, map[string]bool{}

	if f, err := os.Open(filepath.Join(dir, events.FileName)); err == nil {
		p.EventsPresent = true
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var ev events.Event
			if json.Unmarshal([]byte(line), &ev) != nil {
				p.Malformed++
				continue
			}
			p.EventCount++
			if ev.Ts.After(p.LastEventAt) {
				p.LastEventAt = ev.Ts
			}
			step := ev.Step
			if a, ok := alias[step]; ok {
				step = a
			}
			i, ok := phaseIdx[step]
			if !ok {
				continue
			}
			ph := &p.Phases[i]
			acc := accs[i]
			ph.Events++
			if !ev.Ts.IsZero() && ev.Ts.After(ph.LastAt) {
				ph.LastAt = ev.Ts
			}
			if ev.Detail != "" {
				ph.LastDetail = lane2Redact(ev.Detail)
			}
			tool := toolBase(ev.Item)
			switch ev.Type {
			case events.TypePhase:
				switch ev.Verdict {
				case "running", "done", "skipped", "failed":
					ph.Status = ev.Verdict
				}
			case events.TypeToolStart:
				if tool != "" {
					acc.toolsRunning[tool] = true
					if ph.Key == "discover" {
						switch huntToolClass(tool) {
						case "recon":
							reconRun[tool] = true
						case "crawl":
							crawlRun[tool] = true
						}
					}
				}
			case events.TypeToolDone:
				if tool != "" {
					delete(acc.toolsRunning, tool)
					acc.toolsDone[tool] = true
					if ev.Exit != nil && *ev.Exit != 0 {
						acc.toolsFailed[tool] = true
					}
					if ph.Key == "discover" {
						delete(reconRun, tool)
						delete(crawlRun, tool)
						switch huntToolClass(tool) {
						case "recon":
							reconDone[tool] = true
						case "crawl":
							crawlDone[tool] = true
						default:
							otherDone[tool] = true
						}
					}
				}
			case events.TypeHunterStart:
				if ev.Item != "" {
					acc.huntersRunning[ev.Item] = true
				}
			case events.TypeHunterDone:
				if ev.Item != "" {
					delete(acc.huntersRunning, ev.Item)
					if ev.Verdict == "skipped" {
						acc.huntersSkipped[ev.Item] = true
					} else {
						acc.huntersDone[ev.Item] = true
					}
				}
			case events.TypeRequestSent:
				ph.Requests++
			case events.TypePayloadSent:
				ph.Payloads++
			case events.TypeValidateVerdict:
				switch ev.Verdict {
				case "confirmed":
					ph.VerdictConfirmed++
				case "rejected":
					ph.VerdictRejected++
				default:
					ph.VerdictOther++
				}
			}
		}
		f.Close()
	}
	for i := range p.Phases {
		ph := &p.Phases[i]
		acc := accs[i]
		ph.ToolsRunning = sortedKeys(acc.toolsRunning)
		ph.ToolsDone = len(acc.toolsDone)
		ph.ToolsFailed = len(acc.toolsFailed)
		ph.HuntersRunning = sortedKeys(acc.huntersRunning)
		ph.HuntersDone = len(acc.huntersDone)
		ph.HuntersSkipped = len(acc.huntersSkipped)
		// Status truth order: a running tool/hunter beats a stale
		// done flag; a done checkpoint/artifact beats queued;
		// events without either mean the phase was touched.
		switch {
		case len(ph.ToolsRunning) > 0 || len(ph.HuntersRunning) > 0:
			ph.Status = "running"
		case ph.Status == "done" || ph.Status == "skipped" || ph.Status == "failed" || ph.Status == "running":
			// phase_change verdict stands
		case flags[i]:
			ph.Status = "done"
		default:
			// Events alone are not a running record: a finished
			// run's events would read running forever. No phase
			// record = unknown (event count stays in the line).
			ph.Status = "unknown"
		}
		if ph.Status == "running" && sum.RunDead {
			// NEXT24: dead process, unclosed records.
			ph.Status = "interrupted"
		}
	}
	p.ReconToolsDone, p.CrawlToolsDone = len(reconDone), len(crawlDone)
	p.OtherDiscoverToolsDone = len(otherDone)
	p.ReconToolsRunning = sortedKeys(reconRun)
	p.CrawlToolsRunning = sortedKeys(crawlRun)

	// --- funnel: funnel.json first, assets.json funnels fallback.
	funnels := map[string]discovery.Funnel{}
	// Discover writes discovery/funnel.json next to assets.json
	// (next-wave A path truth); legacy <run>/funnel.json second.
	for _, funnelPath := range []string{
		filepath.Join(dir, "discovery", "funnel.json"),
		filepath.Join(dir, "funnel.json"),
	} {
		if data, err := os.ReadFile(funnelPath); err == nil {
			var fj struct {
				Funnels map[string]discovery.Funnel `json:"funnels"`
			}
			if json.Unmarshal(data, &fj) == nil && len(fj.Funnels) > 0 {
				funnels, p.FunnelSource = fj.Funnels, "discovery/funnel.json"
				break
			}
		}
	}
	// Canonical resolver (next-wave A): discover writes
	// discovery/assets.json; reading <run>/assets.json here saw
	// an empty store on every real run.
	var assets discovery.AssetStore
	assetsOK := false
	if loaded, _, err := discovery.LoadAssetStore(dir); err == nil {
		assets = *loaded
		assetsOK = true
		if len(funnels) == 0 && len(assets.Funnels) > 0 {
			funnels, p.FunnelSource = assets.Funnels, "discovery/assets.json"
		}
		p.AssetLines = append(p.AssetLines, assets.AssetSummaryLine())
		for _, g := range assets.AssetGaps() {
			p.AssetLines = append(p.AssetLines, "asset gap: "+g)
		}
	} else {
		p.AssetLines = append(p.AssetLines, "asset store gap: "+err.Error())
	}
	if records, verify, corrupt, err := core.ReadCoverageLedger(dir); err == nil {
		p.LedgerLines = core.CoverageLedgerLines(records)
		if corrupt > 0 {
			p.LedgerLines = append(p.LedgerLines, fmt.Sprintf("coverage ledger: %d corrupt record line(s) skipped", corrupt))
		}
		if !verify.OK {
			p.LedgerLines = append(p.LedgerLines, fmt.Sprintf("coverage ledger hash chain BROKEN at record %d (%s)", verify.BrokenSeq, verify.Reason))
		}
	} else {
		p.LedgerLines = append(p.LedgerLines, "coverage ledger unreadable: "+err.Error())
	}
	if len(funnels) > 0 {
		p.FunnelPresent = true
		p.FunnelTools = len(funnels)
		statuses := make([]discovery.ToolStatus, 0, len(funnels))
		for tool, fn := range funnels {
			statuses = append(statuses, discovery.ToolStatus{
				Tool: tool, Ran: true, Funnel: fn,
				Feed: discovery.ToolFeedLabel(tool)})
			if fn.DeadEnd() {
				p.DeadEnds++
			}
			p.OrphanParsed += fn.Parsed
			p.Orphaned += fn.Orphaned
		}
		p.FunnelLines = RenderFunnelLines(statuses)
	}

	// --- coverage + graph counters.
	if data, err := os.ReadFile(filepath.Join(dir, "coverage.json")); err == nil {
		if json.Unmarshal(data, &p.Coverage) == nil {
			p.CoveragePresent = true
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "graph.json")); err == nil {
		var g discovery.Graph
		if json.Unmarshal(data, &g) == nil {
			p.GraphPresent = true
			p.GraphNodes, p.GraphEdges = len(g.Nodes), len(g.Edges)
		}
	}

	// --- distinct candidates/confirmed/rejected (dedup by ID,
	// falling back to module|url|title when ID is empty).
	distinct := func(ids []string) int {
		seen := map[string]bool{}
		for _, id := range ids {
			seen[id] = true
		}
		return len(seen)
	}
	var candIDs, confIDs, rejIDs []string
	for _, c := range sum.CandidatesArr {
		k := c.ID
		if k == "" {
			k = c.Module + "|" + c.URL + "|" + c.Title
		}
		candIDs = append(candIDs, k)
	}
	for _, c := range sum.Findings {
		k := c.ID
		if k == "" {
			k = c.Module + "|" + c.URL + "|" + c.Title
		}
		confIDs = append(confIDs, k)
	}
	for _, r := range sum.RejectedArr {
		rejIDs = append(rejIDs, r.ID+"|"+r.Reason)
	}
	p.CandidatesDistinct = distinct(candIDs)
	p.ConfirmedDistinct = distinct(confIDs)
	p.RejectedDistinct = distinct(rejIDs)

	// --- chain predicates from evidenced artifacts only.
	p.Predicates = huntChainPredicates(dir, assets, assetsOK, sum)
	p.PredicateCount = len(p.Predicates)
	tech := map[string]bool{}
	if p.Predicates["endpoint:graphql"] > 0 {
		tech["graphql"] = true
	}
	if p.Predicates["tech:cloud-hosted"] > 0 {
		tech["cloud-hosted"] = true
	}
	entry := "seed"
	if p.Predicates["inventory"] > 0 {
		entry = "inventory"
	}
	state := hunters.StoreState{
		Predicates: p.Predicates, Tech: tech, Sessions: sessions,
		Approve: map[string]bool{}, Entry: entry,
	}
	plans := hunters.PlanChains(state)
	for _, pl := range plans {
		if len(pl.Blocked) == 0 {
			p.ChainReady++
		} else {
			p.ChainBlocked++
		}
	}
	p.ChainLines = RenderChainLines(state)
	p.ChainsFile = LoadChainsFile(dir)
	p.Accounting = LoadAccounting(dir)
	// Lane strip: distinct hunters done per family (event truth),
	// not queued hops - the label in LaneLines says which.
	hDone, hSkipped, hRunning := accsHunters(accs)
	p.LaneLines, p.FamilyLines = huntFamilyLines(p.Phases, hDone, hSkipped, hRunning)
	return p
}

// huntPhaseAcc holds distinct tool/hunter sets for one phase.
type huntPhaseAcc struct {
	toolsRunning   map[string]bool
	toolsDone      map[string]bool
	toolsFailed    map[string]bool
	huntersRunning map[string]bool
	huntersDone    map[string]bool
	huntersSkipped map[string]bool
}

// accsHunters flattens per-phase hunter sets for family lines.
func accsHunters(accs []*huntPhaseAcc) (done, skipped, running map[string]bool) {
	done, skipped, running = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range accs {
		for k := range a.huntersDone {
			done[k] = true
		}
		for k := range a.huntersSkipped {
			skipped[k] = true
		}
		for k := range a.huntersRunning {
			running[k] = true
		}
	}
	return
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// huntFamilyLines renders per-family hunter coverage: distinct
// hunters done/skipped/running over the family registry total.
// The denominator is the full 121-hunter registry - shrinking it
// to make coverage look bigger is exactly the lie this prevents.
func huntFamilyLines(_ []HuntPhaseLive, done, skipped, running map[string]bool) (lane, family []string) {
	contracts, err := hunters.HunterContracts()
	famOf := map[string]string{}
	totals := map[string]int{}
	if err == nil {
		for _, c := range contracts {
			famOf[c.ID] = c.Family
			famOf[strings.ToLower(c.Slug)] = c.Family
			totals[c.Family]++
		}
	}
	count := func(set map[string]bool) map[string]int {
		out := map[string]int{}
		for id := range set {
			fam := famOf[id]
			if fam == "" {
				fam = famOf[strings.ToLower(id)]
			}
			if fam == "" {
				fam = "unattributed"
			}
			out[fam]++
		}
		return out
	}
	d, s, r := count(done), count(skipped), count(running)
	lane = []string{"lanes (distinct hunters done per family, event truth):"}
	for _, fam := range hunters.Families {
		lane = append(lane, fmt.Sprintf("%s: %d done / %d registry", fam, d[fam], totals[fam]))
		label := LabelDegraded
		if totals[fam] > 0 && d[fam] >= totals[fam] {
			label = LabelOK
		}
		family = append(family, fmt.Sprintf(
			"[%s] %s: %d/%d hunters done, %d skipped, %d running (distinct, events.jsonl)",
			label, fam, d[fam], totals[fam], s[fam], r[fam]))
	}
	if d["unattributed"]+s["unattributed"]+r["unattributed"] > 0 {
		family = append(family, fmt.Sprintf(
			"[%s] unattributed hunters: %d done, %d skipped, %d running (module slug not in registry - counted, never guessed)",
			LabelDegraded, d["unattributed"], s["unattributed"], r["unattributed"]))
	}
	return lane, family
}

// huntChainPredicates derives chain entry predicates ONLY from
// artifacts in the run dir. Anything not evidenced stays absent
// so PlanChains reports it BLOCKED with the predicate named.
func huntChainPredicates(dir string, assets discovery.AssetStore, assetsOK bool, sum Summary) map[string]int {
	pred := map[string]int{}
	seen := map[string]map[string]bool{}
	add := func(predicate, key string) {
		if seen[predicate] == nil {
			seen[predicate] = map[string]bool{}
		}
		if !seen[predicate][key] {
			seen[predicate][key] = true
			pred[predicate]++
		}
	}
	endpoints := assets.Endpoints
	if len(endpoints) == 0 {
		if inv, err := discovery.LoadInventory(dir); err == nil {
			endpoints = inv.Endpoints
		}
	}
	redirectParams := map[string]bool{"url": true, "redirect": true,
		"redirect_uri": true, "next": true, "return": true,
		"returnurl": true, "callback": true, "continue": true,
		"dest": true, "destination": true, "target": true, "link": true}
	for _, ep := range endpoints {
		host := strings.ToLower(ep.Subdomain)
		if host == "" {
			if u, err := url.Parse(ep.URL); err == nil {
				host = strings.ToLower(u.Hostname())
			}
		}
		key := host + " " + ep.Method + " " + ep.Path
		add("inventory", key)
		lp := strings.ToLower(ep.Path)
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "api" {
			add("endpoint:api", key)
		}
		if ep.Protocol == "graphql" || strings.Contains(lp, "graphql") {
			add("endpoint:graphql", key)
		}
		if strings.HasSuffix(lp, ".js") {
			add("endpoint:js", key)
		}
		if strings.HasSuffix(lp, ".xml") || strings.Contains(lp, "/xml") {
			add("endpoint:xml", key)
		}
		for _, frag := range []struct{ pred, frag string }{
			{"endpoint:upload", "upload"}, {"endpoint:oauth", "oauth"},
			{"endpoint:oauth", "authorize"}, {"endpoint:login", "login"},
			{"endpoint:login", "signin"}, {"endpoint:admin", "admin"},
			{"endpoint:reset", "reset"}, {"endpoint:reset", "forgot"},
		} {
			if strings.Contains(lp, frag.frag) {
				add(frag.pred, key)
			}
		}
		switch strings.ToUpper(ep.Method) {
		case "POST", "PUT", "PATCH", "DELETE":
			add("endpoint:state-changing", key)
		}
		for _, seg := range strings.Split(lp, "/") {
			if seg != "" && strings.Trim(seg, "0123456789") == "" {
				add("endpoint:object-id", key)
			}
		}
		for _, param := range ep.Params {
			pl := strings.ToLower(param)
			add("endpoint:param", key+"?"+pl)
			if redirectParams[pl] {
				add("endpoint:redirect-param", key+"?"+pl)
				add("endpoint:url-like-param", key+"?"+pl)
			}
			if pl == "id" || strings.HasSuffix(pl, "_id") || strings.HasSuffix(pl, "id") && len(pl) <= 8 {
				add("endpoint:object-id", key+"?"+pl)
			}
		}
	}
	// Hosts: dangling CNAME + front-end/cloud tech, assets only.
	claimable := []string{".github.io", ".herokuapp.com",
		".s3.amazonaws.com", ".azurewebsites.net", ".cloudfront.net",
		".fastly.net", ".netlify.app", ".surge.sh", ".bitbucket.io"}
	for _, h := range assets.Hosts {
		tech := strings.ToLower(strings.Join(h.Tech, " "))
		for _, cdn := range []string{"cloudflare", "akamai", "fastly", "cloudfront"} {
			if strings.Contains(tech, cdn) {
				add("host:front-end", h.Name)
			}
		}
		for _, cloud := range []string{"aws", "amazon", "azure", "gcp", "google cloud", "cloudfront", "s3"} {
			if strings.Contains(tech, cloud) {
				add("tech:cloud-hosted", h.Name)
			}
		}
		if strings.Contains(tech, "graphql") {
			add("tech:graphql", h.Name)
		}
		if h.InScope && !h.Live {
			for _, c := range h.CNAME {
				cl := strings.ToLower(strings.TrimSuffix(c, "."))
				for _, suf := range claimable {
					if strings.HasSuffix(cl, suf) {
						add("host:dangling-cname", h.Name)
					}
				}
			}
		}
	}
	// Candidates/findings: class predicates, distinct IDs. A
	// candidate evidences the entry predicate only - the chain
	// still has to confirm every hop in a real hunt.
	classOf := func(module, title string) []string {
		s := strings.ToLower(module + " " + title)
		var out []string
		rules := []struct {
			pred string
			any  []string
		}{
			{"candidate:ssrf", []string{"ssrf"}},
			{"candidate:stored-xss", []string{"stored xss", "stored-xss"}},
			{"candidate:xss", []string{"xss", "cross-site scripting"}},
			{"candidate:self-xss", []string{"self-xss", "self xss"}},
			{"candidate:sqli", []string{"sqli", "sql injection"}},
			{"candidate:idor", []string{"idor", "bola", "broken access"}},
			{"candidate:cors", []string{"cors"}},
			{"candidate:cache", []string{"cache poison", "web cache"}},
			{"candidate:smuggling", []string{"smuggling", "desync"}},
			{"candidate:jwt", []string{"jwt"}},
			{"candidate:secret", []string{"secret", "api key leak", "credential leak"}},
			{"candidate:open-redirect", []string{"open redirect", "open-redirect"}},
			{"candidate:takeover", []string{"takeover", "dangling cname"}},
			{"candidate:prototype-pollution", []string{"prototype pollution"}},
		}
		for _, r := range rules {
			for _, frag := range r.any {
				if strings.Contains(s, frag) {
					out = append(out, r.pred)
					break
				}
			}
		}
		return out
	}
	type candRow struct{ ID, Module, Title, URL string }
	var candRows []candRow
	for _, x := range sum.CandidatesArr {
		candRows = append(candRows, candRow{x.ID, x.Module, x.Title, x.URL})
	}
	for _, x := range sum.Findings {
		candRows = append(candRows, candRow{x.ID, x.Module, x.Title, x.URL})
	}
	for _, c := range candRows {
		k := c.ID
		if k == "" {
			k = c.Module + "|" + c.URL + "|" + c.Title
		}
		for _, predName := range classOf(c.Module, c.Title) {
			add(predName, k)
			if predName == "candidate:jwt" {
				add("token:jwt", k)
			}
		}
	}
	_ = assetsOK
	return pred
}

// LiveLines renders recon/crawl/hunt/validate live rows.
func (p HuntFlowProjection) LiveLines() []string {
	if !p.EventsPresent {
		return []string{fmt.Sprintf(
			"[%s] live event stream: no events.jsonl in %s - hunt not started or old run; nothing below is live",
			LabelBlocked, p.Dir)}
	}
	byKey := map[string]HuntPhaseLive{}
	for _, ph := range p.Phases {
		byKey[ph.Key] = ph
	}
	label := func(ph HuntPhaseLive) HonestLabel {
		if ph.Status == "done" || ph.Status == "running" {
			return LabelOK
		}
		return LabelDegraded
	}
	disc, hunt, val := byKey["discover"], byKey["hunt"], byKey["validate"]
	runWord := "running"
	if disc.Status == "interrupted" || hunt.Status == "interrupted" {
		runWord = "interrupted (pid dead)"
	}
	lines := []string{
		fmt.Sprintf("[%s] events.jsonl: %d events, %d malformed, last %s (counts distinct where named)",
			LabelOK, p.EventCount, p.Malformed, huntFlowTime(p.LastEventAt)),
		fmt.Sprintf("[%s] recon (%s): %d distinct tools done, %s %s, %d requests (step=discover, split by tool class)",
			label(disc), disc.Status, p.ReconToolsDone, runWord,
			huntFlowList(p.ReconToolsRunning), disc.Requests),
		fmt.Sprintf("[%s] crawl (%s): %d distinct tools done, %s %s, %d other discover tools done",
			label(disc), disc.Status, p.CrawlToolsDone, runWord,
			huntFlowList(p.CrawlToolsRunning), p.OtherDiscoverToolsDone),
		fmt.Sprintf("[%s] hunt (%s): %d distinct hunters done, %d skipped, %s %s, %d payloads, %d requests",
			label(hunt), hunt.Status, hunt.HuntersDone, hunt.HuntersSkipped, runWord,
			huntFlowList(hunt.HuntersRunning), hunt.Payloads, hunt.Requests),
		fmt.Sprintf("[%s] validate (%s): %d confirmed / %d rejected / %d other verdict events; distinct confirmed %d, rejected %d (findings/rejected files)",
			label(val), val.Status, val.VerdictConfirmed, val.VerdictRejected,
			val.VerdictOther, p.ConfirmedDistinct, p.RejectedDistinct),
		fmt.Sprintf("[%s] candidates: %d distinct (dedup by id) - candidates are not findings until validate confirms",
			LabelDegraded, p.CandidatesDistinct),
	}
	for _, ph := range p.Phases {
		if ph.LastDetail != "" && (ph.Status == "running" || ph.Key == "hunt" || ph.Key == "validate") {
			lines = append(lines, fmt.Sprintf("  %s last: %s", ph.Name, ph.LastDetail))
		}
	}
	return lines
}

// CoverageLines renders coverage.json + family coverage.
func (p HuntFlowProjection) CoverageLines() []string {
	var lines []string
	if !p.CoveragePresent {
		lines = append(lines, fmt.Sprintf(
			"[%s] coverage: no coverage.json in run dir - run discover first; endpoint coverage unknown, not zero",
			LabelBlocked))
	} else {
		c := p.Coverage
		testedLabel := LabelOK
		testedNote := ""
		if c.EndpointsTested == 0 && c.EndpointsFound > 0 {
			testedLabel = LabelDegraded
			testedNote = " - endpoints_tested not refreshed by hunt/validate yet, do not read as tested"
		}
		lines = append(lines,
			fmt.Sprintf("[%s] coverage: %d endpoints found (%d rows incl %d static), %d tested%s",
				testedLabel, c.EndpointsFound, c.EndpointsTotal,
				c.StaticAssets, c.EndpointsTested, testedNote),
			fmt.Sprintf("[%s] coverage: %d params, %d forms, %d roles measured, tools run %d missing %d",
				labelFor(c.ToolsMissing == 0), c.ParamsFound, c.FormsFound,
				c.RolesMeasured, c.ToolsRun, c.ToolsMissing))
		if c.Skipped != "" {
			lines = append(lines, fmt.Sprintf("[%s] coverage skipped: %s",
				LabelDegraded, lane2Redact(c.Skipped)))
		}
	}
	lines = append(lines, p.FamilyLines...)
	// Stage ledger + asset store: the same folded truth report
	// and the session book render. Capped with the remainder
	// counted, never silently dropped.
	ledger := append(append([]string{}, p.LedgerLines...), p.AssetLines...)
	const maxLedgerLines = 14
	for i, l := range ledger {
		if i >= maxLedgerLines {
			lines = append(lines, fmt.Sprintf("[%s] coverage ledger: +%d more stage/cell/asset gap line(s) in report coverage chapter",
				LabelDegraded, len(ledger)-maxLedgerLines))
			break
		}
		label := LabelDegraded
		if strings.Contains(l, ": tested -") {
			label = LabelOK
		}
		lines = append(lines, fmt.Sprintf("[%s] %s", label, lane2Redact(l)))
	}
	if len(ledger) == 0 {
		lines = append(lines, fmt.Sprintf(
			"[%s] coverage ledger: no ledger/asset state loaded - stage coverage unknown, not zero",
			LabelBlocked))
	}
	return lines
}

// FunnelDisplayLines renders the funnel with its honest header.
func (p HuntFlowProjection) FunnelDisplayLines() []string {
	if !p.FunnelPresent {
		return []string{fmt.Sprintf(
			"[%s] tool funnel: no funnel.json/assets.json funnels in run dir - tool output routing unproven for this run",
			LabelBlocked)}
	}
	label := LabelOK
	if p.DeadEnds > 0 {
		label = LabelDegraded
	}
	lines := []string{fmt.Sprintf(
		"[%s] tool funnel (%s): %d tools, %d dead-end, orphan %d/%d parsed",
		label, p.FunnelSource, p.FunnelTools, p.DeadEnds,
		p.Orphaned, p.OrphanParsed)}
	return append(lines, p.FunnelLines...)
}

// ChainDisplayLines renders the chain graph with honest header.
func (p HuntFlowProjection) ChainDisplayLines() []string {
	label := LabelDegraded
	if p.ChainReady > 0 {
		label = LabelOK
	}
	lines := []string{fmt.Sprintf(
		"[%s] chain graph: %d chains ready (no blocked precondition), %d blocked, %d distinct predicates evidenced, sessions %d - chains are hypotheses, impact only when every hop confirmed",
		label, p.ChainReady, p.ChainBlocked, p.PredicateCount, p.Sessions)}
	if p.Sessions < 2 {
		lines = append(lines, fmt.Sprintf(
			"[%s] session:pair chains blocked - %d stored session(s), capture test-a/test-b after target choice",
			LabelBlocked, p.Sessions))
	}
	return append(lines, p.ChainsFile.ChainFileLines(p.ChainLines)...)
}

func labelFor(ok bool) HonestLabel {
	if ok {
		return LabelOK
	}
	return LabelDegraded
}

func huntFlowList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	if len(items) > 6 {
		return strings.Join(items[:6], ",") + fmt.Sprintf(" +%d more", len(items)-6)
	}
	return strings.Join(items, ",")
}

func huntFlowTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format("15:04:05")
}

// GraphFlowInputFromProjection adapts the projection to the
// lane-2 graphs/flows screen input.
func (p HuntFlowProjection) GraphFlowInputFromProjection() GraphFlowInput {
	status := make([]string, len(p.Phases))
	for i, ph := range p.Phases {
		status[i] = ph.Status
	}
	return GraphFlowInput{
		Nodes: p.GraphNodes, Edges: p.GraphEdges,
		ToolsRun: p.Coverage.ToolsRun, ToolsMissing: p.Coverage.ToolsMissing,
		PhaseStatus:     status,
		ChainLines:      p.ChainDisplayLines(),
		LaneLines:       p.LaneLines,
		LiveLines:       p.LiveLines(),
		FunnelLines:     p.FunnelDisplayLines(),
		CoverageLines:   p.CoverageLines(),
		AccountingLines: p.Accounting.AccountingLines(12),
		GraphPresent:    p.GraphPresent,
	}
}

// BuildGraphFlowInput loads hunt-flow state for a run dir.
// Empty dir = no run selected: zero input, screen renders
// DEGRADED/BLOCKED, never invented counts.
func BuildGraphFlowInput(dir string, sessions int) GraphFlowInput {
	if strings.TrimSpace(dir) == "" {
		return GraphFlowInput{}
	}
	return LoadHuntFlow(dir, sessions).GraphFlowInputFromProjection()
}

// huntFlowLines is the live screen FLOW view addition: the same
// projection, read from the run dir the live model already
// tails. Called on flow-view render only.
func (m LiveModel) huntFlowLines() []string {
	p := LoadHuntFlow(m.dir, 0)
	lines := []string{"", "HUNT FLOW — live backend state (events/funnel/coverage/chains):"}
	lines = append(lines, p.LiveLines()...)
	lines = append(lines, p.FunnelDisplayLines()...)
	lines = append(lines, p.CoverageLines()...)
	chain := p.ChainDisplayLines()
	if len(chain) > 8 {
		chain = append(chain[:8], fmt.Sprintf("  ... %d more chain lines (graphs screen / `shikari chains`)", len(chain)-8))
	}
	lines = append(lines, chain...)
	lines = append(lines, p.Accounting.AccountingLines(6)...)
	return lines
}
