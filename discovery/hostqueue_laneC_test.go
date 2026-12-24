package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Lane C multi-host fixture: wildcard scope, clones, hyphen
// tokens, OOS-listed host inside the wildcard, dead host,
// duplicate enum rows. Every live in-scope host must queue
// prioritised with budget; OOS/dead listed, never queued.
func laneCFixture() ([]SubdomainResult, Inventory, *core.Scope) {
	results := []SubdomainResult{
		{Name: "example.com", Live: true, Status: 200, URL: "https://example.com", Title: "Home", Tech: []string{"nginx"}, Sources: []string{"seed"}},
		{Name: "www.example.com", Live: true, Status: 200, URL: "https://www.example.com", Title: "Home", Tech: []string{"nginx"}, Sources: []string{"subfinder"}},
		{Name: "app2.example.com", Live: true, Status: 200, URL: "https://app2.example.com", Title: "Home", Tech: []string{"nginx"}, Sources: []string{"assetfinder"}},
		{Name: "admin.example.com", Live: true, Status: 403, URL: "https://admin.example.com", Title: "Admin", Tech: []string{"WordPress"}, Sources: []string{"subfinder"}},
		{Name: "api.example.com", Live: true, Status: 200, URL: "http://api.example.com", Title: "API", Tech: []string{"GraphQL"}, Sources: []string{"subfinder"}},
		{Name: "API.example.com.", Live: true, Status: 200, URL: "https://api.example.com", Title: "API", Tech: []string{"GraphQL"}, Sources: []string{"findomain"}},
		{Name: "staging-01.example.com", Live: true, Status: 200, URL: "https://staging-01.example.com", Title: "Stage", Sources: []string{"amass"}},
		{Name: "dev.example.com", Live: true, Status: 200, URL: "https://dev.example.com", Title: "Dev", Sources: []string{"subfinder"}},
		{Name: "internal.example.com", Live: true, Status: 200, URL: "https://internal.example.com", Sources: []string{"subfinder"}},
		{Name: "dead.example.com", Live: false, Sources: []string{"subfinder"}},
		{Name: "evil.other.com", Live: true, Status: 200, URL: "https://evil.other.com", Sources: []string{"subfinder"}},
	}
	inv := Inventory{Target: "example.com"}
	for _, h := range []string{"example.com", "www.example.com", "app2.example.com"} {
		inv.Endpoints = append(inv.Endpoints, Endpoint{Subdomain: h, Method: "GET", Path: "/", URL: "https://" + h + "/"})
	}
	inv.Endpoints = append(inv.Endpoints,
		Endpoint{Subdomain: "api.example.com", Method: "GET", Path: "/api/search", URL: "https://api.example.com/api/search?q=1", Params: []string{"q"}, Kind: "api"},
		Endpoint{Subdomain: "admin.example.com", Method: "GET", Path: "/login", URL: "https://admin.example.com/login", Auth: true},
		Endpoint{Subdomain: "evil.other.com", Method: "GET", Path: "/canary", URL: "https://evil.other.com/canary"},
	)
	scope := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"},
		OutOfScope: []string{"internal.example.com"}, RateLimitPerSec: 5}
	return results, inv, scope
}

func TestLaneCHostQueueAllLiveInScope(t *testing.T) {
	results, inv, scope := laneCFixture()
	q := BuildHostQueue(results, inv, scope, 1000, 5)
	// distinct: 11 rows, api duplicated -> 10 distinct hosts
	if q.Discovered != 10 {
		t.Fatalf("discovered distinct %d want 10", q.Discovered)
	}
	queued := map[string]HostQueueEntry{}
	var order []string
	sum := 0
	for _, h := range q.Hosts {
		queued[h.Host] = h
		order = append(order, h.Host)
		sum += h.Budget
		if h.Budget <= 0 {
			t.Fatalf("host %s starved budget %d", h.Host, h.Budget)
		}
		if h.RateShare <= 0 || h.RateShare > 5 {
			t.Fatalf("host %s rate share %.2f outside aggregate", h.Host, h.RateShare)
		}
	}
	// 7 live in-scope: apex,www,app2,admin,api,staging-01,dev
	if len(q.Hosts) != 7 {
		t.Fatalf("queued %d want 7: %v", len(q.Hosts), order)
	}
	for _, banned := range []string{"internal.example.com", "dead.example.com", "evil.other.com"} {
		if _, ok := queued[banned]; ok {
			t.Fatalf("banned host queued: %s", banned)
		}
	}
	if len(q.OutOfScope) != 2 || len(q.NotLive) != 1 {
		t.Fatalf("oos=%d notlive=%d want 2/1", len(q.OutOfScope), len(q.NotLive))
	}
	if sum > 1000 || q.BudgetAssigned != sum {
		t.Fatalf("budget sum %d assigned %d exceeds total", sum, q.BudgetAssigned)
	}
	// prioritised: admin/api/staging/dev all before www
	pos := map[string]int{}
	for i, h := range order {
		pos[h] = i
	}
	for _, hi := range []string{"admin.example.com", "api.example.com", "staging-01.example.com", "dev.example.com"} {
		if pos[hi] > pos["www.example.com"] {
			t.Fatalf("priority order %v: %s after www", order, hi)
		}
	}
	// clones dedup-reduced but still queued with budget
	if q.DedupReduced == 0 {
		t.Fatalf("clone hosts must dedup-reduce: %+v", q.Hosts)
	}
	// api duplicate merged, https base preferred, sources union
	api := queued["api.example.com"]
	if api.Base != "https://api.example.com" || len(api.Sources) < 2 {
		t.Fatalf("api merge base=%s sources=%v", api.Base, api.Sources)
	}
	if q.ApexOnly || q.Warning != "" {
		t.Fatalf("wildcard scope must not warn apex-only: %q", q.Warning)
	}
	// interleave: first 6 rows cover 6 distinct hosts (cap fairness)
	rows := InterleaveEndpoints(inv, q)
	if len(rows) != len(inv.Endpoints) {
		t.Fatalf("interleave dropped rows %d/%d", len(rows), len(inv.Endpoints))
	}
	seen := map[string]bool{}
	for _, ep := range rows[:6] {
		seen[endpointHost(ep)] = true
	}
	if len(seen) < 5 {
		t.Fatalf("interleave first rows cover %d hosts, want >=5: %v", len(seen), rows[:6])
	}
	// bases prioritised, one per host, https only for api
	bases := LiveInScopeBases(results, scope)
	joined := strings.Join(bases, " ")
	if strings.Contains(joined, "http://api.example.com") || strings.Contains(joined, "internal") || strings.Contains(joined, "evil") {
		t.Fatalf("bases leak/duplicate: %v", bases)
	}
	if len(bases) != 7 {
		t.Fatalf("bases %d want 7: %v", len(bases), bases)
	}
	// candidates counted per host, OOS separate
	q.CountCandidatesByHost([]core.Candidate{
		{URL: "https://api.example.com/api/search?q=1"},
		{URL: "https://evil.other.com/canary"},
	})
	for _, h := range q.Hosts {
		if h.Host == "api.example.com" && h.Candidates != 1 {
			t.Fatalf("api candidates %d want 1", h.Candidates)
		}
	}
	// write + load roundtrip
	dir := t.TempDir()
	if err := WriteHostQueue(dir, q); err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(filepath.Join(dir, "host-coverage.md"))
	if err != nil || !strings.Contains(string(md), "OUT-OF-SCOPE listed, never tested") {
		t.Fatalf("host-coverage.md missing oos ledger: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "host-queue.json")); err != nil {
		t.Fatal(err)
	}
	t.Logf("order=%v budgetSum=%d clusters=%d reduced=%d", order, sum, q.Clusters, q.DedupReduced)
}

func TestLaneCApexOnlyScopeWarnsAndQueuesApexOnly(t *testing.T) {
	results, inv, _ := laneCFixture()
	apex := &core.Scope{Target: "example.com", RateLimitPerSec: 5}
	q := BuildHostQueue(results, inv, apex, 1000, 5)
	if len(q.Hosts) != 1 || q.Hosts[0].Host != "example.com" {
		t.Fatalf("apex-only queued %+v want apex only", q.Hosts)
	}
	if !q.ApexOnly || !strings.Contains(q.Warning, "APEX-ONLY SCOPE") ||
		!strings.Contains(q.Warning, "*.example.com") ||
		!strings.Contains(q.Warning, "NOT hunted") {
		t.Fatalf("apex-only warning missing/weak: %q", q.Warning)
	}
	// nil scope fail-closed
	q2 := BuildHostQueue(results, inv, nil, 1000, 5)
	if len(q2.Hosts) != 0 {
		t.Fatalf("nil scope queued %d hosts, want 0", len(q2.Hosts))
	}
}

func TestLaneCFairPageOrderCoversAllOrigins(t *testing.T) {
	var eps []Endpoint
	for i := 0; i < 10; i++ {
		eps = append(eps, Endpoint{Subdomain: "example.com", Method: "GET",
			Path: "/p", URL: "https://example.com/p"})
	}
	for _, h := range []string{"admin.example.com", "api.example.com", "dev.example.com"} {
		eps = append(eps, Endpoint{Subdomain: h, Method: "GET", Path: "/", URL: "https://" + h + "/"})
	}
	order := fairPageOrder(eps)
	if len(order) != len(eps) {
		t.Fatalf("order %d want %d", len(order), len(eps))
	}
	seen := map[string]bool{}
	for _, idx := range order[:4] {
		seen[endpointHost(eps[idx])] = true
	}
	if len(seen) != 4 {
		t.Fatalf("first 4 page slots cover %d origins want 4", len(seen))
	}
}

func TestLaneCLoadSubdomainResults(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"target":"example.com","subdomains":[{"name":"api.example.com","live":true,"status":200,"url":"https://api.example.com"}]}`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "subdomains.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSubdomainResults(dir)
	if err != nil || len(got) != 1 || got[0].Name != "api.example.com" {
		t.Fatalf("load got=%+v err=%v", got, err)
	}
	if _, err := LoadSubdomainResults(t.TempDir()); err == nil {
		t.Fatal("missing subdomains.json must error, not invent hosts")
	}
}
