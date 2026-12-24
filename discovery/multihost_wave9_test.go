package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// Phase 5 lab: multi-host wildcard sim. Planted bug surface on
// non-apex api host must be queued first-class; OOS canary host
// listed, never queued/tested; apex-only scope stays apex-only.
func TestWave9Phase5MultiHostSurface(t *testing.T) {
	st := NewAssetStore("example.com")
	hosts := []HostAsset{
		{Name: "example.com", Live: true, Status: 200, Title: "Home", Tech: []string{"nginx"}},
		{Name: "api.example.com", Live: true, Status: 200, Title: "API", Tech: []string{"GraphQL", "PHP"}},
		{Name: "admin.example.com", Live: true, Status: 403, Title: "Admin", Tech: []string{"WordPress"}},
		{Name: "www.example.com", Live: true, Status: 200, Title: "Home", Tech: []string{"nginx"}},
		{Name: "app2.example.com", Live: true, Status: 200, Title: "Home", Tech: []string{"nginx"}},
		{Name: "dead.example.com", Live: false},
		{Name: "evil.other.com", Live: true, Status: 200, Title: "Canary"},
	}
	for _, h := range hosts {
		st.AddHost(h)
	}
	// planted reflection surface on non-apex api host; canary on OOS
	st.AddEndpoint(Endpoint{Subdomain: "api.example.com", Method: "GET", Path: "/search", URL: "https://api.example.com/search?q=1", Params: []string{"q"}})
	st.AddEndpoint(Endpoint{Subdomain: "evil.other.com", Method: "GET", Path: "/canary", URL: "https://evil.other.com/canary"})
	// same-template hosts share endpoint paths
	for _, hn := range []string{"example.com", "www.example.com", "app2.example.com"} {
		st.AddEndpoint(Endpoint{Subdomain: hn, Method: "GET", Path: "/", URL: "https://" + hn + "/"})
	}
	scope := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, RateLimitPerSec: 5}
	plan := PlanMultiHost(st, scope, 1000, 5)
	if len(plan.Hosts) != 5 {
		t.Fatalf("live in-scope hosts %d want 5: %+v", len(plan.Hosts), plan.Hosts)
	}
	// OOS canary: listed, never queued
	if len(plan.OutOfScope) != 1 || plan.OutOfScope[0] != "evil.other.com" {
		t.Fatalf("oos %v want [evil.other.com]", plan.OutOfScope)
	}
	for _, hp := range plan.Hosts {
		if hp.Host == "evil.other.com" || hp.Host == "dead.example.com" {
			t.Fatalf("oos/not-live host queued: %+v", hp)
		}
		if hp.Budget <= 0 {
			t.Fatalf("host %s starved budget %d", hp.Host, hp.Budget)
		}
	}
	// budgets under global cap
	sum := 0
	for _, hp := range plan.Hosts {
		sum += hp.Budget
	}
	if sum > 1000 {
		t.Fatalf("budget sum %d exceeds global 1000", sum)
	}
	// prioritisation: admin/api before www
	order := []string{}
	for _, hp := range plan.Hosts {
		order = append(order, hp.Host)
	}
	if !(order[0] == "admin.example.com" || order[0] == "api.example.com") {
		t.Fatalf("priority order %v want admin/api first", order)
	}
	// api host routes include graphql tech routing + hunter chains
	var api *HostPlan
	modes := map[string]string{}
	for i := range plan.Hosts {
		modes[plan.Hosts[i].Host] = plan.Hosts[i].Mode
		if plan.Hosts[i].Host == "api.example.com" {
			api = &plan.Hosts[i]
		}
	}
	if api == nil || !strings.Contains(strings.Join(api.Routes, ","), "graphql") {
		t.Fatalf("api routes %v want graphql routing", api)
	}
	// cross-host dedup: same template reduced, but still queued
	reduced := 0
	for _, m := range modes {
		if m == "dedup-reduced" {
			reduced++
		}
	}
	if reduced == 0 {
		t.Fatalf("same-template hosts must dedup-reduce: %v", modes)
	}
	// mid-hunt discovery auto-queue + OOS rejection
	queued, _ := plan.QueueNewHost(HostAsset{Name: "staging.example.com", Live: true, Status: 200}, scope, nil)
	if !queued {
		t.Fatal("mid-hunt staging host must auto-queue")
	}
	queued, reason := plan.QueueNewHost(HostAsset{Name: "evil2.other.com", Live: true, Status: 200}, scope, nil)
	if queued || !strings.Contains(reason, "never tested") {
		t.Fatalf("oos mid-hunt queued=%v reason=%q", queued, reason)
	}
	// apex-only scope stays apex-only
	apexScope := &core.Scope{Target: "example.com", RateLimitPerSec: 5}
	apexPlan := PlanMultiHost(st, apexScope, 1000, 5)
	for _, hp := range apexPlan.Hosts {
		if hp.Host != "example.com" {
			t.Fatalf("apex-only scope queued subdomain %s", hp.Host)
		}
	}
	// TUI grid
	grid := RenderMultiHostGrid(plan, map[string]string{"api.example.com": "hunting"})
	joined := strings.Join(grid, "\n")
	if !strings.Contains(joined, "api.example.com") || !strings.Contains(joined, "OUT-OF-SCOPE") {
		t.Fatalf("grid missing host/oos:\n%s", joined)
	}
	t.Logf("order=%v budgetSum=%d reduced=%d", order, sum, reduced)
}
