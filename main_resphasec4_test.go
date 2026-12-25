// Resilience Phase C C4b tests (DESIGN.md §6 C4): cmdHunt
// classifies the target from the discovery artifacts (§5.2)
// and threads the class to the WAF Sessions
// (opts.WAFTargetType) and the strategy engine (eng.Plan).
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/targettype"
)

// TestHuntClassifiesTarget: a fake inventory (blog routes) plus a
// WordPress fingerprint must classify as content-blog. The
// classification step itself is checked directly (plan file
// written + eng.Plan.Class correct + returned class), and the
// full cmdHunt run must write the same plan file AND thread the
// class into the WAF audit trail: the sqli-deep Session's
// bypass record carries target_type content-blog, which only
// happens when the payloads block sets opts.WAFTargetType from
// the classified plan (before C4 it stayed unset — "unknown").
func TestHuntClassifiesTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A fake WAF on the query string: a bare quote 403s
		// ("Access Denied" — the WAF-block marker), anything
		// else answers 200. The double-encoded quote passes
		// (no bare quote after one decode) — so the sqli
		// error probe triggers exactly one bypass attempt.
		for _, vals := range r.URL.Query() {
			for _, v := range vals {
				if strings.Contains(v, "'") {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte("Access Denied"))
					return
				}
			}
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n  - POST\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[
		{"subdomain":"127.0.0.1","method":"GET","path":"/blog","url":"` + srv.URL + `/blog","auth_required":false,"source":"test","protocol":"rest"},
		{"subdomain":"127.0.0.1","method":"GET","path":"/blog/post-1","url":"` + srv.URL + `/blog/post-1","auth_required":false,"source":"test","protocol":"rest"},
		{"subdomain":"127.0.0.1","method":"GET","path":"/blog/search","url":"` + srv.URL + `/blog/search","params":["q"],"auth_required":false,"source":"test","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("fingerprint.json", []byte(`{"Server": "WordPress 6.4"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// The classification step itself, directly: a real engine
	// (embedded profiles) must get its Plan set in place, and
	// the plan file must land in the run dir.
	eng, _, err := buildStrategyEngine(nil, ".")
	if err != nil {
		t.Fatalf("buildStrategyEngine: %v", err)
	}
	if eng == nil {
		t.Fatal("buildStrategyEngine returned a nil engine (profiles unavailable?)")
	}
	class := classifyHuntTarget(".", "127.0.0.1", eng)
	if class != "content-blog" {
		t.Fatalf("classifyHuntTarget = %q, want content-blog (blog routes + WordPress fingerprint)", class)
	}
	if eng.Plan == nil || eng.Plan.Class != "content-blog" {
		t.Fatalf("eng.Plan = %+v, want Class content-blog", eng.Plan)
	}
	eng.Close()
	if p, err := targettype.LoadPlan("."); err != nil || p.Class != "content-blog" {
		t.Fatalf("targettype-plan.json after the direct step = %+v (err %v), want content-blog", p, err)
	}

	// The full hunt must re-classify (same class) and thread it
	// to the WAF Sessions: the sqli-deep bypass record in
	// strategy.json carries target_type content-blog.
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--target", "127.0.0.1", "--payloads", "--approve", "payloads"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	p, err := targettype.LoadPlan(".")
	if err != nil {
		t.Fatalf("targettype-plan.json missing after cmdHunt: %v", err)
	}
	if p.Class != "content-blog" {
		t.Fatalf("plan.Class after cmdHunt = %q, want content-blog", p.Class)
	}
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json missing after cmdHunt: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	found := false
	for _, rec := range recs {
		tool, _ := rec["tool"].(string)
		tt, _ := rec["target_type"].(string)
		if tool == "sqli-deep" && tt == "content-blog" {
			found = true
		}
		if tool == "sqli-deep" && tt == "unknown" {
			t.Errorf("sqli-deep audit record still target_type unknown: %v", rec)
		}
	}
	if !found {
		t.Errorf("no sqli-deep audit record with target_type content-blog in strategy.json (%d records) — opts.WAFTargetType was not threaded", len(recs))
	}
}
