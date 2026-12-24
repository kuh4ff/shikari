package cachepoison

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectPoison(t *testing.T) {
	cases := []struct {
		name, probe, after, before string
		want                       bool
	}{
		{"hit poisoned", "x SHIKARI-MARKER x", "x SHIKARI-MARKER x", "clean", true},
		{"miss not reflected", "clean", "clean", "clean", false},
		{"miss baseline dirty", "x SHIKARI-MARKER x", "x SHIKARI-MARKER x", "x SHIKARI-MARKER x", false},
		{"miss not cached", "x SHIKARI-MARKER x", "clean", "clean", false},
	}
	for _, tc := range cases {
		if got := detectPoison(spec.Marker, tc.probe, tc.after, tc.before); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	var mu sync.Mutex
	cachedByKey := map[string]string{}
	canonicalHit := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/poison", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := r.URL.RawQuery
		if key == "" {
			canonicalHit = true
		}
		w.Header().Set("Cache-Control", "public, max-age=60")
		if v := r.Header.Get(poisonHeader); v != "" {
			cachedByKey[key] = `{"cached":"` + v + `"}`
			_, _ = w.Write([]byte(cachedByKey[key]))
			return
		}
		if cachedByKey[key] != "" {
			_, _ = w.Write([]byte(cachedByKey[key]))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/poison", URL: srv.URL + "/api/poison"},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if canonicalHit {
		t.Fatal("canonical URL must never be probed (shared-cache poisoning)")
	}
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_web-cache-poisoning" || cd.Severity != "Medium" || cd.ID != "EV-PSW11-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the poisoning")
	}
}

func TestHunterRunGatedOff(t *testing.T) {
	spec.SetPayloadsApproved(false)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/poison", URL: "http://127.0.0.1/api/poison"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	got, skips := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 0 || len(skips) == 0 {
		t.Fatalf("gated-off run must send nothing and skip with reason, got %v %v", got, skips)
	}
}
