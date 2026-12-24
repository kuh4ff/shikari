// Aggressive-mode tests (cred-lane Batch 6, DESIGN.md §4.1).
// Aggression is depth: an aggressive run exercises more payload
// classes per point (bigger per-point sample, bigger per-run cap)
// than a normal run on the same inventory — asserted here on the
// stats, not on a headline count. These tests run against the
// local vulnServer fixture, never a live target.
package pack

import (
	"fmt"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func aggressiveTestInventory(srvURL string) discovery.Inventory {
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, p := range []struct {
		path string
		parm string
	}{
		{"/reflect", "q"}, {"/redir", "next"}, {"/crlf", "h"}, {"/sql", "id"},
		{"/ssti", "name"}, {"/cache", ""}, {"/hop", "q"}, {"/ldap", "q"},
		{"/nosql", "q"}, {"/ssi", "q"}, {"/xpath", "q"},
	} {
		ep := discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: p.path, URL: srvURL + p.path}
		if p.parm != "" {
			ep.Params = []string{p.parm}
		}
		inv.Endpoints = append(inv.Endpoints, ep)
	}
	return inv
}

// An aggressive payload run loads more magic payloads per class
// (ProbeSample 25 vs 5) and records the aggression state in the
// stats; a normal run keeps the old numbers.
func TestAggressivePayloadProbeDeeper(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := aggressiveTestInventory(srv.URL)

	_, normal, _ := RunPayloadProbe(c, inv, scope, vendor, true)
	_, agg, _ := RunPayloadProbeOpts(c, inv, scope, vendor, true, core.RunOptions{Aggressive: true})
	if normal.ProbeSample != 5 || agg.ProbeSample != 25 {
		t.Fatalf("ProbeSample normal/aggressive = %d/%d, want 5/25", normal.ProbeSample, agg.ProbeSample)
	}
	if normal.Aggressive || !agg.Aggressive {
		t.Fatal("stats.Aggressive must be false normally, true aggressive")
	}
	// 9 mapped magic classes x ProbeSample: 45 normal, 225 aggressive.
	if normal.MagicPayloadsLoaded != 45 {
		t.Fatalf("normal MagicPayloadsLoaded = %d, want 45 (9 classes x 5)", normal.MagicPayloadsLoaded)
	}
	if agg.MagicPayloadsLoaded != 225 {
		t.Fatalf("aggressive MagicPayloadsLoaded = %d, want 225 (9 classes x 25)", agg.MagicPayloadsLoaded)
	}
}

// The aggressive deep cap is 5x the normal cap: on an inventory
// with enough clean points to pass the normal SQLIDeepCap (1200),
// the normal run reports the cap and stops early, while the
// aggressive run sends strictly more probes and does not report
// the 1200 cap. (Clean points cost ~23 probes each; 60 points
// need ~1380.)
func TestAggressiveSQLIDeepCapRaised(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	// 60 DISTINCT endpoints: hunt-surface ordering collapses
	// duplicate inventory rows (Lane C root-cause), so identical
	// rows would be one surface cell, not 60 points.
	for i := 0; i < 60; i++ {
		path := fmt.Sprintf("/sql%d", i)
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: path,
			URL: srv.URL + path, Params: []string{"id"},
		})
	}
	_, normal, nskips := RunSQLIDeep(c, inv, scope, true, "")
	_, agg, askips := RunSQLIDeepOpts(c, inv, scope, true, "", core.RunOptions{Aggressive: true})
	capped := func(skips []string) bool {
		for _, s := range skips {
			if strings.Contains(s, "cap reached (1200)") {
				return true
			}
		}
		return false
	}
	if !capped(nskips) {
		t.Fatalf("normal SQLi deep run must hit the 1200 cap on 60 points (probes=%d skips=%v)", normal.Probes, nskips)
	}
	if capped(askips) {
		t.Fatalf("aggressive SQLi deep run must not hit the 1200 cap (probes=%d skips=%v)", agg.Probes, askips)
	}
	if agg.Probes <= normal.Probes {
		t.Fatalf("aggressive probes %d must exceed normal probes %d", agg.Probes, normal.Probes)
	}
}

// The Opts wrappers must not change normal behaviour: the plain
// runners delegate to the Opts variants with a zero RunOptions.
func TestAggressiveOptsWrappersMatchNormal(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := aggressiveTestInventory(srv.URL)

	_, a, _ := RunCRLFDeep(c, inv, scope, true)
	_, b, _ := RunCRLFDeepOpts(c, inv, scope, true, core.RunOptions{})
	if a.Probes != b.Probes || a.Points != b.Points {
		t.Fatalf("RunCRLFDeep vs Opts mismatch: %+v vs %+v", a, b)
	}
	_, c1, _ := RunHPPDeep(c, inv, scope, true)
	_, c2, _ := RunHPPDeepOpts(c, inv, scope, true, core.RunOptions{})
	if c1.Probes != c2.Probes || c1.Points != c2.Points {
		t.Fatalf("RunHPPDeep vs Opts mismatch: %+v vs %+v", c1, c2)
	}
	_, d1, _ := RunPostProbe(c, inv, scope, vendor, true)
	_, d2, _ := RunPostProbeOpts(c, inv, scope, vendor, true, core.RunOptions{})
	if d1.ProbesSent != d2.ProbesSent || d1.Points != d2.Points {
		t.Fatalf("RunPostProbe vs Opts mismatch: %+v vs %+v", d1, d2)
	}
}
