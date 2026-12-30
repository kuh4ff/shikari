package share_link

import (
	"fmt"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

func twinInventory(base string) discovery.Inventory {
	paths := []string{
		"/api/chats", "/api/chats/101", "/api/chats/102",
		"/api/connectors", "/api/files/201/download",
		"/share/seeded-share-token", "/share/clean-token",
		"/share/expired-share-token", "/share/clean-expired-token",
		"/share/revoked-share-token", "/share/clean-revoked-token",
	}
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, p := range paths {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: p, URL: base + p,
			Protocol: "rest", Source: "twin",
		})
	}
	return inv
}

func testClient() (*core.Client, *core.Scope) {
	// NEXT112: lab loopback fixture core ke loopback sanity
	// cap (MaxLoopbackRatePerSec) par hai. Pehle 100/s tha;
	// har wave presentations/variants badhata gaya aur har
	// APIWrite/Replay/Creation test sainkadon paced request
	// bhejta hai, isliye 466-test package 30m timeout me
	// phans gaya (APIWrite ~9.7s, Replay ~4.9s, Creation
	// ~2.9s -- sab gate pacing, handler delay 0). Ye sirf
	// apni machine ke httptest/twin lab ki baat hai: bahari
	// host ka hard cap MaxExternalRatePerSec (5/s) core me
	// waisa hi hai, scope rate use kabhi paar nahi karta.
	// Coverage/assertion ek bhi kam nahi -- wahi requests,
	// wahi controls, sirf lab pacing tez.
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: core.MaxLoopbackRatePerSec, AllowedMethods: []string{"GET", "HEAD", "POST"}}
	return core.NewClient(scope), scope
}

func twinSessions() []core.Session {
	return []core.Session{
		{Role: "test-a", Target: "127.0.0.1", Cookie: "twin-session=twin-a"},
		{Role: "test-b", Target: "127.0.0.1", Cookie: "twin-session=twin-b"},
	}
}

// NEXT30: the dedicated hunter on the muse.ai-profile twin:
// seeded creep confirmed-ready (two-signal + clean control),
// clean links rejected, raw token nowhere, write probe ran 0
// without approve.
func TestNext30ShareHunterTwinProof(t *testing.T) {
	srv := twin.New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, scope := testClient()
	cands, rep := Run(c, twinInventory("http://"+addr), scope, twinSessions(), Options{})
	t.Logf("links=%d angles=%d candidates=%d high=%d needsReview=%d rejected=%d writeRan=%d matrix=%v skips=%v",
		rep.ShareLinks, rep.AnglesTested, rep.Candidates, rep.HighConfidence,
		rep.NeedsReview, rep.RejectedAngles, rep.WriteProbesRan, rep.Matrix, rep.Skips)
	for _, cd := range cands {
		t.Logf("%s %s %s conf=%s proof=%s", cd.ID, cd.Title, cd.URL, cd.Confidence, cd.Proof)
	}
	if rep.ShareLinks != 6 {
		t.Errorf("share links = %d, want 6 distinct own links", rep.ShareLinks)
	}
	if rep.WriteProbesRan != 0 {
		t.Errorf("write probes ran %d without approve, want 0", rep.WriteProbesRan)
	}
	if rep.AnglesTested != rep.RejectedAngles+rep.Candidates {
		t.Errorf("angles %d != rejected %d + candidates %d (dedup hisaab toota)",
			rep.AnglesTested, rep.RejectedAngles, rep.Candidates)
	}
	angles := map[string]int{}
	for _, cd := range cands {
		angles[proofToken(cd.Proof, "angle=")]++
		if cd.Module != Module || cd.Confidence != "High" {
			t.Errorf("candidate %s module/conf = %s/%s, want share_link/High (two-signal+control)", cd.ID, cd.Module, cd.Confidence)
		}
		if !strings.Contains(cd.Proof, "control:pass") {
			t.Errorf("candidate %s control not pass: %s", cd.ID, cd.Proof)
		}
		for _, raw := range []string{"seeded-share-token", "clean-token", "expired-share-token", "revoked-share-token"} {
			if strings.Contains(cd.URL, raw) || strings.Contains(cd.Proof, raw) {
				t.Errorf("candidate %s leaks raw share token %q", cd.ID, raw)
			}
		}
		if strings.Contains(strings.ToLower(cd.Title+cd.Proof), "(candidate)") {
			t.Errorf("candidate %s carries demotion label", cd.ID)
		}
	}
	for _, want := range []string{"extra-scope-fields", "token-replay-list",
		"token-replay-cross-object", "read-link-edit-surface",
		"expired-link-live", "revoked-link-live"} {
		if angles[want] == 0 {
			t.Errorf("angle %s produced no candidate; angles=%v", want, angles)
		}
	}
	if rep.HighConfidence != rep.Candidates || rep.NeedsReview != 0 {
		t.Errorf("high=%d needsReview=%d candidates=%d, want all high on seeded twin",
			rep.HighConfidence, rep.NeedsReview, rep.Candidates)
	}
	// Matrix: guest + test-a + test-b recorded per link.
	joined := strings.Join(rep.Matrix, "\n")
	if !strings.Contains(joined, "guest=200") || !strings.Contains(joined, "test-a=") || !strings.Contains(joined, "test-b=") {
		t.Errorf("matrix incomplete: %s", joined)
	}
}

// NEXT30: clean-only inventory mints nothing — guest reading
// the shared object is intended scope, not a finding.
func TestNext30ShareHunterCleanOnlyZero(t *testing.T) {
	srv := twin.New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	base := "http://" + addr
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/chats", URL: base + "/api/chats"},
		{Method: "GET", Path: "/api/chats/102", URL: base + "/api/chats/102"},
		{Method: "GET", Path: "/share/clean-token", URL: base + "/share/clean-token"},
		{Method: "GET", Path: "/share/clean-expired-token", URL: base + "/share/clean-expired-token"},
	}}
	c, scope := testClient()
	cands, rep := Run(c, inv, scope, twinSessions(), Options{})
	if len(cands) != 0 || rep.Candidates != 0 {
		t.Fatalf("clean-only minted %d candidates: %+v", len(cands), cands)
	}
	if rep.RejectedAngles != rep.AnglesTested || rep.AnglesTested == 0 {
		t.Errorf("angles=%d rejected=%d, want all tested angles rejected-clean", rep.AnglesTested, rep.RejectedAngles)
	}
}

// NEXT30: no share link in inventory = named skip, never clean.
func TestNext30ShareHunterNoLinkNamedSkip(t *testing.T) {
	c, scope := testClient()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/chats/{id}/share", URL: "http://127.0.0.1:9/api/chats/{id}/share"},
	}}
	cands, rep := Run(c, inv, scope, nil, Options{})
	if len(cands) != 0 || rep.ShareLinks != 0 {
		t.Fatalf("template row treated as link: %+v", cands)
	}
	if !strings.Contains(strings.Join(rep.Skips, " "), "no own share link") {
		t.Errorf("skip not named: %v", rep.Skips)
	}
}

// NEXT30: approve-gated write probe — with approve it runs
// (lab twin, stateless) and the edit candidate gains the
// write-accepted signal; without, ran 0 (twin proof above).
func TestNext30ShareWriteProbeApproveGate(t *testing.T) {
	srv := twin.New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, scope := testClient()
	cands, rep := Run(c, twinInventory("http://"+addr), scope, twinSessions(), Options{ApproveWrite: true})
	if rep.WriteProbesRan != 2 {
		t.Fatalf("write probes ran %d with approve, want exactly 2 (seeded edit surface + NEXT38 clean-link POST control)", rep.WriteProbesRan)
	}
	found := false
	for _, cd := range cands {
		if proofToken(cd.Proof, "angle=") == "read-link-edit-surface" &&
			strings.Contains(cd.Proof, "write accepted") {
			found = true
		}
	}
	if !found {
		t.Errorf("edit candidate lacks write-accepted signal: %+v", cands)
	}
}

// NEXT30: validate reconfirm re-measures from inventory and
// carries the control marker; a vanished link fails closed.
func TestNext30ShareReconfirm(t *testing.T) {
	srv := twin.New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, scope := testClient()
	inv := twinInventory("http://" + addr)
	cands, _ := Run(c, inv, scope, twinSessions(), Options{})
	if len(cands) == 0 {
		t.Fatal("no candidates to reconfirm")
	}
	for _, cd := range cands {
		ok, reason := Reconfirm(c, inv, scope, cd)
		if !ok || !strings.Contains(reason, "control:") {
			t.Errorf("reconfirm %s ok=%v reason=%s", cd.ID, ok, reason)
		}
	}
	empty := discovery.Inventory{Target: "127.0.0.1"}
	if ok, reason := Reconfirm(c, empty, scope, cands[0]); ok || !strings.Contains(reason, "not reproduced") {
		t.Errorf("empty-inventory reconfirm ok=%v reason=%s, want fail-closed", ok, reason)
	}
	fmt.Println("reconfirmed", len(cands))
}
