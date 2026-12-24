package main

import (
	"os"
	"strings"
	"testing"

	"shikari/core"
)

// next2 needs-review triage: measured no-impact rows demote
// info-advisory; validate partition must not park them.
func TestNext2NeedsReviewTriage(t *testing.T) {
	g := newRegistryGate(nil)
	hpp := core.Candidate{ID: "EV-BC20-001", Module: "bc_http-parameter-pollution",
		URL: "https://example.com/api/x?id=1&id=2", Proof: "param id duplicated, behaviour diff"}
	ok, why := g.evaluateReconfirm(hpp, "bc", "reproduced diff")
	if ok || !strings.HasPrefix(why, "info-advisory:") {
		t.Errorf("hpp no-semantic: ok=%v why=%q want info-advisory", ok, why)
	}
	proto := core.Candidate{ID: "EV-BC33-001", Module: "bc_prototype-pollution",
		URL: "https://example.com/a.js", Proof: "sink: merge; static surface only — pollution unproven"}
	ok, why = g.evaluateReconfirm(proto, "bc", "reproduced: merge sink")
	if ok || !strings.HasPrefix(why, "info-advisory:") {
		t.Errorf("proto static: ok=%v why=%q want info-advisory", ok, why)
	}
	if validateNeedsReviewReason("info-advisory: measured diff, no impact") {
		t.Error("info-advisory must not partition needs-review")
	}
}

// next2 discover sequencing + identity live wire (wiring
// pins, same style as LaneB wiring tests).
func TestNext2SequencingAndIdentityWire(t *testing.T) {
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(mainSrc)
	hak := strings.Index(s, `"hakrawler", 2`)
	car := strings.Index(s, `"cariddi", 3`)
	gos := strings.Index(s, `"gospider", 1`)
	if hak < 0 || car < 0 || gos < 0 || !(hak < car && car < gos) {
		t.Errorf("crawl order hak=%d car=%d gos=%d want hak<car<gos (gospider last)", hak, car, gos)
	}
	if !strings.Contains(s, `[]string{"waybackurls", "gau"}`) {
		t.Error("archive order must be waybackurls before gau")
	}
	if !strings.Contains(s, `sched.Mark("gxss", "running"`) ||
		!strings.Contains(s, "shardEnd(n4tool") {
		t.Error("scheduler shard coverage marks missing")
	}
	sessSrc, err := os.ReadFile("cmd_sessions.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sessSrc), "VerifyDistinctIdentities(iprobe") {
		t.Error("identity A!=B live wire missing in liveCheckSessions")
	}
}
