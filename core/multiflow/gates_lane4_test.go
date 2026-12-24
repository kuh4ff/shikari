package multiflow

import (
	"strings"
	"testing"
)

func TestParseGateTaxonomy(t *testing.T) {
	cases := []struct {
		gate     string
		kind     GateKind
		known    bool
		saveable bool
		perRun   bool
	}{
		{"", GateAuto, true, false, false},
		{"auto", GateAuto, true, false, false},
		{"manual", GateManual, true, false, false},
		{"session:own", GateSession, true, false, false},
		{"approve:payloads", GateApprove, true, true, false},
		{"approve:portscan", GateApprove, true, true, false},
		{"approve:dns", GateApprove, true, true, false},
		{"approve:bruteforce", GateApprove, true, false, true},
		{"approve:exploit", GateApprove, true, false, true},
		{"approve:offline-crack", GateApprove, true, false, true},
		{"approve:mail-send", GateApprove, true, false, true},
		{"approve:never-heard-of-it", GateApprove, false, false, true},
		{"sometimes", GateUnknown, false, false, false},
	}
	for _, tc := range cases {
		g := ParseGate(tc.gate)
		if g.Kind != tc.kind || g.Known != tc.known ||
			g.SaveableConsent != tc.saveable || g.PerRunOnly != tc.perRun {
			t.Fatalf("ParseGate(%q) = %+v, want kind=%s known=%v saveable=%v perRun=%v",
				tc.gate, g, tc.kind, tc.known, tc.saveable, tc.perRun)
		}
		if tc.kind == GateApprove && g.UserAction == "" {
			t.Fatalf("ParseGate(%q) no user action", tc.gate)
		}
	}
	// All 13 seeded classes classified known.
	for _, class := range []string{"payloads", "portscan", "dns", "bruteforce",
		"exploit", "replay", "network-enum", "offline-crack", "mail-send",
		"cloud-write", "extract", "secret-validation", "verify-secret"} {
		if g := ParseGate("approve:" + class); !g.Known {
			t.Fatalf("seeded approve class %s not in census table", class)
		}
	}
}

func TestAccountFlowsNoMissNoFakeRun(t *testing.T) {
	inputs := []FlowAccountInput{
		{FlowID: "a.auto", Tool: "a", Gate: "auto", ToolClass: "web-pipeline", TriggerSignals: []string{"host.live"}, JobDriven: true},
		{FlowID: "b.manual", Tool: "b", Gate: "manual", ManualReason: "credential-dumping", ToolClass: "catalog-only"},
		{FlowID: "c.wireless", Tool: "c", Gate: "manual", ManualReason: "raw-socket-admin", ToolClass: "wireless"},
		{FlowID: "d.network", Tool: "d", Gate: "approve:network-enum", ToolClass: "network", TriggerSignals: []string{"ip.resolved"}},
		{FlowID: "e.offline", Tool: "e", Gate: "auto", ToolClass: "offline-analysis", Phase: "offline", TriggerSignals: []string{"file.staged:repo"}},
		{FlowID: "f.catalog", Tool: "f", Gate: "auto", ToolClass: "catalog-only", TriggerSignals: []string{"host.live"}},
		{FlowID: "g.session", Tool: "g", Gate: "auto", ToolClass: "web-pipeline", Auth: "own-session", TriggerSignals: []string{"host.live"}},
		{FlowID: "h.key", Tool: "h", Gate: "auto", ToolClass: "web-pipeline", Keys: []string{"shodan"}, TriggerSignals: []string{"scope.root"}},
		{FlowID: "i.approve", Tool: "i", Gate: "approve:payloads", ToolClass: "web-pipeline", TriggerSignals: []string{"endpoint.reflecting"}},
		{FlowID: "j.superseded", Tool: "j", Gate: "manual", ManualReason: "superseded", SupersededBy: "gitleaks"},
		{FlowID: "k.ran", Tool: "k", Gate: "auto", ToolClass: "web-pipeline"},
		{FlowID: "l.observed", Tool: "l", Gate: "auto", ToolClass: "web-pipeline"},
		{FlowID: "a.auto", Tool: "a", Gate: "auto"}, // duplicate input collapses
	}
	records := []Record{
		{Job: Job{FlowID: "k.ran"}, State: StateRan},
		{Job: Job{FlowID: "l.observed"}, State: StateObserved, Reason: "observe:legacy-executes"},
		{Job: Job{FlowID: "b.manual"}, State: StateRan}, // anomaly: manual must not claim executed
	}
	ctx := AccountContext{HuntKind: "web", Signals: map[string]bool{"host.live": true, "scope.root": true},
		KeysKnown: true, PlatformKnown: true, WSLAvailable: true}
	accounts := AccountFlows(inputs, records, ctx)
	if len(accounts) != 12 {
		t.Fatalf("accounts = %d, want 12 distinct", len(accounts))
	}
	byID := map[string]FlowAccount{}
	for _, a := range accounts {
		byID[a.FlowID] = a
		if a.Executed && a.FlowID != "k.ran" {
			t.Fatalf("%s executed=true without ran/failed record: %+v", a.FlowID, a)
		}
	}
	want := map[string]State{
		"a.auto":   StateEligibleNoRecord, // signal present, no job: loud bug state
		"b.manual": StateManual, "c.wireless": StateManual,
		"d.network": StateNotApplicable, "e.offline": StateNotTriggered,
		"f.catalog": StateNotApplicable, "g.session": StateBlocked,
		"h.key": StateBlocked, "i.approve": StateBlocked,
		"j.superseded": StateSuperseded, "k.ran": StateRan,
		"l.observed": StateObserved,
	}
	for id, st := range want {
		if byID[id].State != st {
			t.Fatalf("%s state=%s reason=%s, want %s", id, byID[id].State, byID[id].Reason, st)
		}
	}
	// Approve blocker must not hide behind signal-absent:
	// both listed, approve is primary (hardest first).
	i := byID["i.approve"]
	if !strings.Contains(i.Reason, "approve-required:payloads") ||
		len(i.Blockers) < 2 {
		t.Fatalf("i.approve blockers=%v reason=%s", i.Blockers, i.Reason)
	}
	if byID["b.manual"].Jobs != 1 || !strings.Contains(strings.Join(byID["b.manual"].Blockers, ","), "anomaly") {
		t.Fatalf("manual anomaly not named: %+v", byID["b.manual"])
	}
	byState, executed := AccountSummary(accounts)
	if executed != 1 || byState[StateManual] != 2 {
		t.Fatalf("summary executed=%d byState=%v", executed, byState)
	}
}

func TestAccountProducerMissingAndUnverified(t *testing.T) {
	inputs := []FlowAccountInput{
		{FlowID: "x.staged", Tool: "x", Gate: "auto", ToolClass: "offline-analysis",
			TriggerSignals: []string{"file.staged:apk"}, ProducerMissing: []string{"file.staged:apk"}},
		{FlowID: "y.wsl", Tool: "y", Gate: "auto", ToolClass: "web-pipeline", Platform: "wsl",
			TriggerSignals: []string{"host.live"}},
	}
	accounts := AccountFlows(inputs, nil, AccountContext{
		Signals: map[string]bool{"host.live": true}}) // platform unknown
	if accounts[0].State != StateProducerMissing {
		t.Fatalf("x.staged = %+v", accounts[0])
	}
	if accounts[1].State != StateBlocked ||
		!strings.Contains(accounts[1].Reason, "blocked-unverified") {
		t.Fatalf("y.wsl = %+v, want blocked-unverified not fake pass/bug", accounts[1])
	}
}

func TestValidateVariantTable(t *testing.T) {
	if problems := ValidateVariantTable(AllVariants()); len(problems) != 0 {
		t.Fatalf("real table problems: %v", problems)
	}
	bad := []Variant{
		{FlowID: "a.x", Tool: "a", TriggerKinds: []string{"host.live"}, Supersedes: []string{"b.y"}},
		{FlowID: "b.y", Tool: "b", TriggerKinds: []string{"host.live"}, Supersedes: []string{"a.x"}},
		{FlowID: "a.x", Tool: "a", Gate: "sometimes"},
		{FlowID: "c.z", Tool: "c", Gate: "manual", TriggerKinds: []string{"host.live"}, Cost: 500},
		{FlowID: "d.w", Tool: "d", Gate: "approve:unknown-class", TriggerKinds: []string{"host.live"}, Supersedes: []string{"nope.flow"}},
	}
	joined := strings.Join(ValidateVariantTable(bad), "\n")
	for _, want := range []string{"duplicate", "cycle", "unknown gate", "manual gate",
		"cost 500", "not in census table", "supersedes unknown", "no trigger kinds"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("problems missing %q:\n%s", want, joined)
		}
	}
}

func TestSupersedeTransitiveClosure(t *testing.T) {
	// A > B > C, only direct edges declared: A running must
	// supersede queued C too (hand-listed transitive edges
	// are what gets forgotten at 586 rows).
	variants := []Variant{
		{FlowID: "t.a", Tool: "t", TriggerKinds: []string{"go"}, Priority: 30, Supersedes: []string{"t.b"}},
		{FlowID: "t.b", Tool: "t", TriggerKinds: []string{"go"}, Priority: 20, Supersedes: []string{"t.c"}},
		{FlowID: "t.c", Tool: "t", TriggerKinds: []string{"go"}, Priority: 10},
	}
	w := New(variants, Options{})
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f1"})
	w.Run(func(Job) Result { return Result{} })
	states := map[string]State{}
	for _, r := range w.Records() {
		states[r.Job.FlowID] = r.State
	}
	if states["t.a"] != StateRan || states["t.b"] != StateSuperseded || states["t.c"] != StateSuperseded {
		t.Fatalf("states = %v", states)
	}
	// Late C job after A ran: superseded at enqueue.
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f2"})
	found := false
	for _, r := range w.Records() {
		if r.Job.FlowID == "t.c" && r.State == StateSuperseded &&
			strings.Contains(r.Reason, "superseded-by:t.a") {
			found = true
		}
	}
	if !found {
		t.Fatalf("late t.c not superseded-by t.a: %v", w.Records())
	}
}
