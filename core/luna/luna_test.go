package luna

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Planted canaries: if any of these strings survives the gate, the ship
// is blocked. Values are fake and shaped like real secrets.
const (
	canaryKey    = "sk-canary1234567890abcdef"
	canaryJWT    = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	canaryCookie = "sessionid=canarycookievalue123456"
	canaryEmail  = "victim.canary@example.com"
	canaryPhone  = "9876543210"
	canaryPass   = "password=canarypass123"
	canaryBearer = "Bearer canarybearertoken123456"
)

var canaries = []string{canaryKey, canaryJWT, "canarycookievalue123456",
	canaryEmail, canaryPhone, "canarypass123", "canarybearertoken123456"}

func assertNoCanary(t *testing.T, where, s string) {
	t.Helper()
	for _, c := range canaries {
		if strings.Contains(s, c) {
			t.Fatalf("CANARY LEAK in %s: %q survived gate in %q", where, c, s)
		}
	}
}

// Gate canary: every hook payload, planted secret in every free-text
// field, must come out clean. This is the ship-blocker test.
func TestGateCanaryEveryHook(t *testing.T) {
	poison := strings.Join([]string{canaryKey, canaryJWT, canaryCookie,
		canaryEmail, canaryPhone, canaryPass, canaryBearer}, " ")
	g := NewGate()
	payloads := map[string]any{
		"H1-plan":     PlanInput{TargetID: poison, InScopeHosts: []string{"a.example.com"}, TechHints: []string{poison}, CoverageGaps: []string{poison}}.Scrub(),
		"H2-explain":  ExplainInput{FindingClass: "idor", Host: "a.example.com", EvidenceSummary: poison, ValidatorSignals: []string{poison}}.Scrub(),
		"H3-coverage": CoverageInput{Cells: []CoverageCell{{Host: poison, Family: "xss"}}}.Scrub(),
		"H4-chain":    ChainInput{Findings: []ChainNode{{ID: "F1", Class: poison, Host: "a.example.com"}}}.Scrub(),
		"H5-dup":      DupInput{Findings: []DupNode{{ID: "F1", Title: poison, Class: "xss", Host: "a.example.com"}}}.Scrub(),
		"H6-report":   ReportInput{TargetID: "t1", Findings: []string{poison}}.Scrub(),
		"H7-test":     map[string]string{"ping": poison},
	}
	for hook, p := range payloads {
		out, err := g.Prepare(hook, p)
		if err != nil {
			t.Fatalf("%s: Prepare error: %v", hook, err)
		}
		assertNoCanary(t, hook, string(out))
	}
	// Audit log holds only redacted copies.
	for _, e := range g.Audit() {
		assertNoCanary(t, "audit:"+e.Hook, e.Payload)
	}
	if len(g.Audit()) != len(payloads) {
		t.Fatalf("audit entries = %d, want %d", len(g.Audit()), len(payloads))
	}
	// Headers: deny-list dropped by construction, allowlist scrubbed.
	h := ScrubHeaders(map[string]string{
		"Cookie": canaryCookie, "Authorization": canaryBearer,
		"X-Api-Key": canaryKey, "Content-Type": "text/html", "Server": poison,
	})
	raw, _ := json.Marshal(h)
	assertNoCanary(t, "headers", string(raw))
	if _, ok := h["Cookie"]; ok {
		t.Fatal("Cookie header survived allowlist")
	}
	if h["Content-Type"] != "text/html" {
		t.Fatal("allowlisted Content-Type dropped")
	}
}

func TestStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	m := NewMachine(Config{})
	if m.State() != StateUnconfigured {
		t.Fatalf("empty config = %s, want UNCONFIGURED", m.State())
	}
	if !strings.Contains(m.PanelLine(), "not set up") {
		t.Fatalf("UNCONFIGURED panel line: %q", m.PanelLine())
	}
	cfg := Config{Endpoint: "https://relay.example.com/v1", Key: canaryKey, Model: "m1", Enabled: true}
	if got := m.SetConfig(cfg); got != StateUnreachable {
		t.Fatalf("configured untested = %s, want UNREACHABLE (never READY on config alone)", got)
	}
	if s, _ := m.DoctorLine(); s == "PASS" {
		t.Fatal("doctor PASS on config presence alone")
	}
	if got := m.RecordTest(false, "dns", now); got != StateUnreachable {
		t.Fatalf("failed test = %s, want UNREACHABLE", got)
	}
	if !strings.Contains(m.PanelLine(), "unreachable") || !strings.Contains(m.PanelLine(), "dns") {
		t.Fatalf("UNREACHABLE panel line: %q", m.PanelLine())
	}
	if got := m.RecordTest(true, "", now); got != StateReady {
		t.Fatalf("passed test = %s, want READY", got)
	}
	if s, _ := m.DoctorLine(); s != "PASS" {
		t.Fatalf("doctor after real PASS = %s", s)
	}
	// Config change drops READY.
	cfg.Model = "m2"
	if got := m.SetConfig(cfg); got != StateUnreachable {
		t.Fatalf("config change = %s, want UNREACHABLE", got)
	}
	m.RecordTest(true, "", now)
	if got := m.TurnOff(); got != StateOff {
		t.Fatalf("TurnOff = %s, want OFF", got)
	}
	if !strings.Contains(m.PanelLine(), "OFF") {
		t.Fatalf("OFF panel line: %q", m.PanelLine())
	}
	// Test result while OFF cannot resurrect READY.
	if got := m.RecordTest(true, "", now); got != StateOff {
		t.Fatalf("RecordTest while OFF = %s, want OFF", got)
	}
	if got := m.TurnOn(); got != StateUnreachable {
		t.Fatalf("TurnOn = %s, want UNREACHABLE (fresh test required)", got)
	}
	// Key never rendered back.
	if strings.Contains(fmt.Sprintf("%+v", m.Config()), canaryKey) {
		t.Fatal("Config() leaks key")
	}
}

func TestCompilerRejectReasons(t *testing.T) {
	plan := PlanOutput{Steps: []PlanStep{
		{Hunter: "idor", Host: "a.example.com", ParamClass: "id", Rationale: "ok"},
		{Hunter: "idor", Host: "evil.other.com", ParamClass: "id", Rationale: "oos"},
		{Hunter: "nope-hunter", Host: "a.example.com", ParamClass: "id"},
		{Hunter: "idor", Host: "a.example.com", ParamClass: "id", Rationale: "dup"},
		{Hunter: "exploit-rce", Host: "a.example.com", ParamClass: "cmd"},
		{Hunter: "xss", Host: "a.example.com", ParamClass: "q"},
		{Hunter: "", Host: "a.example.com", ParamClass: "q"},
	}}
	env := CompileEnv{
		InScope:      func(h string) bool { return strings.HasSuffix(h, ".example.com") },
		HunterExists: func(id string) bool { return id == "idor" || id == "xss" || id == "exploit-rce" },
		NeedsApprove: func(id string) bool { return id == "exploit-rce" },
		MaxSteps:     1,
	}
	q := Compile(plan, "t1", env, time.Now())
	want := []struct {
		compiler string
		reason   RejectReason
	}{
		{"accepted", ""},
		{"rejected", RejectOutOfScope},
		{"rejected", RejectUnknownHunter},
		{"rejected", RejectDuplicate},
		{"rejected", RejectApproveRequired},
		{"rejected", RejectOverBudget},
		{"rejected", RejectSchemaInvalid},
	}
	if len(q.Steps) != len(want) {
		t.Fatalf("steps = %d, want %d (rejected steps stay visible)", len(q.Steps), len(want))
	}
	for i, w := range want {
		s := q.Steps[i]
		if s.Compiler != w.compiler || s.RejectReason != w.reason {
			t.Errorf("step %d = %s/%q, want %s/%q", i, s.Compiler, s.RejectReason, w.compiler, w.reason)
		}
		if s.Provenance.Source != "luna" || s.Provenance.Engine == "" {
			t.Errorf("step %d missing provenance: %+v", i, s.Provenance)
		}
	}
	if q.Steps[4].ApproveClass != ApproveNeedsHuman {
		t.Error("exploitation-class step not marked needs-approve")
	}
	if acc := q.Accepted(); len(acc) != 1 || acc[0].Hunter != "idor" {
		t.Fatalf("Accepted() = %+v, want only the idor step", acc)
	}
	raw, err := q.Marshal()
	if err != nil || !strings.Contains(string(raw), `"generated_by": "luna"`) {
		t.Fatalf("queue marshal: %v %s", err, raw)
	}
	// Fail closed: no scope checker = everything out-of-scope.
	q2 := Compile(plan, "t1", CompileEnv{}, time.Now())
	for _, s := range q2.Steps {
		if s.Compiler == "accepted" {
			t.Fatal("step accepted with no scope checker (must fail closed)")
		}
	}
}

func TestProvenanceAndSeverityGuard(t *testing.T) {
	// Luna prose claiming severity/confirmed must not survive as engine
	// lines, and output structs have no severity/confirmed field at all.
	out, err := ParseExplainOutput([]byte(`{"markdown":"Severity: P1\nCVSS: 9.8\nConfirmed: yes\nImpact: total takeover\nThis class of bug lets one user read another record."}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Severity:", "CVSS:", "Confirmed:", "Impact:"} {
		if strings.Contains(out.Markdown, bad) {
			t.Fatalf("Luna severity line survived: %q in %q", bad, out.Markdown)
		}
	}
	if out.Provenance.Label() != "Luna suggested - engine: pending" {
		t.Fatalf("provenance label = %q", out.Provenance.Label())
	}
	// Garbage / wrong schema discarded.
	if _, err := ParsePlanOutput([]byte("not json at all")); err == nil {
		t.Fatal("garbage plan accepted")
	}
	if _, err := ParsePlanOutput([]byte(`{"steps":[]}`)); err == nil {
		t.Fatal("empty plan accepted")
	}
	// Invented coverage cell / chain link / dup pair rejected.
	covIn := CoverageInput{Cells: []CoverageCell{{Host: "a.example.com", Family: "xss"}}}
	if _, err := ParseCoverageOutput([]byte(`{"order":[{"host":"invented.com","family":"xss"}]}`), covIn); err == nil {
		t.Fatal("invented coverage cell accepted")
	}
	chainIn := ChainInput{Findings: []ChainNode{{ID: "F1"}}}
	if _, err := ParseChainOutput([]byte(`{"links":[{"from_id":"F1","to_id":"F99"}]}`), chainIn); err == nil {
		t.Fatal("chain link to unknown finding accepted")
	}
}

// Mock Luna server: valid, invalid schema, garbage, 429, timeout.
// Hunt must never block and raw garbage must never reach a parser as
// accepted output.
func mockLuna(t *testing.T, handler http.HandlerFunc) (*Client, *Machine) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	m := NewMachine(Config{Endpoint: srv.URL, Key: canaryKey, Model: "mock", Enabled: true})
	c := NewClient(m, NewGate())
	c.sleep = func(time.Duration) {}
	return c, m
}

func chatReply(content string) string {
	raw, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": content}}},
	})
	return string(raw)
}

func TestMockLunaValidAndTestConnection(t *testing.T) {
	c, m := mockLuna(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+canaryKey {
			t.Errorf("auth header wrong")
		}
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		// Gate proof: payload content carries no canary even though the
		// hook input was poisoned (scrubbed before Ask in real flow;
		// here we poison and rely on gate whole-payload pass).
		assertNoCanary(t, "wire", req.Messages[1].Content)
		fmt.Fprint(w, chatReply(`{"steps":[{"hunter":"idor","host":"a.example.com","param_class":"id","rationale":"try"}]}`))
	})
	if st := c.TestConnection(context.Background()); st != StateReady {
		t.Fatalf("TestConnection = %s, want READY", st)
	}
	raw, err := c.Ask(context.Background(), "H1-plan",
		PlanInput{TargetID: "t " + canaryKey, InScopeHosts: []string{"a.example.com"}}.Scrub())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ParsePlanOutput(raw)
	if err != nil || len(plan.Steps) != 1 {
		t.Fatalf("plan = %+v err %v", plan, err)
	}
	if m.State() != StateReady {
		t.Fatalf("state after good call = %s", m.State())
	}
}

func TestMockLunaFailures(t *testing.T) {
	// 429 then demotion to UNREACHABLE with class.
	c, m := mockLuna(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if st := c.TestConnection(context.Background()); st != StateUnreachable {
		t.Fatalf("429 test = %s, want UNREACHABLE", st)
	}
	if _, cls := m.LastTest(); cls != string(ErrRate429) {
		t.Fatalf("error class = %q, want http-429", cls)
	}
	// Ask while not READY refuses without network.
	if _, err := c.Ask(context.Background(), "H1-plan", PlanInput{}); ClassOf(err) != ErrNotReady {
		t.Fatalf("Ask while UNREACHABLE err = %v, want not-ready", err)
	}
	// Garbage reply: schema error, demoted, nothing raw accepted.
	c2, m2 := mockLuna(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "total garbage not json")
	})
	if st := c2.TestConnection(context.Background()); st != StateUnreachable {
		t.Fatalf("garbage test = %s, want UNREACHABLE", st)
	}
	if _, cls := m2.LastTest(); cls != string(ErrSchema) {
		t.Fatalf("garbage class = %q, want schema", cls)
	}
	// OFF / UNCONFIGURED: TestConnection touches no network.
	off := NewMachine(Config{Endpoint: "http://127.0.0.1:1", Key: "k", Model: "m", Enabled: false})
	if st := NewClient(off, NewGate()).TestConnection(context.Background()); st != StateOff {
		t.Fatalf("OFF test = %s, want OFF", st)
	}
	unc := NewMachine(Config{})
	if st := NewClient(unc, NewGate()).TestConnection(context.Background()); st != StateUnconfigured {
		t.Fatalf("UNCONFIGURED test = %s", st)
	}
}

func TestMockLunaTimeout(t *testing.T) {
	c, m := mockLuna(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, chatReply(`{"ok":true}`))
	})
	c.timeout = 50 * time.Millisecond
	start := time.Now()
	st := c.TestConnection(context.Background())
	if st != StateUnreachable {
		t.Fatalf("timeout test = %s, want UNREACHABLE", st)
	}
	if _, cls := m.LastTest(); cls != string(ErrTimeout) {
		t.Fatalf("timeout class = %q, want timeout", cls)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout path blocked too long - hunt must not stall")
	}
}
