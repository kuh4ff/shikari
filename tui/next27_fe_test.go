package tui

// NEXT27-FE frontend audit regressions: reachability
// preflight classification, NOT PROBED truth surfaces,
// WSL-on-Linux gate truth, no-candidates report generation.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReachabilityLabTwinNext27(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // SPA/WAF shell still answers
	}))
	defer srv.Close()
	r := ProbeReachability("127.0.0.1", srv.URL)
	if !r.Reachable || r.Status != 403 {
		t.Fatalf("lab twin reachable=%v status=%d detail=%q", r.Reachable, r.Status, r.Detail)
	}
	if !strings.Contains(r.ReachabilityLine(), "OK") {
		t.Fatalf("line: %q", r.ReachabilityLine())
	}
}

func TestReachabilityDNSFailNext27(t *testing.T) {
	r := ProbeReachability("unreachable.invalid", "")
	if r.Reachable || r.Reason != "dns" {
		t.Fatalf("dns-fail: reachable=%v reason=%q detail=%q", r.Reachable, r.Reason, r.Detail)
	}
	if !strings.Contains(r.ReachabilityLine(), "UNREACHABLE") {
		t.Fatalf("line: %q", r.ReachabilityLine())
	}
}

func TestReachabilityConnectFailNext27(t *testing.T) {
	// Closed loopback port: connect refused, not DNS.
	r := ProbeReachability("127.0.0.1", "http://127.0.0.1:1")
	if r.Reachable || r.Reason != "connect" {
		t.Fatalf("connect-fail: reachable=%v reason=%q detail=%q", r.Reachable, r.Reason, r.Detail)
	}
}

func writeExchanges(t *testing.T, dir string, rows []string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "exchanges.jsonl"),
		[]byte(strings.Join(rows, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNotProbedTruthNext27(t *testing.T) {
	dir := t.TempDir()
	var rows []string
	for i := 0; i < 40; i++ {
		rows = append(rows, fmt.Sprintf(`{"id":"e%d","status":0,"error":"dns fail"}`, i))
	}
	writeExchanges(t, dir, rows)
	s := LoadSummary(dir)
	if s.Exchanges != 40 || s.ExchangesAnswered != 0 || s.ExchangesError != 40 {
		t.Fatalf("counts %d/%d/%d", s.Exchanges, s.ExchangesAnswered, s.ExchangesError)
	}
	if !strings.Contains(s.NotProbedLine(), "NOT PROBED") ||
		!strings.Contains(s.NotProbedLine(), "NOT a clean result") {
		t.Fatalf("not-probed line: %q", s.NotProbedLine())
	}
	if !strings.Contains(s.PlainText(), "NOT PROBED") {
		t.Fatalf("plain text missing NOT PROBED:\n%s", s.PlainText())
	}
	// Results empty lines lead with the truth.
	m := DashboardModel{sum: s}
	lines := m.dashboardEmptyLines()
	if len(lines) == 0 || !strings.Contains(lines[0], "NOT PROBED") {
		t.Fatalf("results empty lines: %v", lines)
	}
	segs := strings.Join(m.dashboardStripSegments(), " · ")
	if !strings.Contains(segs, "NOT PROBED") || !strings.Contains(segs, "payable 0") {
		t.Fatalf("strip: %q", segs)
	}
}

func TestAnsweredTargetNoNotProbedNext27(t *testing.T) {
	dir := t.TempDir()
	writeExchanges(t, dir, []string{
		`{"id":"a","status":200}`,
		`{"id":"b","status":0,"error":"timeout"}`,
	})
	s := LoadSummary(dir)
	if s.NotProbedLine() != "" || s.TargetNotAnsweringLine() != "" {
		t.Fatalf("answered target must not banner: %q %q", s.NotProbedLine(), s.TargetNotAnsweringLine())
	}
}

func TestTargetNotAnsweringThresholdNext27(t *testing.T) {
	dir := t.TempDir()
	var rows []string
	for i := 0; i < 19; i++ {
		rows = append(rows, `{"status":0,"error":"dns"}`)
	}
	writeExchanges(t, dir, rows)
	if LoadSummary(dir).TargetNotAnsweringLine() != "" {
		t.Fatal("19 exchanges must not cry wolf mid-run")
	}
	rows = append(rows, `{"status":0,"error":"dns"}`)
	writeExchanges(t, dir, rows)
	if !strings.Contains(LoadSummary(dir).TargetNotAnsweringLine(), "NOT ANSWERING") {
		t.Fatal("20 unanswered exchanges must warn mid-run")
	}
}

func TestDistinctPartitionsNext27(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Universe 4 = 1 confirmed + 1 rejected + 2 unconfirmed.
	write("candidates.json", `[
		{"id":"A","module":"m1","title":"a","severity":"High"},
		{"id":"B","module":"m1","title":"b","severity":"Low"},
		{"id":"C","module":"m2","title":"c","severity":"Info"},
		{"id":"D","module":"m2","title":"d","severity":"Info"}]`)
	write("findings.json", `[{"id":"A","module":"m1","title":"a","severity":"High"}]`)
	write("rejected.json", `[{"id":"B","reason":"fp"}]`)
	s := LoadSummary(dir)
	if s.Confirmed != 1 || s.Rejected != 1 || s.Candidates != 4 || s.CandidatesUnconfirmed != 2 {
		t.Fatalf("partitions confirmed=%d rejected=%d universe=%d unconfirmed=%d, want 1/1/4/2",
			s.Confirmed, s.Rejected, s.Candidates, s.CandidatesUnconfirmed)
	}
	items := dashboardItems(s)
	if len(items) != 4 {
		t.Fatalf("dashboard items=%d, want 4 distinct (no double-listing)", len(items))
	}
}

func TestWSLGateLinuxTruthNext27(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows: WSL gate is real there")
	}
	st := SetupGatesState(nil, 0)
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "not needed on "+runtime.GOOS) {
		t.Fatalf("wsl row must say not needed on %s:\n%s", runtime.GOOS, joined)
	}
	if strings.Contains(joined, "cannot run on this machine") {
		t.Fatalf("false wsl consequence still shown:\n%s", joined)
	}
}

func TestNoCandidatesReportGeneratesNext27(t *testing.T) {
	dir := t.TempDir()
	m := LiveModel{dir: dir, finished: true}
	cmd := m.startReportAuto(true)
	if cmd == nil {
		t.Fatalf("R with no candidates must generate report-only, state=%v detail=%q",
			m.reportAutoState, m.reportAutoDetail)
	}
	if m.reportAutoState != reportAutoRunning || m.reportAutoPhase != "report" {
		t.Fatalf("state=%v phase=%q", m.reportAutoState, m.reportAutoPhase)
	}
	if !strings.Contains(m.lastAction, "validate skipped") {
		t.Fatalf("lastAction must name validate skip: %q", m.lastAction)
	}
	releaseReportAutoLock(dir)
}
