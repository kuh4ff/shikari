package discovery

// Lane A T2+T3 (19 Dec 2026): degraded channel contract and
// skip-reason taxonomy / skip summary / missing aggregate.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
)

func TestDegradedChannelLaneA(t *testing.T) {
	// nextr4y-like: file channel carries the output.
	st := ToolStatus{Tool: "nextr4y", Found: true, Ran: true, Status: "degraded-empty",
		StdoutBytes: 0, FileBytes: 46053, OutputChannel: "file"}
	st = RefineParsed(st, 1, 1)
	if st.Status == "degraded-empty" {
		t.Errorf("nextr4y file channel still degraded: %+v", st)
	}
	// stderr variant.
	st = ToolStatus{Tool: "nextr4y", Found: true, Ran: true, Status: "degraded-empty", StderrBytes: 46053}
	if st = RefineParsed(st, 1, 0); st.Status == "degraded-empty" {
		t.Errorf("nextr4y stderr channel still degraded")
	}
	// favirecon/hakrevdns-like: every channel 0, parsed 0.
	st = ToolStatus{Tool: "hakrevdns", Found: true, Ran: true, Status: "ok"}
	st = RefineParsed(st, 0, 0)
	if st.Status != "degraded-empty" {
		t.Errorf("all-zero channels: status %q, want degraded-empty", st.Status)
	}
	if !strings.Contains(st.Reason, "stdout 0B") || !strings.Contains(st.Reason, "stderr 0B") ||
		!strings.Contains(st.Reason, "file 0B") || !strings.Contains(st.Reason, "parsed 0") {
		t.Errorf("degraded reason must carry byte counts, got %q", st.Reason)
	}
	// parsed > 0 always wins.
	st = ToolStatus{Tool: "x", Found: true, Ran: true, Status: "degraded-empty"}
	if st = RefineParsed(st, 2, 0); st.Status == "degraded-empty" {
		t.Errorf("parsed>0 must clear degraded")
	}
	// summary answer: not degraded (truthful empty).
	st = ToolStatus{Tool: "favirecon", Found: true, Ran: true, Status: "ok", OutputChannel: "summary"}
	if st = RefineParsed(st, 0, 0); st.Status == "degraded-empty" {
		t.Errorf("summary-channel answer must not be degraded")
	}
	// exit != 0 is never degraded.
	if core.DegradedEmpty(1, 0, 0, 0, 0, 0, true) {
		t.Errorf("exit 1 judged degraded")
	}
	if !core.DegradedEmpty(0, 0, 0, 0, 0, 0, true) {
		t.Errorf("exit 0 all-zero not degraded")
	}
}

func TestSkipReasonLaneA(t *testing.T) {
	cases := map[string]string{
		"":        "blocked:unspecified-reason",
		"skipped": "blocked:unspecified-reason",
		"not installed in WSL distro kali-linux (install: sudo apt install x)": "tool-missing-wsl:kali-linux",
		"covered by testssl":       "covered-by:testssl",
		"--approve race chahiye":   "approve-gated",
		"binary not found on PATH": "tool-missing-" + runtime.GOOS,
		"no in-scope bases":        "scope",
	}
	for note, want := range cases {
		if got := core.ClassifySkipReason(note); got != want {
			t.Errorf("ClassifySkipReason(%q) = %q, want %q", note, got, want)
		}
	}
	if r := core.OutcomeReason("skipped", "not installed in WSL distro kali-linux"); !strings.HasPrefix(r, "tool-missing-wsl:kali-linux: ") {
		t.Errorf("OutcomeReason = %q", r)
	}
	// Skip summary always exists; richer summary never overwritten.
	dir := t.TempDir()
	st := EnsureSkipRecord(dir, ToolStatus{Tool: "whatweb", Found: false, Ran: false,
		Note: "whatweb: not installed in WSL distro kali-linux"})
	if st.Reason == "" || st.Reason == "skipped" {
		t.Errorf("skip reason %q", st.Reason)
	}
	data, err := os.ReadFile(filepath.Join(dir, "whatweb.json"))
	if err != nil || !strings.Contains(string(data), "tool-missing-wsl:kali-linux") {
		t.Errorf("whatweb.json missing/reasonless: %v %s", err, data)
	}
	rich := []byte(`{"tool":"sslscan","rich":true}`)
	if err := os.WriteFile(filepath.Join(dir, "sslscan.json"), rich, 0o644); err != nil {
		t.Fatal(err)
	}
	WriteSkipSummary(dir, ToolStatus{Tool: "sslscan", Note: "not found"})
	if data, _ := os.ReadFile(filepath.Join(dir, "sslscan.json")); string(data) != string(rich) {
		t.Errorf("richer summary overwritten: %s", data)
	}
	// Missing aggregate: distinct tools only (dedup).
	RecordMissingTool(dir, ToolStatus{Tool: "whatweb", Note: "not installed in WSL distro kali-linux"})
	if n := CountMissingTools(dir); n != 1 {
		t.Errorf("missing distinct count = %d, want 1 (whatweb deduped)", n)
	}
	RecordMissingTool(dir, ToolStatus{Tool: "testssl", Note: "covered by testssl.sh"})
	if n := CountMissingTools(dir); n != 1 {
		t.Errorf("covered-by must not aggregate, count = %d", n)
	}
}
