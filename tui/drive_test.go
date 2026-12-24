package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
)

// TestScriptedTUIDrive is the headless proof (plan/81): the
// Bubble Tea models are driven programmatically with scripted
// keys — session screen → AI status line → target normalize +
// scope append → live run frames — and the rendered View() frames
// are asserted AND, when SHIKARI_FRAMES_OUT is set, saved to
// that file (plan/81-tui-frames.txt) so a human can read exactly
// what the screen showed at each step. No TTY is needed: the
// models render to text, which is the real View() output, not a
// mock. The Huh forms (PickTarget/ConfirmTarget) need a TTY and
// are NOT driven here — the scripted `tui new --target … --yes`
// command covers that path headlessly instead (see the frames
// file's CLI section).
func TestScriptedTUIDrive(t *testing.T) {
	var frames strings.Builder
	frame := func(name, content string) {
		fmt.Fprintf(&frames, "\n===== FRAME: %s =====\n%s\n", name, content)
	}

	// --- 1. Session screen, fresh base: no sessions yet. ---
	base := t.TempDir()
	m := NewSessionModel(base, AIProbingLine)
	f1 := m.View().Content
	frame("1 session screen — fresh base, before AI probe", f1)
	for _, want := range []string{"New session", "No previous sessions yet", "AI: probing"} {
		if !strings.Contains(f1, want) {
			t.Fatalf("frame 1 missing %q:\n%s", want, f1)
		}
	}

	// --- 2. AI probe lands (OFF, no key in this env). ---
	updated, _ := m.Update(AIProbeMsg{Line: "AI: OFF — no key (SHIKARI_AI_API_KEY unset). fallback: deterministic rule engine + lexical RAG."})
	m = updated.(SessionModel)
	f2 := m.View().Content
	frame("2 session screen — AI probe result (OFF, no key)", f2)
	if !strings.Contains(f2, "AI: OFF — no key") || !strings.Contains(f2, "deterministic rule engine") {
		t.Fatalf("frame 2 must show the honest AI OFF line + fallback:\n%s", f2)
	}

	// --- 3. One past session appears; down+enter resumes it. ---
	sdir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, sdir, "config/scope.yaml", "target: example.test\nin_scope:\n  - example.test\n")
	writeFile(t, sdir, "inventory.json", `{"target":"example.test","endpoints":[{"method":"GET","path":"/","url":"https://example.test/","params":[],"forms":[]}]}`)
	writeFile(t, sdir, "candidates.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"}]`)
	writeFile(t, sdir, "findings.json", `[]`)
	m = NewSessionModel(base, "AI: OFF — no key (SHIKARI_AI_API_KEY unset). fallback: deterministic rule engine + lexical RAG.")
	f3 := m.View().Content
	frame("3 session screen — one past session listed", f3)
	if !strings.Contains(f3, "example.test") || !strings.Contains(f3, "1 endpoints") {
		t.Fatalf("frame 3 must list the past session with counts:\n%s", f3)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(SessionModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(SessionModel)
	if m.Choice().Kind != "resume" {
		t.Fatalf("down+enter must resume, got %+v", m.Choice())
	}

	// --- 4. Target normalize + scope append (the `tui new`
	// dry-path logic, headless). ---
	raw := "https://api.kuashal.tech/x?y=1"
	host, err := core.NormalizeTargetInput(raw)
	if err != nil || host != "api.kuashal.tech" {
		t.Fatalf("normalize %q must give api.kuashal.tech, got %q, %v", raw, host, err)
	}
	scopeDir := t.TempDir()
	writeFile(t, scopeDir, "config/scope.yaml", "target: kuashal.tech\nin_scope:\n  - kuashal.tech\n  - www.kuashal.tech\n")
	added, already, err := AddTargetToScope(scopeDir, raw)
	if err != nil || !added || already {
		t.Fatalf("AddTargetToScope must add api.kuashal.tech: added=%v already=%v err=%v", added, already, err)
	}
	data, _ := os.ReadFile(filepath.Join(scopeDir, "config", "scope.yaml"))
	frame("4 target input — normalize + scope append (dry path)", fmt.Sprintf(
		"typed: %s\nnormalized host: %s\nthird-party note: %v (own site, so none)\nadded to scope.yaml in_scope: %v\nscope.yaml now:\n%s",
		raw, host, !IsOwnSite(host), added, string(data)))
	if !strings.Contains(string(data), "  - api.kuashal.tech\n") {
		t.Fatalf("scope.yaml must contain the new host:\n%s", data)
	}

	// --- 5. Live run, frame A: scan just started. ---
	runDir := t.TempDir()
	writeFile(t, runDir, "inventory.json", `{"target":"example.test","endpoints":[{"method":"GET","path":"/","url":"https://example.test/","params":["id"],"forms":[]},{"method":"GET","path":"/api/deal/1","url":"https://example.test/api/deal/1","params":[],"forms":[]}]}`)
	writeFile(t, runDir, "candidates.json", `[]`)
	writeFile(t, runDir, "findings.json", `[]`)
	writeFile(t, runDir, "rejected.json", `[]`)
	live := NewLiveModel(runDir, nil)
	f5a := stripANSI(live.View().Content)
	frame("5 live run — scan started (inventory only)", f5a)
	for _, want := range []string{"SHIKARI — target: example.test", "discover", "endpoints: 2", "payloads sent: 0", "brain:"} {
		if !strings.Contains(f5a, want) {
			t.Fatalf("frame 5a missing %q:\n%s", want, f5a)
		}
	}

	// --- 6. Live run, frame B: hunters fired, payloads sent,
	// brain lines present. Files change under the model, one
	// poll tick re-reads them — counts must MOVE. ---
	writeFile(t, runDir, "checkpoints.jsonl",
		"{\"seq\":1,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"a01_access\",\"status\":\"done\",\"detail\":\"1 new candidate(s)\"}\n"+
			"{\"seq\":2,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"h16_payload\",\"status\":\"done\",\"detail\":\"2 new candidate(s)\"}\n"+
			"{\"seq\":3,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"payloads\",\"status\":\"done\",\"detail\":\"3 payload candidate(s)\"}\n")
	writeFile(t, runDir, "candidates.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"},{"id":"EV-H16-001","module":"h16_payload","title":"Reflected input (candidate)","url":"https://example.test/?q=x","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A03","cwe":"CWE-79","proof":"Reflection is not exploitation."}]`)
	writeFile(t, runDir, "payload-stats.json", `{"probes_sent_get": 120, "probes_sent_post": 40, "probes_sent_ws": 5, "candidates": 3}`)
	writeFile(t, runDir, "correlation.txt", "R9-api-surface: API surface — prioritize API hunters\nR6-missing-sec-headers: Missing security headers — header hunters\nR1-wordpress: not triggered (no WordPress markers)\n")
	updatedLive, _ := live.Update(pollMsg{})
	live = updatedLive.(LiveModel)
	f5b := live.View().Content
	frame("6 live run — hunters fired, payloads sent, brain lines", f5b)
	for _, want := range []string{
		// Plan/86: the 30-col sidebar splits the payload line
		// across two short lines, so both halves are asserted.
		"candidates: 2", "payloads sent: 165", "GET 120 · POST 40 · WS 5",
		"hunt/a01_access: done", "hunt/payloads: done",
		// The NOW strip is 120 wide and the hunter/tool
		// segments + counts leave 19 cols for the URL, so it
		// middle-truncates by design (brief section 5) — the
		// label and the host tail + query survive, the middle
		// does not. Assert those, not the full URL.
		"latest URL probed: ", ".test/?q=x",
		"R9-api-surface", "R6-missing-sec-headers",
	} {
		if !strings.Contains(f5b, want) {
			t.Fatalf("frame 6 missing %q:\n%s", want, f5b)
		}
	}

	// --- 7. Results view: split labels, H16 never confirmed. ---
	dm := NewDashboardModel(runDir)
	f7 := dm.View().Content
	frame("7 results — Confirmed vs Candidates vs Rejected", f7)
	for _, want := range []string{
		"Results — Confirmed (0) · Candidates (2) · Rejected (0)",
		"[candidate]",
	} {
		if !strings.Contains(f7, want) {
			t.Fatalf("frame 7 missing %q:\n%s", want, f7)
		}
	}
	if strings.Contains(f7, "[CONFIRMED]") {
		t.Fatalf("frame 7 must not show any CONFIRMED row (H16 is a candidate):\n%s", f7)
	}

	if out := os.Getenv("SHIKARI_FRAMES_OUT"); out != "" {
		header := "SHIKARI plan/81 — scripted TUI drive frames (headless proof).\n" +
			"Driven programmatically: the Bubble Tea models rendered these exact View() frames;\n" +
			"no TTY was used and no frame is a mock. Huh forms need a real TTY and are covered\n" +
			"by the `tui new --target … --yes` CLI section appended after the frames.\n"
		if err := os.WriteFile(out, []byte(header+frames.String()), 0o644); err != nil {
			t.Fatalf("cannot write frames file %s: %v", out, err)
		}
		t.Logf("frames written to %s", out)
	}
}
