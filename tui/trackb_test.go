package tui

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// TestLiveModelInitProbesAI (plan/82 #2): LiveModel.Init must feed
// the AI probe — its batch contains a command that delivers an
// AIProbeMsg, and the model shows the delivered line.
func TestLiveModelInitProbesAI(t *testing.T) {
	t.Setenv("SHIKARI_AI_API_KEY", "")
	m := NewLiveModel(t.TempDir(), nil)
	cmd := m.Init()
	if cmd == nil {
		t.Fatal("LiveModel.Init must return a command (spin + poll + AI probe)")
	}
	msg := cmd()
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("Init command must return a BatchMsg, got %T", msg)
	}
	if len(batch) == 0 {
		t.Fatal("Init batch is empty")
	}
	found := make(chan string, 1)
	for _, c := range batch {
		if c == nil {
			continue
		}
		go func(c tea.Cmd) {
			if pm, ok := c().(AIProbeMsg); ok {
				found <- pm.Line
			}
		}(c)
	}
	select {
	case line := <-found:
		if !strings.Contains(line, "AI:") {
			t.Fatalf("probe line must carry the AI banner, got %q", line)
		}
		updated, _ := m.Update(AIProbeMsg{Line: line})
		m = updated.(LiveModel)
		// Plan/86: the sidebar shows the AI line (truncated to
		// its width), so the assertion is on the status prefix
		// the sidebar keeps, not the whole long line.
		if got := m.View().Content; !strings.Contains(got, "AI: OFF") {
			t.Fatalf("live view must show the AI probe status %q:\n%s", line, got)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Init batch produced no AIProbeMsg within 30s")
	}
}

// TestLiveModelPayloadModeLabels (plan/82 #3): the payload label
// tells "mode on, none sent yet" apart from "mode off".
func TestLiveModelPayloadModeLabels(t *testing.T) {
	dir := t.TempDir()
	m := NewLiveModel(dir, nil)
	// Plan/86: the 30-col sidebar splits the payload line, so
	// the mode reads across two short lines.
	if got := stripANSI(m.View().Content); !strings.Contains(got, "payloads sent: 0") || !strings.Contains(got, "mode off — no payloads sent") {
		t.Fatalf("absent stats must say payload mode off:\n%s", got)
	}
	writeFile(t, dir, "payload-stats.json", `{"mode":"on","probes_sent_get":0,"probes_sent_post":0,"probes_sent_ws":0,"candidates":0}`)
	updated, _ := m.Update(pollMsg{})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "payloads sent: 0") || !strings.Contains(got, "mode on — none sent yet") {
		t.Fatalf("mode-on zero stats must say in flight, not off:\n%s", got)
	}
	writeFile(t, dir, "payload-stats.json", `{"mode":"off","probes_sent_get":0,"probes_sent_post":0,"probes_sent_ws":0,"candidates":0}`)
	updated, _ = m.Update(pollMsg{})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "payloads sent: 0") || !strings.Contains(got, "mode off — no payloads sent") {
		t.Fatalf("mode-off stats must say payload mode off:\n%s", got)
	}
}

// TestLiveModelBrainBoard (plan/82 #6): when correlation.txt
// carries the per-rule board, the brain IS the board — all 12
// rules, triggered or not.
func TestLiveModelBrainBoard(t *testing.T) {
	dir := t.TempDir()
	board := "correlation for example.test\n" +
		"model: deterministic rule engine only\n\n" +
		"[P1] WordPress stack — prioritize WP hunters (R1-wordpress, source: rule-engine, advisory only)\n" +
		"  hunters: wpscan, wpprobe, nuclei\n" +
		"\nrule board (R1–R12 — triggered or not, from the same state):\n" +
		"✓ R1-wordpress — triggered: fingerprint.json: WordPress detected\n" +
		"○ R2-exposed-git — not triggered\n" +
		"○ R3-s3-looking-host — not triggered\n" +
		"○ R4-js-secrets — not triggered\n" +
		"○ R5-login-page — not triggered\n" +
		"○ R6-missing-sec-headers — not triggered\n" +
		"○ R7-server-version-leak — not triggered\n" +
		"○ R8-nonweb-ports — not triggered\n" +
		"✓ R9-api-surface — triggered: endpoints.txt: API surface present\n" +
		"○ R10-graphql — not triggered\n" +
		"○ R11-no-endpoints — not triggered\n" +
		"○ R12-takeover-candidates — not triggered\n"
	writeFile(t, dir, "correlation.txt", board)
	m := NewLiveModel(dir, nil)
	if len(m.brain) != 12 {
		t.Fatalf("brain must be the 12-line board, got %d lines: %v", len(m.brain), m.brain)
	}
	// Plan/86: the sidebar shows the triggered lines + the
	// triggered count; the full 12-rule board lives in the brain
	// center view (4 focuses brain, enter opens it).
	view := stripANSI(m.View().Content)
	for _, want := range []string{
		"✓ R1-wordpress — triggered",
		"✓ R9-api-surface — triggered",
		"Brain R1–R12: 2 triggered",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("live view must show %q:\n%s", want, view)
		}
	}
	updated, _ := m.Update(tea.KeyPressMsg{Text: "4"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	view = stripANSI(m.View().Content)
	for _, want := range []string{
		"✓ R1-wordpress — triggered",
		"○ R2-exposed-git — not triggered",
		"✓ R9-api-surface — triggered",
		"○ R12-takeover-candidates — not triggered",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("brain view must show board line %q:\n%s", want, view)
		}
	}
}

// TestLiveModelPhaseLinesUseCheckpoints (plan/82 #4/#5): a phase
// with a done checkpoint reads done even when its counts are
// zero — a validate that confirmed nothing still ran.
func TestLiveModelPhaseLinesUseCheckpoints(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inventory.json", `{"target":"example.test","endpoints":[{"subdomain":"example.test","method":"GET","path":"/","url":"https://example.test/","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`)
	writeFile(t, dir, "checkpoints.jsonl",
		"{\"seq\":1,\"ts\":\"2026-11-24T00:00:00Z\",\"step\":\"hunt\",\"item\":\"a01\",\"status\":\"done\",\"detail\":\"0 new candidate(s)\"}\n"+
			"{\"seq\":2,\"ts\":\"2026-11-24T00:00:01Z\",\"step\":\"validate\",\"item\":\"candidates\",\"status\":\"done\",\"detail\":\"0 confirmed, 0 rejected\"}\n"+
			"{\"seq\":3,\"ts\":\"2026-11-24T00:00:02Z\",\"step\":\"report\",\"item\":\"formats\",\"status\":\"done\",\"detail\":\"0 confirmed finding(s)\"}\n")
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, nil)
	joined := strings.Join(m.PhaseLines(), "\n")
	for _, want := range []string{"✓ hunt", "✓ validate", "✓ report"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("phase lines must show %q after done checkpoints:\n%s", want, joined)
		}
	}
}

// TestRunLiveNonTTYShowsAILine (plan/82 #2): the scripted /
// non-TTY live render shows the AI probe line, then the summary.
func TestRunLiveNonTTYShowsAILine(t *testing.T) {
	t.Setenv("SHIKARI_AI_API_KEY", "")
	if IsTTY() {
		t.Skip("stdout is a TTY in this run — cannot test the non-TTY path")
	}
	dir := fixtureDir(t)
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := RunLive(dir, nil)
	_ = w.Close()
	os.Stdout = old
	if runErr != nil {
		t.Fatalf("non-TTY live must return nil, got %v", runErr)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "AI: OFF — no key") {
		t.Fatalf("non-TTY live render must show the AI line, got:\n%q", out)
	}
	if !strings.Contains(string(out), "example.test") {
		t.Fatalf("non-TTY live render must still show the summary, got:\n%q", out)
	}
}
