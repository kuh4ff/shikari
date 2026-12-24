package tui

import (
	"os"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/events"
)

func wave7bSteps() []SetupStepView {
	return []SetupStepView{
		{ID: "target", Title: "Target, scope and authorization", Status: "PASS", Detail: "scope written", Consequence: "no scope = nothing scanned"},
		{ID: "chrome", Title: "Chrome browser", Status: "WARN", Detail: "found, browse test pending", Fix: "re-run with --probe", Consequence: "R6 cannot run"},
		{ID: "ca", Title: "Intercept CA trust", Status: "RUNNING", Consequence: "proxy cannot MITM HTTPS"},
		{ID: "sessions", Title: "IDOR test accounts", Status: "PENDING", Consequence: "IDOR/BOLA cannot run"},
		{ID: "oast", Title: "OAST collaborator", Status: "SKIP", Consequence: "blind findings needs-review"},
		{ID: "keys", Title: "API keys", Status: "FAIL", Detail: "key rejected", Fix: "shikari keys add shodan", Consequence: "key-gated hunters skip"},
	}
}

func assertFrame(t *testing.T, frame string, w, h int) {
	t.Helper()
	lines := strings.Split(frame, "\n")
	if len(lines) > h {
		t.Fatalf("frame %d lines > height %d:\n%s", len(lines), h, frame)
	}
	for i, l := range lines {
		if got := len([]rune(stripANSI(l))); got > w {
			t.Fatalf("line %d width %d > %d: %q", i, got, w, stripANSI(l))
		}
	}
}

func TestWave7BSetupFrames(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		st := SetupFrameState{Home: `D:\tools\shikari`, Steps: wave7bSteps(), Current: 2,
			Running: true, Tick: 3, Elapsed: 42 * time.Second,
			Log:    []string{"CA subject: SHIKARI", "installing 3/12 alterx (go)..."},
			Prompt: "install CA trust now? [y/N]:"}
		frame := RenderSetupFrame(st, size[0], size[1])
		assertFrame(t, frame, size[0], size[1])
		plain := stripANSI(frame)
		for _, want := range []string{"SHIKARI setup", "step 3/6", "skip costs:", "ctrl+k palette"} {
			if !strings.Contains(plain, want) {
				t.Errorf("%dx%d frame missing %q\n%s", size[0], size[1], want, plain)
			}
		}
		if size[0] >= 120 {
			t.Logf("frame %dx%d:\n%s", size[0], size[1], plain)
		}
	}
	// Summary frame.
	st := SetupFrameState{Steps: wave7bSteps(), Current: -1, Complete: false}
	frame := stripANSI(RenderSetupFrame(st, 120, 40))
	if !strings.Contains(frame, "summary") || !strings.Contains(frame, "INCOMPLETE") {
		t.Fatalf("summary frame wrong:\n%s", frame)
	}
	// Secret prompt is masked.
	st = SetupFrameState{Steps: wave7bSteps(), Current: 3, Prompt: "cookie (hidden):", Input: "session=abc", Secret: true}
	frame = stripANSI(RenderSetupFrame(st, 80, 24))
	if strings.Contains(frame, "session=abc") {
		t.Fatalf("secret leaked into frame:\n%s", frame)
	}
}

func TestWave7BFrontendViews(t *testing.T) {
	c := core.Candidate{ID: "EV-1", Module: "h02", Title: "reflected value", URL: "https://example.invalid/?q=1",
		Severity: "High", Confidence: "Medium", OWASP: "A03", CWE: "CWE-79", Proof: "marker reflected, redacted"}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		d := RenderFindingDetail(c, "candidate", "evidence line one\nline two", 0, size[0], size[1])
		assertFrame(t, d, size[0], size[1])
		if !strings.Contains(stripANSI(d), "not a confirmed finding") {
			t.Fatalf("candidate detail must not read confirmed:\n%s", stripANSI(d))
		}
		evs := []events.Event{events.HunterStart("h02"), events.HunterDone("h02", 1, true, 10),
			events.Verdict("validate", "EV-1", "candidate", "needs review")}
		assertFrame(t, RenderTimeline(evs, size[0], size[1]), size[0], size[1])
		cells := []HunterCell{{ID: "h01", Status: "done", Candidates: 2}, {ID: "h02", Status: "running"},
			{ID: "h03", Status: "skipped"}, {ID: "h04", Status: "not run"}}
		mx := RenderHunterMatrix(cells, 1, size[0], size[1])
		assertFrame(t, mx, size[0], size[1])
		if !strings.Contains(stripANSI(mx), "hunter matrix") {
			t.Fatalf("matrix missing header")
		}
		assertFrame(t, RenderHelpOverlay("setup", size[0], size[1]), size[0], size[1])
		assertFrame(t, RenderThemeSwitcher("dark", 2, size[0], size[1]), size[0], size[1])
		rows := FilterPaletteRows([]PaletteRow{
			{ID: "copy.fix", Title: "copy fix", Enabled: true},
			{ID: "step.skip", Title: "skip step", Hint: "gate only", Enabled: false},
		}, "copy")
		if len(rows) != 1 || rows[0].ID != "copy.fix" {
			t.Fatalf("palette filter wrong: %+v", rows)
		}
		assertFrame(t, RenderPalette(rows, "copy", 0, size[0], size[1]), size[0], size[1])
	}
	if !IsPaletteKey("ctrl+k") || !IsPaletteKey("ctrl+p") || IsPaletteKey("k") {
		t.Fatal("palette key contract broken")
	}
	if got := SetupCardAtY(6, 4, 9); got != 0 {
		t.Fatalf("mouse card hit: got %d want 0", got)
	}
	if got := SetupCardAtY(0, 4, 9); got != -1 {
		t.Fatalf("mouse outside cards: got %d want -1", got)
	}
	if len(MouseAudit()) < 4 {
		t.Fatal("mouse audit empty")
	}
	if txt := FindingCopyText(c, "candidate"); !strings.Contains(txt, "EV-1") || !strings.Contains(txt, "redacted") {
		t.Fatalf("copy text wrong: %s", txt)
	}
}

func TestWave7BThemeAndSpinner(t *testing.T) {
	old := os.Getenv("SHIKARI_THEME")
	defer os.Setenv("SHIKARI_THEME", old)
	if ApplyTheme("colorblind") != "colorblind" || activePalette().Name != "colorblind" {
		t.Fatal("theme apply failed")
	}
	if ApplyTheme("bogus") != "dark" {
		t.Fatal("unknown theme must fall back dark")
	}
	os.Setenv("SHIKARI_NO_ANIM", "1")
	defer os.Unsetenv("SHIKARI_NO_ANIM")
	if SpinnerFrame(0) != SpinnerFrame(5) {
		t.Fatal("NO_ANIM must freeze spinner")
	}
}

func TestWave7BFrontendModelKeys(t *testing.T) {
	dir := t.TempDir()
	m := NewFrontendModel(dir)
	m.w, m.h = 120, 40
	if !strings.Contains(stripANSI(m.View().Content), "findings") {
		t.Fatal("frontend view missing tabs")
	}
	frames := FrontendFramesText(dir, 80, 24)
	for _, want := range []string{"view timeline", "view hunters", "view theme", "view help", "finding detail (demo)"} {
		if !strings.Contains(frames, want) {
			t.Errorf("frames text missing %q", want)
		}
	}
}

func TestWave7BNoColorThemePreview(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if got := paletteByName("dark").Name; got != "mono" {
		t.Fatalf("NO_COLOR must force mono palette, got %s", got)
	}
	frame := RenderThemeSwitcher("mono", 3, 100, 32)
	if strings.Contains(frame, "38;2") || strings.Contains(frame, "48;2") {
		t.Fatalf("NO_COLOR theme preview must emit no colour codes: %q", frame)
	}
}
