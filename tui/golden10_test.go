// Batch 10 (cred-lane) P10 tests — fixture-driven golden
// frames for EVERY dialog/banner. The Batch-5 goldens
// (keys_screen, credentials_popup) and the Batch-4 help golden
// already exist; this file extends coverage to the missing
// ones (gate card, paused banner, palette, sidebar/tabs at
// two widths, toasts) and pins the B5 goldens in place so a
// Batch-10 change that silently rewrites them fails loudly
// instead of regenerating them.
//
// Regenerate after an intended change with:
// SHIKARI_UPDATE_GOLDEN=1 go test ./tui/ -run TestGoldenBatch10
package tui

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// goldenFrame renders a box to its ANSI-stripped frame (the
// same normalisation as the Batch-4/5 golden tests).
func goldenFrame(box string) string {
	return stripANSI(box)
}

func TestGoldenBatch10GateCard(t *testing.T) {
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
	frame := goldenFrame(d.View(88, 24))
	for _, want := range []string{
		"xss", "stored-probe", "POST https://example.com/comment",
		"this will store a payload on the target",
		"allowed this run: none", "Allow once", "Allow always", "Deny",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("gate card frame must contain %q:\n%s", want, frame)
		}
	}
	for _, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) > 88 {
			t.Fatalf("gate card line exceeds 88 cols: %q", ln)
		}
	}
	writeGolden(t, "testdata/gate_card_golden.txt", frame)
}

func TestGoldenBatch10GateCardAlwaysConfirmation(t *testing.T) {
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
	// "2" opens the always-confirmation stage (a different
	// frame from the decide stage — it needs its own golden).
	nd, _ := d.Update(tea.KeyPressMsg{Text: "2"})
	d = nd.(*GateCardDialog)
	frame := goldenFrame(d.View(88, 24))
	if !strings.Contains(frame, "allow all") && !strings.Contains(frame, "Allow all") {
		t.Fatalf("the always-confirmation frame must ask the always question:\n%s", frame)
	}
	writeGolden(t, "testdata/gate_card_always_golden.txt", frame)
}

func TestGoldenBatch10PausedBanner(t *testing.T) {
	frame := RenderPausedBanner(80, testGateCard(), "allowed this run: none")
	if !strings.Contains(frame, PausedBannerTitle) {
		t.Fatalf("the banner must carry its title:\n%s", frame)
	}
	for _, ln := range strings.Split(frame, "\n") {
		if len(ln) > 80 {
			t.Fatalf("banner line exceeds 80 cols: %q", ln)
		}
	}
	writeGolden(t, "testdata/paused_banner_golden.txt", frame)
}

func TestGoldenBatch10Palette(t *testing.T) {
	d := NewPaletteDialog(PaletteEntries(DefaultKeymap()), DefaultKeymap())
	frame := goldenFrame(d.View(88, 30))
	for _, want := range []string{"command palette", "type to filter commands", "validate", "keys"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("palette frame must contain %q:\n%s", want, frame)
		}
	}
	// "settings" is a palette entry but no longer on the first
	// page: the :ai/:tools/:sessions/:oast commands (3 Dec 2026)
	// pushed the list to 35 entries and the 30-row frame shows
	// 23. Typing filters it back into view.
	for _, r := range "set" {
		nd, _ := d.Update(tea.KeyPressMsg{Text: string(r)})
		d = nd.(*PaletteDialog)
	}
	filtered := goldenFrame(d.View(88, 30))
	if !strings.Contains(filtered, "settings: open Keys screen") {
		t.Fatalf("filtering %q must show the settings entry:\n%s", "set", filtered)
	}
	for _, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) > 88 {
			t.Fatalf("palette line exceeds 88 cols: %q", ln)
		}
	}
	writeGolden(t, "testdata/palette_golden.txt", frame)
}

func TestGoldenBatch10SidebarTabsWide(t *testing.T) {
	entries := []SessionEntry{
		{ID: "20261128-000000-example.com", Target: "example.com", Status: "done"},
		{ID: "20261127-120000-other.com", Target: "other.com", Status: "running"},
	}
	frame := goldenFrame(RenderSessionSidebar(entries, 42, 0, 8)) + "\n" +
		RenderRunTabs(BuildRunTabs("live", []string{"live", "validate"}), 120)
	for _, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) > 120 {
			t.Fatalf("wide sidebar/tabs line exceeds 120 cols: %q", ln)
		}
	}
	writeGolden(t, "testdata/sidebar_tabs_wide_golden.txt", frame)
}

func TestGoldenBatch10SidebarTabsNarrow(t *testing.T) {
	entries := []SessionEntry{
		{ID: "20261128-000000-example.com", Target: "example.com", Status: "done"},
		{ID: "20261127-120000-other.com", Target: "other.com", Status: "running"},
	}
	// At 56 cols the sidebar renders at the compact width
	// and the tabs truncate to 5-rune labels.
	frame := goldenFrame(RenderSessionSidebar(entries, 56, 0, 8)) + "\n" +
		RenderRunTabs(BuildRunTabs("live", []string{"live", "validate"}), 56)
	for _, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) > 56 {
			t.Fatalf("narrow sidebar/tabs line exceeds 56 cols: %q", ln)
		}
	}
	if strings.Contains(frame, "validate") {
		t.Fatal("the narrow tabs frame must truncate tab labels to the compact width")
	}
	writeGolden(t, "testdata/sidebar_tabs_narrow_golden.txt", frame)
}

func TestGoldenBatch10Toasts(t *testing.T) {
	q := NewToastQueue()
	q.PushSuccess("WPScan key saved — 25 requests/day, validated just now")
	q.PushWarning("quota exhausted — wpscan skipped for this run", "Open keys", "open-keys")
	q.PushError("validate failed — see validate-tui.log", "", "")
	rendered, _ := q.Render(120, 40)
	frame := goldenFrame(rendered)
	// The action button wraps across lines at this width, so
	// check its two halves separately.
	for _, want := range []string{"WPScan key saved", "quota exhausted", "validate failed", "Open", "keys]"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("toast frame must contain %q:\n%s", want, frame)
		}
	}
	for _, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) > 120 {
			t.Fatalf("toast line exceeds 120 cols: %q", ln)
		}
	}
	writeGolden(t, "testdata/toasts_golden.txt", frame)
}

// The Batch-5 goldens are pinned here (not duplicated): if a
// Batch-10 change alters the Keys screen or the credentials
// popup frame, this test fails and the change must be
// reviewed — the B5 files are extended, never silently
// rewritten.
func TestGoldenBatch10ExistingB5GoldensPinned(t *testing.T) {
	for _, path := range []string{
		"testdata/keys_screen_golden.txt",
		"testdata/credentials_popup_golden.txt",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("B5 golden %s must still exist: %v", path, err)
		}
		if len(data) == 0 {
			t.Fatalf("B5 golden %s must not be empty", path)
		}
	}
	keys := string(mustRead(t, "testdata/keys_screen_golden.txt"))
	for _, want := range []string{"Keys — credentials", "WPScan", "[missing]", "keys 0/14 ok"} {
		if !strings.Contains(keys, want) {
			t.Fatalf("keys screen golden must still contain %q", want)
		}
	}
	popup := string(mustRead(t, "testdata/credentials_popup_golden.txt"))
	for _, want := range []string{"GitLab", "Sign up: https://gitlab.com", "expected shape: `glpat-…`"} {
		if !strings.Contains(popup, want) {
			t.Fatalf("credentials popup golden must still contain %q", want)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
