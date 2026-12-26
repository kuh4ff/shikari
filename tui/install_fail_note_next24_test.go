package tui

import (
	"strings"
	"testing"
)

// NEXT24 gap 2: install subset Yes failure must surface on the
// live screen (persistent footer note + toast), not only in the
// journal/log tail where it scrolls away (NEXT23 flash miss).
func TestInstallFailNoteNext24(t *testing.T) {
	evs := []CheckpointEvent{
		{Step: "install-consent", Item: "tools", Status: "running", Detail: "[1/2] installing unfurl"},
		{Step: "discover", Item: "crawl", Status: "done", Detail: "ok"},
		{Step: "install-consent", Item: "tools", Status: "failed",
			Detail: "FAIL unfurl: refusing install: only 60 MB free · next: free disk/quota space, phir `shikari tools install unfurl --yes`"},
	}
	note := installFailNote(evs)
	for _, want := range []string{"install FAILED", "unfurl", "60 MB free", "shikari tools install unfurl --yes"} {
		if !strings.Contains(note, want) {
			t.Fatalf("note %q missing %q", note, want)
		}
	}
	// No failure -> no note.
	if got := installFailNote(evs[:2]); got != "" {
		t.Fatalf("note without failure = %q", got)
	}
	// Pre-NEXT24 checkpoint shape (status running, FAIL detail)
	// still surfaces on resume.
	old := []CheckpointEvent{{Step: "install-consent", Item: "tools", Status: "running",
		Detail: "FAIL unfurl: disk guard (named skip, hunt continues)"}}
	if got := installFailNote(old); !strings.Contains(got, "unfurl") {
		t.Fatalf("old-shape note = %q", got)
	}
	// Latest failure wins.
	evs = append(evs, CheckpointEvent{Step: "install-consent", Item: "tools", Status: "failed",
		Detail: "FAIL unfurl: 1 installed, 1 failed of 2 consented; hunt starting degraded"})
	if got := installFailNote(evs); !strings.Contains(got, "FAIL unfurl: 1 installed") {
		t.Fatalf("latest-failure note = %q", got)
	}
}

func TestMaybeSurfaceInstallFailNext24(t *testing.T) {
	m := LiveModel{toasts: NewToastQueue()}
	m.sum.Checkpoints = []CheckpointEvent{
		{Step: "install-consent", Item: "tools", Status: "failed", Detail: "FAIL unfurl: quota · next: retry"},
	}
	m.maybeSurfaceInstallFail()
	if !strings.Contains(m.installNote, "install FAILED") || !strings.Contains(m.installNote, "unfurl") {
		t.Fatalf("install note not set: %q", m.installNote)
	}
	if m.toasts.Len() != 1 {
		t.Fatalf("toasts = %d, want 1 warning", m.toasts.Len())
	}
	// Poll again: same failure, no duplicate toast, note stays.
	m.maybeSurfaceInstallFail()
	if m.toasts.Len() != 1 {
		t.Fatalf("duplicate toast on re-poll: %d", m.toasts.Len())
	}
	// A different failure re-posts.
	m.sum.Checkpoints = append(m.sum.Checkpoints, CheckpointEvent{
		Step: "install-consent", Item: "tools", Status: "failed", Detail: "FAIL ffuf: quota · next: retry"})
	m.maybeSurfaceInstallFail()
	if m.toasts.Len() != 2 || !strings.Contains(m.installNote, "ffuf") {
		t.Fatalf("second failure not surfaced: toasts=%d note=%q", m.toasts.Len(), m.installNote)
	}
	// Persistent segment: a later validate FAILED note in
	// lastAction must not overwrite the install wajah in the
	// footer band (NEXT24 live journey regression).
	m.width = 100
	m.hintSpans = map[string][2]int{}
	m.btnSpans = map[string][2]int{}
	m.lastAction = "validate: FAILED — exit status 1 · press R or [Report] to retry"
	band := m.footerBandLine()
	if !strings.Contains(band, "install FAILED") || !strings.Contains(band, "ffuf") {
		t.Fatalf("footer band lost install note: %q", band)
	}
	if !strings.Contains(band, "Help") || !strings.Contains(band, "Detach") {
		t.Fatalf("footer band lost essential hints: %q", band)
	}
}

// Footer at narrow width: install FAILED front-loaded with the
// install retry suffix, never the report bundle's R-retry.
func TestFooterInstallFailNext24(t *testing.T) {
	note := footerNoteText("install FAILED — FAIL unfurl: only 60 MB free in the bundled dir · next: free space", 60)
	if !strings.Contains(note, "install FAILED") || !strings.Contains(note, "unfurl") {
		t.Fatalf("footer note = %q", note)
	}
	if !strings.Contains(note, "retry --yes") {
		t.Fatalf("footer note missing install retry suffix: %q", note)
	}
	if strings.Contains(note, "R retry") {
		t.Fatalf("footer note carries report R-retry: %q", note)
	}
}
