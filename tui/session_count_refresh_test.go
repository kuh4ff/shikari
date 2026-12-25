package tui

import (
	"path/filepath"
	"strings"
	"testing"
)

// Regression (26 Dec 2026 human test, issue 4): after a hunt the
// main menu said "resume hunt session - 0 hunt sessions stored"
// while the session was on disk. Root cause: bare `shikari`
// passes base "." and runSessionScan chdirs into
// <base>/sessions/<id> without chdir-ing back, so the shell's
// re-entry BuildLane2Data(".") resolved inside the session dir
// and read <session>/sessions (empty). The count must survive
// the hunt's chdir: rebuilding from "." while cwd is the
// session dir, or from the session dir itself, must still see
// the stored session and resolve Base to the real base.
func TestSessionCountSurvivesHuntChdir(t *testing.T) {
	base := t.TempDir()
	sessionDir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := BuildLane2Data(base).Start.Sessions; got != 1 {
		t.Fatalf("before hunt: Sessions = %d, want 1", got)
	}

	// The hunt leaves the process cwd inside the session dir.
	t.Chdir(sessionDir)

	data := BuildLane2Data(".")
	if data.Start.Sessions != 1 {
		t.Fatalf("after hunt chdir, BuildLane2Data(\".\").Start.Sessions = %d, want 1 (stale 0 on main menu)", data.Start.Sessions)
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		t.Fatal(err)
	}
	if data.Base != absBase {
		t.Fatalf("after hunt chdir, Data.Base = %q, want base %q", data.Base, absBase)
	}
	rows := strings.Join(StartMenuState(data.Start).Rows, "\n")
	if !strings.Contains(rows, "resume hunt session - 1 hunt sessions stored") {
		t.Fatalf("main menu row stale after hunt:\n%s", rows)
	}

	// Same when the caller hands over the session dir directly
	// (the host's tuiBaseDir convention).
	if got := BuildLane2Data(sessionDir).Start.Sessions; got != 1 {
		t.Fatalf("BuildLane2Data(sessionDir).Start.Sessions = %d, want 1", got)
	}
}
