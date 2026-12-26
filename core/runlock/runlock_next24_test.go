package runlock

// NEXT24: Liveness - dead pid interrupted, live pid running,
// legacy pid-less marker conservative, finished lock quiet.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func next24DeadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		return 999999
	}
	return cmd.Process.Pid
}

func TestNext24Liveness(t *testing.T) {
	dead := next24DeadPID(t)
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	if state, _ := Liveness(dir); state != "" {
		t.Fatalf("empty dir state=%q, want \"\"", state)
	}
	write(dir, RunningMarker, fmt.Sprintf("pid %d scan running\n", dead))
	if state, pid := Liveness(dir); state != "interrupted" || pid != dead {
		t.Fatalf("dead marker state=%q pid=%d, want interrupted/%d", state, pid, dead)
	}
	write(dir, RunningMarker, fmt.Sprintf("pid %d scan running\n", os.Getpid()))
	if state, _ := Liveness(dir); state != "running" {
		t.Fatalf("live marker state=%q, want running", state)
	}
	// Legacy pid-less marker: conservative running, pid 0.
	write(dir, RunningMarker, "scan running\n")
	if state, pid := Liveness(dir); state != "running" || pid != 0 {
		t.Fatalf("legacy marker state=%q pid=%d, want running/0", state, pid)
	}
	// Lock-only dead + unfinished = interrupted; finished = quiet.
	dir2 := t.TempDir()
	write(dir2, FileName, fmt.Sprintf("pid %d started 2026-12-26T00:00:00Z\n", dead))
	if state, _ := Liveness(dir2); state != "interrupted" {
		t.Fatalf("dead lock state=%q, want interrupted", state)
	}
	write(dir2, "run-manifest.json", "{\"finished\":true,\"finished_at\":\"2026-12-26T01:00:00Z\"}\n")
	if state, _ := Liveness(dir2); state != "" {
		t.Fatalf("finished lock state=%q, want \"\"", state)
	}
}
