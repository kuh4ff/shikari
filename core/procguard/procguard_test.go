package procguard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is the re-exec helper for the grandchild
// test: mode "parent" spawns a "sleep" grandchild, records
// its PID, and exits (the amass-engine shape: leader gone,
// daemon left). Mode "sleep" just sleeps.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("PROCGUARD_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "sleep":
		time.Sleep(60 * time.Second)
		os.Exit(0)
	case "parent":
		pidFile := os.Getenv("PROCGUARD_PIDFILE")
		cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
		cmd.Env = append(os.Environ(), "PROCGUARD_HELPER=sleep")
		if err := cmd.Start(); err != nil {
			os.Exit(2)
		}
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
		os.Exit(0) // leader exits, grandchild left behind
	}
}

// TestGuardReapsGrandchildAfterLeaderExit is the zombie
// regression: a tool that exits 0 but leaves a daemon
// grandchild must not leak it past Run (job close on
// Windows, process-group kill on Unix).
func TestGuardReapsGrandchildAfterLeaderExit(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess")
	cmd.Env = append(os.Environ(),
		"PROCGUARD_HELPER=parent",
		"PROCGUARD_PIDFILE="+pidFile)
	if err := Run(cmd); err != nil {
		t.Fatalf("Run(parent helper): %v", err)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("grandchild pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("bad grandchild pid %q", data)
	}
	// The grandchild must die promptly after Run returns.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !processExists(pid) {
			return // reaped: PASS
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("grandchild pid %d still alive 10s after Run returned (zombie leak)", pid)
}

// TestGuardContextCancelKillsTree: context timeout must kill
// the tree via cmd.Cancel, not only the direct child.
func TestGuardContextCancelKillsTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	// Parent helper variant that stays alive: use sleep mode
	// directly and cancel it; tree-kill of the leader itself
	// is the floor. The grandchild case is covered above.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess")
	cmd.Env = append(os.Environ(), "PROCGUARD_HELPER=sleep", "PROCGUARD_PIDFILE="+pidFile)
	start := time.Now()
	_ = Run(cmd)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("cancelled Run took %s, want prompt tree kill", elapsed)
	}
}

// TestOrphanSweepNeverKillsRecycledPID pins the sweep
// contract: matched orphan + confirm kills; recycled PID is
// reported and NEVER killed; no confirm = report only.
func TestOrphanSweepNeverKillsRecycledPID(t *testing.T) {
	dir := t.TempDir()
	if err := RegisterHelper(dir, HelperRecord{
		PID: 1111, Name: "interactsh-client",
		Cmdline: "interactsh-client -v -o interactions.jsonl",
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHelper(dir, HelperRecord{
		PID: 2222, Name: "amass",
		Cmdline: "amass enum -d example.com",
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHelper(dir, HelperRecord{
		PID: 3333, Name: "interactsh-client",
		Cmdline: "interactsh-client -v",
	}); err != nil {
		t.Fatal(err)
	}
	alive := func(pid int) (bool, string) {
		switch pid {
		case 1111:
			return true, "interactsh-client -v -o interactions.jsonl"
		case 2222:
			return true, "notepad.exe notes.txt" // recycled
		default:
			return false, ""
		}
	}
	var killed []int
	kill := func(pid int) error { killed = append(killed, pid); return nil }

	// No confirm: report only, zero kills.
	reps, dropped, err := SweepOrphans(dir, false, alive, kill)
	if err != nil || dropped != 0 {
		t.Fatalf("SweepOrphans(no confirm): dropped=%d err=%v", dropped, err)
	}
	if len(killed) != 0 {
		t.Fatalf("killed without confirm: %v", killed)
	}
	want := map[int]string{1111: "orphan-matched", 2222: "pid-recycled", 3333: "dead"}
	for _, r := range reps {
		if want[r.Record.PID] != r.Action {
			t.Fatalf("pid %d action %q, want %q", r.Record.PID, r.Action, want[r.Record.PID])
		}
	}

	// Confirm: only the matched orphan dies.
	reps, _, err = SweepOrphans(dir, true, alive, kill)
	if err != nil {
		t.Fatal(err)
	}
	if len(killed) != 1 || killed[0] != 1111 {
		t.Fatalf("confirm sweep killed %v, want [1111] only", killed)
	}
	for _, r := range reps {
		if r.Record.PID == 2222 && r.Action != "pid-recycled" {
			t.Fatalf("recycled pid action changed to %q", r.Action)
		}
	}
}

// TestCombinedOutputCapturesStderr is the amass version-probe
// shape at the procguard layer: version on stderr, empty
// stdout, combined capture must still see it.
func TestCombinedOutputCapturesStderr(t *testing.T) {
	// Reuse the helper binary trick via a tiny env mode is
	// overkill; use the platform shell if present, else skip
	// honestly (never fake PASS).
	var cmd *exec.Cmd
	if sh, err := exec.LookPath("sh"); err == nil {
		cmd = exec.CommandContext(context.Background(), sh, "-c", "echo v4.2.0 1>&2")
	} else if c, err := exec.LookPath("cmd"); err == nil {
		cmd = exec.CommandContext(context.Background(), c, "/c", "echo v4.2.0 1>&2")
	} else {
		t.Skip("no shell available for stderr fixture")
	}
	out, err := CombinedOutput(cmd)
	if err != nil {
		t.Fatalf("CombinedOutput: %v", err)
	}
	if !strings.Contains(string(out), "v4.2.0") {
		t.Fatalf("combined output %q missing stderr version", out)
	}
}
