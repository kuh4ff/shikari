package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Wave2-T: WSL detection probes must be time-bounded. A hung wsl.exe
// (wedged VM service) previously hung `tools status` forever because
// the probes used exec.Command with no context.
func TestWave2TExecProbeTimeout(t *testing.T) {
	var name string
	var args []string
	if runtime.GOOS == "windows" {
		name, args = "ping", []string{"-n", "10", "127.0.0.1"}
	} else {
		name, args = "sleep", []string{"10"}
	}
	start := time.Now()
	_, err := execProbe(300*time.Millisecond, name, args...)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("execProbe of a long-running command must error on timeout")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("execProbe took %v, want bounded by the 300ms timeout", elapsed)
	}
}

func TestWave2TExecProbeFast(t *testing.T) {
	var name string
	var args []string
	if runtime.GOOS == "windows" {
		name, args = "cmd", []string{"/c", "echo", "ok"}
	} else {
		name, args = "echo", []string{"ok"}
	}
	out, err := execProbe(10*time.Second, name, args...)
	if err != nil {
		t.Fatalf("execProbe fast command: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("execProbe returned no output")
	}
}

// TestExecProbeHelperProcess is not a test: it is the fake probe
// target re-execed by TestExecProbePipeHoldingGrandchild.
// "spawn" starts a "hang" grandchild inheriting stdout/stderr
// and exits at once - the wedged-WSL shape where wsl.exe dies
// but the relay keeps the output pipe open (18 Dec 2026).
func TestExecProbeHelperProcess(t *testing.T) {
	switch os.Getenv("SHIKARI_EXECPROBE_HELPER") {
	case "hang":
		time.Sleep(20 * time.Second)
	case "spawn":
		cmd := exec.Command(os.Args[0], "-test.run=TestExecProbeHelperProcess")
		cmd.Env = append(os.Environ(), "SHIKARI_EXECPROBE_HELPER=hang")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn grandchild: %v", err)
		}
		if pf := os.Getenv("SHIKARI_EXECPROBE_PIDFILE"); pf != "" {
			_ = os.WriteFile(pf, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
		}
	default:
		t.Skip("helper process only")
	}
}

// Regression: execProbe must return bounded by probeWaitDelay
// even when a grandchild holds the stdout pipe after the probed
// process exits. Without WaitDelay this blocked for the
// grandchild's whole 20s (in production: indefinitely, the
// TestRunExploitDBMissing external-suite hang).
func TestExecProbePipeHoldingGrandchild(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Setenv("SHIKARI_EXECPROBE_HELPER", "spawn")
	t.Setenv("SHIKARI_EXECPROBE_PIDFILE", pidFile)
	start := time.Now()
	_, _ = execProbe(10*time.Second, os.Args[0], "-test.run=TestExecProbeHelperProcess")
	elapsed := time.Since(start)
	if data, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	}
	if elapsed > 8*time.Second {
		t.Fatalf("execProbe with pipe-holding grandchild took %v, want bounded near probeWaitDelay %v", elapsed, probeWaitDelay)
	}
}

// Regression: a wedged guest must fail presence probes fast
// (circuit breaker), not pay the full probe timeout per binary,
// and the batch probe must surface blocked, not all-missing.
func TestWSLGuestDownBreakerFastFail(t *testing.T) {
	markWSLGuestDown()
	defer clearWSLGuestDown()
	start := time.Now()
	if WSLToolPresent("kali-linux", "shikari-breaker-probe-nonexistent") {
		t.Fatal("guest down: WSLToolPresent must report not-present")
	}
	if _, err := WSLPresentBatchE("kali-linux", []string{"sh"}); err == nil {
		t.Fatal("guest down: WSLPresentBatchE must surface a blocked error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("guest-down probes took %v, want fast-fail", elapsed)
	}
}

// Every WSL tool command is pipe-bounded at construction, even
// for callers that forget their own WaitDelay.
func TestWSLCommandContextWaitDelay(t *testing.T) {
	if cmd := WSLCommandContext(t.Context(), "kali-linux", "nmap", "-sV"); cmd.WaitDelay != wslCmdWaitDelay {
		t.Fatalf("WSLCommandContext WaitDelay = %v, want %v", cmd.WaitDelay, wslCmdWaitDelay)
	}
	if cmd := WSLCommandContextEnv(t.Context(), "kali-linux", "wpscan", []string{"A=b"}, "--help"); cmd.WaitDelay != wslCmdWaitDelay {
		t.Fatalf("WSLCommandContextEnv WaitDelay = %v, want %v", cmd.WaitDelay, wslCmdWaitDelay)
	}
}
