package external

// Wave3-resume regression tests (15 Dec 2026 full-suite
// failures): bounded tool waits (pipe-holding grandchildren),
// credential gates before DNS, and MSF summaries on every
// early-return path.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// TestWave3ResumeHelperProcess is not a test: it is the fake
// tool the bounded-wait tests re-exec. Mode comes from
// SHIKARI_W3R_HELPER: "hang" sleeps (a tool that never
// finishes); "spawn" starts a "hang" grandchild inheriting
// stdout/stderr and exits at once (a tool whose helper keeps
// the output pipes open after the tool itself is gone - the
// shape that hung RunDalfox for 60m on 15 Dec 2026).
func TestWave3ResumeHelperProcess(t *testing.T) {
	switch os.Getenv("SHIKARI_W3R_HELPER") {
	case "hang":
		time.Sleep(20 * time.Second)
	case "spawn":
		cmd := exec.Command(os.Args[0], "-test.run=TestWave3ResumeHelperProcess")
		cmd.Env = append(os.Environ(), "SHIKARI_W3R_HELPER=hang")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn grandchild: %v", err)
		}
		if pf := os.Getenv("SHIKARI_W3R_PIDFILE"); pf != "" {
			_ = os.WriteFile(pf, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
		}
		// Exit immediately WITHOUT waiting: the grandchild
		// keeps the pipes open for 20s.
	default:
		t.Skip("helper process only")
	}
}

// runBounded runs runRecon against the helper in the given
// mode and fails if it does not return within limit.
func runBounded(t *testing.T, mode string, timeout, limit time.Duration) (exit int, timedOut bool, elapsed time.Duration) {
	t.Helper()
	t.Setenv("SHIKARI_W3R_HELPER", mode)
	type result struct {
		exit     int
		timedOut bool
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		_, exit, timedOut, _ := runRecon("", timeout, -1,
			os.Args[0], "-test.run=TestWave3ResumeHelperProcess")
		done <- result{exit, timedOut}
	}()
	select {
	case r := <-done:
		return r.exit, r.timedOut, time.Since(start)
	case <-time.After(limit):
		t.Fatalf("runRecon(%s) did not return within %s (timeout %s): unbounded pipe wait", mode, limit, timeout)
		return 0, false, 0
	}
}

func TestWave3ResumeHangingToolBounded(t *testing.T) {
	old := toolWaitDelay
	toolWaitDelay = 500 * time.Millisecond
	t.Cleanup(func() { toolWaitDelay = old })

	// The tool itself hangs: the context timeout kills it and
	// the runner reports the timeout, bounded.
	_, timedOut, elapsed := runBounded(t, "hang", time.Second, 10*time.Second)
	if !timedOut {
		t.Errorf("hanging tool: timedOut = false, want true")
	}
	if elapsed > 5*time.Second {
		t.Errorf("hanging tool took %s, want bounded near the 1s timeout", elapsed)
	}

	// The tool exits but its grandchild holds the stdout pipe
	// for 20s: without WaitDelay, Output waits for pipe EOF
	// long past the context timeout (the dalfox hang). With
	// it, the runner returns shortly after the tool exits.
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Setenv("SHIKARI_W3R_PIDFILE", pidFile)
	_, _, elapsed = runBounded(t, "spawn", time.Second, 10*time.Second)
	// Reap the grandchild we spawned so it cannot hold the
	// test binary open after the test ends.
	if data, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Kill()
			}
		}
	}
	if elapsed > 5*time.Second {
		t.Errorf("pipe-holding grandchild took %s, want bounded by WaitDelay", elapsed)
	}
}

// The credential gate must fire before any DNS resolution: an
// unresolvable target with no key reports the missing key
// (the actionable reason), never a DNS failure. Offline, this
// is every target - the 15 Dec full suite failed exactly here.
func TestWave3ResumeShodanKeyGateBeforeDNS(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	s := testScope()
	s.Target = "not-a-real-host!!!"
	st := RunShodan(s, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "keys add shodan") {
		t.Fatalf("shodan without a key must skip naming `keys add shodan` before DNS, got %+v", st)
	}
}

func TestWave3ResumeCensysKeyGateBeforeDNS(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	s := testScope()
	s.Target = "not-a-real-host!!!"
	st := RunCensys(s, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "keys add censys_pat") {
		t.Fatalf("censys without a credential must skip naming `keys add censys_pat` before DNS, got %+v", st)
	}
}

// Every MSF early return writes its summary file: a skipped
// run is evidence with a reason, never a missing file.
func TestWave3ResumeMSFSummariesOnSkip(t *testing.T) {
	// Scanner, no ports / possibly no msfconsole: msf.json
	// exists either way, ran=false, skip reason recorded.
	out := t.TempDir()
	if _, _, skips := RunMSFScanners(msfScope("192.0.2.1"), msfInv(), out, true, nil); len(skips) == 0 {
		t.Fatal("scanner with no ports must skip with a reason")
	}
	data, err := os.ReadFile(filepath.Join(out, "msf.json"))
	if err != nil {
		t.Fatalf("msf.json summary missing on skip: %v", err)
	}
	var scan MSFScanSummary
	if err := json.Unmarshal(data, &scan); err != nil {
		t.Fatalf("msf.json is not valid JSON: %v", err)
	}
	if scan.Ran || len(scan.Skipped) == 0 {
		t.Fatalf("msf.json = %+v, want ran=false with a skipped reason", scan)
	}

	// Auth gate (not approved): msf-auth.json written.
	out = t.TempDir()
	if _, _, skips := RunMSFAuth(msfScope("192.0.2.1"), msfInv(), out, false, "u", "p", nil); len(skips) == 0 {
		t.Fatal("unapproved msf-auth must skip")
	}
	if _, err := os.Stat(filepath.Join(out, "msf-auth.json")); err != nil {
		t.Fatalf("msf-auth.json summary missing on gate skip: %v", err)
	}

	// Exploit validation (unknown target): msf-exploit.json
	// written.
	out = t.TempDir()
	cands := []core.Candidate{{ID: "EV-001", Module: "inj_sqli", URL: "http://192.0.2.1/search?q=1"}}
	if _, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-999", "exploit/linux/http/test_module", "", "", out, nil, true); len(skips) == 0 {
		t.Fatal("unknown exploit target must skip")
	}
	if _, err := os.Stat(filepath.Join(out, "msf-exploit.json")); err != nil {
		t.Fatalf("msf-exploit.json summary missing on validation skip: %v", err)
	}
}
