// Package procguard owns tool-child process-tree lifetime
// (fix-wave Lane C, 19 Dec 2026 zombie root cause).
//
// Before this package every runner used exec.CommandContext +
// WaitDelay: context cancel killed only the DIRECT child, so a
// daemonising grandchild (amass engine, interactsh-client
// helper, nuclei browser) survived the run, the timeout, and
// shikari itself. WaitDelay only bounded the pipe wait; it
// never killed the tree.
//
// Contract:
//   - Windows: each guarded child is assigned to a Job Object
//     with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Closing the job
//     (run end, timeout, session Close, or shikari process
//     exit) terminates every process still in the job.
//     Assignment happens immediately after Start; a grandchild
//     spawned in the sub-millisecond window before assignment
//     is the one named residual (CREATE_SUSPENDED + thread
//     resume is not exposed by os/exec).
//   - Non-Windows: the child starts in its own process group
//     (Setpgid); KillTree/Close signal the whole group
//     (negative PID), never just the leader.
//   - Long-lived helpers (managed OAST, session clients) are
//     recorded in a PID registry (pid + name + cmdline +
//     start time) so the NEXT run can report orphans by name.
//     Orphan cleanup NEVER kills on PID alone: the caller must
//     confirm and the live cmdline must still match the
//     registry row (recycled PIDs are reported, not killed).
package procguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Guard is one tool child's tree-lifetime handle. The zero
// value is not usable; call Prepare before cmd.Start.
type Guard struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	pid    int
	closed bool
	// platform state (job handle on Windows, pgid on Unix)
	plat platformState
}

// Prepare arms cmd for tree-kill BEFORE Start (process
// group on Unix). Returns the Guard; call Attach right
// after cmd.Start and Close when the run is done.
//
// Prepare does NOT touch cmd.Cancel: os/exec rejects a
// non-nil Cancel on a cmd not created with CommandContext
// (the long-lived session client is a plain Command). Use
// PrepareContext for CommandContext cmds so a context
// timeout kills the whole tree, not only the direct child.
func Prepare(cmd *exec.Cmd) *Guard {
	g := &Guard{cmd: cmd}
	quoteBatPlatform(cmd) // laneN6: .bat/.cmd metachar quoting
	preparePlatform(cmd, g)
	return g
}

// PrepareContext is Prepare for exec.CommandContext cmds:
// cmd.Cancel is overridden so context cancel/timeout kills
// the whole tree (the default Process.Kill is direct-child
// only -- the zombie bug). Callers that set their own
// cmd.Cancel must do so before PrepareContext (tree-kill
// wins, deliberately: it is the invariant).
func PrepareContext(cmd *exec.Cmd) *Guard {
	g := Prepare(cmd)
	cmd.Cancel = func() error {
		return g.KillTree()
	}
	return g
}

// Attach binds the started child to the guard (Windows: assign
// to the kill-on-close Job Object; Unix: record the pgid the
// child was started in). Must be called immediately after a
// successful cmd.Start. A failed attach is returned loudly --
// the caller decides whether an unguarded child may run; the
// choke points log it in the tool note, never silently.
func (g *Guard) Attach() error {
	if g == nil || g.cmd == nil || g.cmd.Process == nil {
		return fmt.Errorf("procguard: Attach before Start")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pid = g.cmd.Process.Pid
	if err := refuseSelfPID(g.pid, "Attach"); err != nil {
		return err
	}
	return attachPlatform(g)
}

// refuseSelfPID is the silent-exit guard (24 Dec 2026 P0): the
// pipeline process died mid-xpath-deep with exit code 1, no
// error line, defers never run. TerminateJobObject(job, 1) and
// taskkill /F both produce exactly exit 1 with no output when
// the victim is shikari itself, so no procguard path may ever
// arm a kill-on-close job, terminate a job, or taskkill a tree
// rooted at this process -- a pid mix-up must degrade to a
// named error, never a silent self-kill.
func refuseSelfPID(pid int, op string) error {
	if pid > 0 && pid == os.Getpid() {
		return fmt.Errorf("procguard: %s refused: pid %d is this shikari process itself", op, pid)
	}
	return nil
}

// PID returns the guarded child's PID (0 before Attach).
func (g *Guard) PID() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pid
}

// KillTree terminates the child AND every descendant still in
// its job/process-group. Safe to call more than once and
// before Attach (falls back to killing the direct child).
func (g *Guard) KillTree() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	if err := refuseSelfPID(g.pid, "KillTree"); err != nil {
		return err
	}
	if g.cmd != nil && g.cmd.Process != nil {
		if err := refuseSelfPID(g.cmd.Process.Pid, "KillTree"); err != nil {
			return err
		}
	}
	if err := killTreePlatform(g); err != nil {
		// Last resort: at least the direct child dies.
		if g.cmd != nil && g.cmd.Process != nil {
			_ = g.cmd.Process.Kill()
		}
		return err
	}
	return nil
}

// Close ends the guard: on Windows closing the job handle
// kills any grandchild still alive (kill-on-close); on Unix
// the process group is signalled. This is the run-end reap:
// a tool that exits 0 but leaves a daemon behind does not
// leak it past the run. Idempotent.
func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	// Closing a kill-on-close job terminates every member; if
	// this guard somehow names shikari itself, closing it is a
	// silent self-kill (exit 1, no line). Refuse, named.
	if err := refuseSelfPID(g.pid, "Close"); err != nil {
		return err
	}
	g.closed = true
	return closePlatform(g)
}

// Run is cmd.Run with tree lifetime: Prepare, Start, Attach,
// Wait, Close (reap leftovers). Attach failure does not abort
// the run (the tool may still be the only way to get the
// data) but the tree-kill fallback in KillTree still applies
// on context cancel via taskkill/group signal.
func Run(cmd *exec.Cmd) error {
	return runGuarded(cmd, Prepare(cmd))
}

// RunContext is Run for exec.CommandContext cmds (context
// cancel kills the tree via PrepareContext).
func RunContext(cmd *exec.Cmd) error {
	return runGuarded(cmd, PrepareContext(cmd))
}

func runGuarded(cmd *exec.Cmd, g *Guard) error {
	if err := cmd.Start(); err != nil {
		_ = g.Close()
		return err
	}
	_ = g.Attach() // named residual: see package contract
	err := cmd.Wait()
	_ = g.Close()
	return err
}

// Output is cmd.Output with tree lifetime, for
// exec.CommandContext cmds (context cancel = tree kill). It mirrors
// os/exec semantics: Stdout must be nil; when Stderr is nil
// the ExitError carries the captured stderr.
func Output(cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil {
		return nil, fmt.Errorf("procguard: Stdout already set")
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	captureErr := cmd.Stderr == nil
	var errBuf bytes.Buffer
	if captureErr {
		cmd.Stderr = &errBuf
	}
	err := RunContext(cmd)
	if err != nil && captureErr {
		if ee, ok := err.(*exec.ExitError); ok {
			ee.Stderr = errBuf.Bytes()
		}
	}
	return buf.Bytes(), err
}

// CombinedOutput is cmd.CombinedOutput with tree lifetime
// for exec.CommandContext cmds: stdout and stderr
// interleaved into one buffer. Version probes use this
// (amass v4 prints its version to stderr).
func CombinedOutput(cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil {
		return nil, fmt.Errorf("procguard: Stdout already set")
	}
	if cmd.Stderr != nil {
		return nil, fmt.Errorf("procguard: Stderr already set")
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := RunContext(cmd)
	return buf.Bytes(), err
}

// --- long-lived helper PID registry + orphan sweep ---

// HelperRecord is one registry row for a deliberately
// long-lived helper (managed OAST client, session client).
// Cmdline is the match key for orphan cleanup: PID alone is
// never enough (PIDs recycle).
type HelperRecord struct {
	PID       int    `json:"pid"`
	Name      string `json:"name"`
	Cmdline   string `json:"cmdline"`
	Started   string `json:"started"` // RFC3339
	SessionID string `json:"session_id,omitempty"`
}

// RegistryFile is the registry file name inside a session or
// config dir.
const RegistryFile = "helpers.jsonl"

// RegisterHelper appends one helper row to dir/helpers.jsonl.
// Best-effort by design at call sites (a registry write
// failure must not kill a working OAST session) but the
// error is returned so callers can name it.
func RegisterHelper(dir string, rec HelperRecord) error {
	if rec.PID <= 0 {
		return fmt.Errorf("procguard: helper record with no pid")
	}
	if rec.Started == "" {
		rec.Started = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, RegistryFile),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(data, '\n'))
	return err
}

// LoadHelpers reads the registry; a missing file is an empty
// registry, a corrupt line is skipped and counted in dropped
// (never silently: the caller reports it).
func LoadHelpers(dir string) (recs []HelperRecord, dropped int, err error) {
	data, err := os.ReadFile(filepath.Join(dir, RegistryFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec HelperRecord
		if json.Unmarshal([]byte(line), &rec) != nil || rec.PID <= 0 {
			dropped++
			continue
		}
		recs = append(recs, rec)
	}
	return recs, dropped, nil
}

// OrphanReport is one registry row judged at next-run start.
type OrphanReport struct {
	Record  HelperRecord
	Alive   bool   // a process with this PID exists
	Matched bool   // ...and its cmdline still matches the row
	Action  string // "dead" | "orphan-matched" | "pid-recycled" | "killed" | "kill-failed"
	Detail  string
}

// CheckOrphans judges every registry row WITHOUT killing
// anything. alive(pid) returns (exists, liveCmdline). A row
// whose PID lives but whose cmdline does not match is a
// recycled PID: reported, never a kill candidate.
func CheckOrphans(dir string, alive func(pid int) (bool, string)) ([]OrphanReport, int, error) {
	recs, dropped, err := LoadHelpers(dir)
	if err != nil {
		return nil, dropped, err
	}
	var out []OrphanReport
	for _, rec := range recs {
		rep := OrphanReport{Record: rec}
		exists, liveCmd := alive(rec.PID)
		rep.Alive = exists
		switch {
		case !exists:
			rep.Action = "dead"
			rep.Detail = "helper already exited; registry row is stale"
		case cmdlineMatches(rec.Cmdline, liveCmd):
			rep.Matched = true
			rep.Action = "orphan-matched"
			rep.Detail = "helper still running with matching cmdline; reuse it or confirm cleanup"
		default:
			rep.Action = "pid-recycled"
			rep.Detail = "pid now belongs to a different command; never killed"
		}
		out = append(out, rep)
	}
	return out, dropped, nil
}

// SweepOrphans is CheckOrphans plus cleanup of MATCHED
// orphans only, and only when confirm is true (the user's
// explicit go-ahead, surfaced by the caller). With
// confirm=false it is a pure report -- the default at
// run start. kill(pid) must kill the tree, not just the pid
// (callers pass a taskkill /T or group kill).
func SweepOrphans(dir string, confirm bool,
	alive func(pid int) (bool, string),
	kill func(pid int) error) ([]OrphanReport, int, error) {
	reps, dropped, err := CheckOrphans(dir, alive)
	if err != nil || !confirm {
		return reps, dropped, err
	}
	for i := range reps {
		if reps[i].Action != "orphan-matched" {
			continue
		}
		if kerr := kill(reps[i].Record.PID); kerr != nil {
			reps[i].Action = "kill-failed"
			reps[i].Detail = kerr.Error()
		} else {
			reps[i].Action = "killed"
			reps[i].Detail = "matched orphan tree killed after explicit confirm"
		}
	}
	return reps, dropped, nil
}

// cmdlineMatches is the orphan identity test: the live
// cmdline must contain the registry cmdline's binary token
// AND every distinctive argument token. Conservative by
// design -- a mismatch means "do not kill".
func cmdlineMatches(recorded, live string) bool {
	recorded = strings.TrimSpace(recorded)
	live = strings.TrimSpace(live)
	if recorded == "" || live == "" {
		return false
	}
	liveLower := strings.ToLower(live)
	for _, tok := range strings.Fields(recorded) {
		tok = strings.Trim(tok, `"'`)
		if len(tok) < 3 {
			continue // flags like -v are not identity
		}
		if !strings.Contains(liveLower, strings.ToLower(tok)) {
			return false
		}
	}
	return true
}

// DefaultRegistryDir is where long-lived helper rows live
// when a caller has no session/config dir of its own:
// $SHIKARI_HOME, else ~/.shikari. Empty when neither
// resolves (registry then skipped, named by caller).
func DefaultRegistryDir() string {
	if h := os.Getenv("SHIKARI_HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".shikari")
}
