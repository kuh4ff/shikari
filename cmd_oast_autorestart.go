package main

// Wave4 OAST auto-restart (user order 15 Dec 2026: "whenever
// shikari restarts, OAST auto-restarts properly by itself").
//
// Contract:
//   - Only a previously-configured MANAGED collaborator revives:
//     config/oast-client.json must exist (the setup wizard's
//     --oast-managed wrote it). Never-configured and manual
//     --oast-url homes spawn nothing, silently.
//   - A deliberate `setup --only oast --oast-stop` persists
//     stopped:true and is honoured forever until an explicit
//     --oast-managed/--oast-restart. $SHIKARI_OAST_AUTOSTART=0
//     is the per-shell opt-out. A $SHIKARI_OAST_URL override
//     also skips the restart (the env collaborator wins the
//     resolver, so reviving the managed one would be waste).
//   - Alive client (PID + process name) is reused, never
//     duplicated. Dead client is restarted detached (wave3
//     spawn), the new URL rewrites config/oast.yaml and the
//     scope.yaml oast_url line, and one honest signal line is
//     printed. "(live)" is claimed only on client-ready proof
//     (registered payload URL printed + process alive); a full
//     callback PASS stays doctor --probe's job.
//   - Race-safe: an O_EXCL lock file serialises concurrent
//     starts; the loser waits, re-reads state, and reuses the
//     winner's client. A stale lock (>90s, holder died) is
//     broken once.
//   - Bounded: the caller passes the wait budget (TUI short,
//     hunt/diff longer). On timeout the spawned PID is already
//     persisted as pending, so the next start adopts it from
//     its log instead of spawning a duplicate. Failure is a
//     WARN/FAIL line with exact issue+fix; the tool continues.

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/oast"
	"shikari/tools"
)

// Seams for fail-first tests (fake process/client).
var (
	oastProcessAlive  = processAliveInteractsh
	oastStartManaged  = startManagedOASTTimeout
	oastResolveBinary = func() (string, bool) {
		bin, _, found := tools.Resolve("interactsh-client")
		return bin, found
	}
)

type oastEnsureSignal struct {
	Status    string // PASS | WARN | FAIL
	Skipped   bool   // never-configured / stopped / opt-out: no line
	Restarted bool
	PID       int
	Host      string
	Detail    string
	Fix       string
	LateHits  []oast.Record
}

// Line is the one signal line printed at tool start ("" when
// skipped: a fresh install must not be nagged on every start).
func (s oastEnsureSignal) Line() string {
	if s.Skipped {
		return ""
	}
	switch {
	case s.Restarted:
		return fmt.Sprintf("OAST restarted: %s (live)", s.Host)
	case s.Status == "PASS":
		return fmt.Sprintf("OAST live: %s (pid %d, reused)", s.Host, s.PID)
	case s.Status == "FAIL":
		return "OAST auto-restart FAIL: " + s.Detail + " | fix: " + s.Fix
	default:
		return "OAST WARN: " + s.Detail + " | fix: " + s.Fix
	}
}

func oastHostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// acquireOASTLock takes the cross-process restart lock, waiting
// up to wait for a concurrent starter to finish. Returns a
// release func; ok=false when the lock stayed held (caller then
// re-reads state and reuses whatever the holder produced).
func acquireOASTLock(home string, wait time.Duration) (func(), bool) {
	lockPath := filepath.Join(home, "config", "oast-client.lock")
	_ = os.MkdirAll(filepath.Join(home, "config"), 0o755)
	deadline := time.Now().Add(wait)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d %s\n", os.Getpid(), time.Now().Format(time.RFC3339))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, true
		}
		// Stale lock: holder died mid-restart. Break once.
		if fi, serr := os.Stat(lockPath); serr == nil && time.Since(fi.ModTime()) > 90*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return func() {}, false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ensureManagedOAST is the tool-start hook (TUI / hunt / diff /
// validate / auto / resume). It never blocks past timeout+lock
// wait and never fails the caller.
func ensureManagedOAST(home string, timeout time.Duration) oastEnsureSignal {
	if home == "" {
		return oastEnsureSignal{Skipped: true}
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_OAST_AUTOSTART")); v == "0" || strings.EqualFold(v, "off") {
		return oastEnsureSignal{Skipped: true, Detail: "SHIKARI_OAST_AUTOSTART=0"}
	}
	if _, ok := loadOASTClientState(home); !ok {
		return oastEnsureSignal{Skipped: true} // never configured managed
	}
	if env := strings.TrimSpace(os.Getenv(core.OASTEnv)); env != "" {
		return oastEnsureSignal{Status: "WARN",
			Detail: "SHIKARI_OAST_URL overrides the managed collaborator - auto-restart skipped",
			Fix:    "unset SHIKARI_OAST_URL to use the managed interactsh client, or keep the env collaborator"}
	}
	release, locked := acquireOASTLock(home, timeout+15*time.Second)
	defer release()
	_ = locked // even unlocked, the state re-read below is the guard

	st, ok := loadOASTClientState(home)
	if !ok {
		return oastEnsureSignal{Skipped: true}
	}
	if st.Stopped {
		return oastEnsureSignal{Skipped: true, Detail: "managed OAST deliberately stopped (--oast-stop)"}
	}
	// Late-poll first: callbacks that landed while the tool was
	// closed resolve against the persisted correlation store.
	// NEXT143: late-poll shared consumer se — candidate mint /
	// chain reopen / named gin-ti, count phenkna band. Yehi
	// hunt-start late-poll bhi hai (tool-start hook).
	late, _ := oast.ScanLateHits(home, oastInteractionsLogs(home, &st))
	_ = consumeOASTLateHits(home, late, nil)

	if st.PID > 0 && oastProcessAlive(st.PID) {
		// Adopt a pending spawn whose URL landed after a
		// previous start timed out: parse it from the log
		// instead of spawning a duplicate.
		if st.URL == "" {
			if data, err := os.ReadFile(st.LogPath); err == nil {
				if u := parseInteractshURL(string(data)); u != "" {
					st.URL = u
					_ = saveOASTClientState(home, st)
					_ = writeOASTYAML(home, u)
					_ = updateScopeOASTURL(home, u)
				}
			}
		}
		if st.URL != "" {
			// Keep yaml/scope in sync with the live client.
			if core.ReadOASTYAML(home) != st.URL {
				_ = writeOASTYAML(home, st.URL)
				_ = updateScopeOASTURL(home, st.URL)
			}
			return oastEnsureSignal{Status: "PASS", PID: st.PID, Host: oastHostOf(st.URL), LateHits: late}
		}
		return oastEnsureSignal{Status: "WARN", PID: st.PID, LateHits: late,
			Detail: fmt.Sprintf("managed interactsh-client (pid %d) is running but has printed no collaborator URL yet", st.PID),
			Fix:    "wait a few seconds and re-run, or `shikari setup --only oast --oast-restart --probe`"}
	}

	binary, found := oastResolveBinary()
	if !found {
		return oastEnsureSignal{Status: "FAIL", LateHits: late,
			Detail: "managed OAST was configured but interactsh-client is not installed - blind callbacks have nowhere to land",
			Fix:    "`shikari setup --only oast --oast-managed --oast-install --probe` (catalog install with consent), or `--oast-url <your-collaborator>`"}
	}
	nst, err := oastStartManaged(home, binary, timeout)
	if err != nil && nst.PID == 0 {
		// NEXT20 auto-retry: the client exited before
		// registering (transient egress/DNS blip is the
		// common case) -- one immediate retry, named in
		// the signal. A timeout leaves a pending PID and
		// is NOT retried (that would spawn a duplicate;
		// the next start adopts the pending client).
		time.Sleep(2 * time.Second)
		nst, err = oastStartManaged(home, binary, timeout)
		if err == nil {
			_ = updateScopeOASTURL(home, nst.URL)
			return oastEnsureSignal{Status: "PASS", Restarted: true, PID: nst.PID,
				Host: oastHostOf(nst.URL), LateHits: late,
				Detail: "recovered on auto-retry after the first spawn exited"}
		}
	}
	if err != nil {
		return oastEnsureSignal{Status: "FAIL", LateHits: late,
			Detail: "degraded: blind callbacks unavailable -- managed interactsh-client did not come back (auto-retry exhausted; next shikari/hunt/diff start retries again): " + core.Redact(err.Error()),
			Fix:    "check network egress to the interactsh server, then `shikari setup --only oast --oast-restart --probe`"}
	}
	_ = updateScopeOASTURL(home, nst.URL)
	return oastEnsureSignal{Status: "PASS", Restarted: true, PID: nst.PID,
		Host: oastHostOf(nst.URL), LateHits: late}
}

// updateScopeOASTURL rewrites the oast_url line in
// config/scope.yaml (appending it when absent), preserving
// every other line byte-for-byte. No scope file = no-op: the
// canonical config/oast.yaml already carries the URL.
func updateScopeOASTURL(home, collaborator string) error {
	path := filepath.Join(home, "config", "scope.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "oast_url:") {
			lines[i] = "oast_url: " + collaborator
			found = true
		}
	}
	if !found {
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		lines = append(lines, "oast_url: "+collaborator, "")
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
}

// oastAutoRestartHome resolves which home's managed OAST a
// command start should revive: an explicit --scope anchors to
// that scope's home, a TUI --dir anchors there, else the
// resolved process home.
func oastAutoRestartHome(cmd string, args []string) string {
	if scopePath := flagVal(args, "--scope", ""); scopePath != "" {
		if abs, err := filepath.Abs(scopePath); err == nil {
			return filepath.Dir(filepath.Dir(abs))
		}
	}
	if cmd == "tui" {
		if dir := flagVal(args, "--dir", ""); dir != "" && dir != "." {
			if abs, err := filepath.Abs(dir); err == nil {
				return abs
			}
		}
	}
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	return findManagedOASTHome(home)
}

// findManagedOASTHome walks up from a session dir to the base
// home holding config/oast-client.json (sessions/<id> -> home),
// so a hunt inside a TUI session revives the base managed
// client instead of finding no state and skipping.
func findManagedOASTHome(home string) string {
	dir := home
	for i := 0; i < 4 && dir != ""; i++ {
		if _, ok := loadOASTClientState(dir); ok {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return home
}

// maybeAutoRestartOAST runs at tool start for the surfaces that
// can emit or consume OAST callbacks. One line, never blocks
// the command on failure. SHIKARI_OAST_WAIT does not apply here;
// the budget is the client-registration wait.
func maybeAutoRestartOAST(cmd string, args []string) {
	timeout := 20 * time.Second
	if cmd == "tui" {
		timeout = 12 * time.Second // never stall the TUI open
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_OAST_RESTART_WAIT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}
	sig := ensureManagedOAST(oastAutoRestartHome(cmd, args), timeout)
	if line := sig.Line(); line != "" {
		fmt.Println(line)
	}
	for _, rec := range sig.LateHits {
		fmt.Printf("OAST late callback: %s %s param=%s rung=%s protocol=%s source=%s at %s (token %s, hunter %s)\n",
			rec.Method, rec.Endpoint, rec.Param, rec.Rung, rec.Protocol, rec.Source, rec.HitAt, rec.Token, rec.Hunter)
	}
}
