// Guided IDOR session capture + per-target persistence (wave8-B,
// 15 Dec 2026). User bugs: (1) new target entered -> previous
// session not saved; (2) target entered -> IDOR asks only
// test-a, never test-b.
//
// Root causes:
//   - Every new target got a FRESH session dir and only
//     scope.yaml was copied into it. Sessions captured in the
//     setup wizard (base config/sessions.json) or in a previous
//     target's session dir were never seeded, listed or offered
//     for resume, so they looked unsaved and capture restarted
//     at test-a for every target.
//   - promptAddSessions looped on len(stored) >= 2: any two
//     roles (test-a+test-c, or one login pasted twice) stopped
//     the loop, test-b was never explicitly offered, optional
//     test-c/test-admin were never offered, identical cookies
//     were accepted, and an aborted form ended capture silently.
//   - The store keyed by role only (fixed in core/sessions):
//     test-a for a new target overwrote the previous target's.
//
// Fix: the base store is the durable per-target vault. Seeding
// copies this target's sessions (exact binding, plus legacy
// unbound from the base only, with a verify warning) into the
// new session dir; capture writes through to the base bound to
// the target, so switching targets preserves both and returning
// to a target resumes its pair. The capture loop walks
// test-a -> test-b (mandatory offer) -> test-c -> test-admin
// (optional offer), re-asks on same-account FAIL, states the
// skip consequence per role, and offers keep/re-capture for
// existing sessions. Setup wizard/dashboard UI (Worker A lane)
// consumes sessions.CapturePlanLines/NextMissingRole; this file
// owns the backend + the target-entry capture loop.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core/sessions"
	"shikari/tui"
)

// seedSessionsForTarget copies resumable sessions for host into
// sessionDir's store and returns masked summary lines. Sources,
// in priority order: base store exact-target, previous session
// dirs exact-target (newest first), base store legacy-unbound
// (kept unbound, verify warning). Sessions bound to other
// targets are never copied. Existing sessionDir entries win.
func seedSessionsForTarget(base, sessionDir, host string) []string {
	host = sessions.NormalizeTarget(host)
	dst := sessions.NewStore(sessions.DefaultPath(sessionDir))
	existing, _ := dst.Load()
	have := map[string]bool{}
	for _, s := range existing {
		have[s.Key()] = true
	}
	var lines []string
	consider := func(list []sessions.Session, source string, allowUnbound bool) {
		for _, s := range list {
			t := sessions.NormalizeTarget(s.Target)
			if t != host && !(allowUnbound && t == "") {
				continue
			}
			if have[s.Key()] {
				continue
			}
			// Exact binding beats a seeded unbound fallback.
			if t == host {
				if _, dup := sessions.FindForTarget(mustLoad(dst), host, s.Role); dup {
					if cur, _ := sessions.FindForTarget(mustLoad(dst), host, s.Role); sessions.NormalizeTarget(cur.Target) == "" {
						_, _ = dst.RemoveTarget("", s.Role)
						delete(have, cur.Key())
					} else {
						continue
					}
				}
			}
			if err := dst.Add(s); err != nil {
				lines = append(lines, fmt.Sprintf("sessions: could not resume %s from %s: %v", s.Role, source, err))
				continue
			}
			have[s.Key()] = true
			if t == "" {
				lines = append(lines, fmt.Sprintf("sessions: resumed legacy unbound %s from %s - verify it belongs to %s (re-capture binds it)", s.Role, source, host))
			} else {
				lines = append(lines, fmt.Sprintf("sessions: resumed %s for %s from %s (previous session preserved)", s.Role, host, source))
			}
		}
	}
	if base != "" {
		if list, err := sessions.NewStore(sessions.DefaultPath(base)).Load(); err == nil {
			consider(list, "base store", false)
		}
		// Previous session dirs for the same target.
		dirs, _ := filepath.Glob(filepath.Join(base, "sessions", "*", "config", "sessions.json"))
		sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
		for _, p := range dirs {
			if filepath.Clean(filepath.Dir(filepath.Dir(p))) == filepath.Clean(sessionDir) {
				continue
			}
			if list, err := sessions.NewStore(p).Load(); err == nil {
				consider(list, "previous session "+filepath.Base(filepath.Dir(filepath.Dir(p))), false)
			}
		}
		if list, err := sessions.NewStore(sessions.DefaultPath(base)).Load(); err == nil {
			consider(list, "base store", true)
		}
	}
	return lines
}

func mustLoad(st *sessions.Store) []sessions.Session {
	list, _ := st.Load()
	return list
}

// writeThroughSessions persists sessionDir's target-bound
// sessions into the base vault so the next target switch (and
// the return to this target) preserves them.
func writeThroughSessions(base, sessionDir, host string) {
	if base == "" || filepath.Clean(base) == filepath.Clean(sessionDir) {
		return
	}
	host = sessions.NormalizeTarget(host)
	vault := sessions.NewStore(sessions.DefaultPath(base))
	for _, s := range mustLoad(sessions.NewStore(sessions.DefaultPath(sessionDir))) {
		if sessions.NormalizeTarget(s.Target) == host {
			_ = vault.Add(s)
		}
	}
}

// captureAsk decides one role: "capture", "keep", "edit" or
// "skip". existing is nil when the role is missing.
type captureAsk func(role string, existing *sessions.Session) (string, error)

// captureOne performs the actual capture for a role (form/proxy
// paste in production, synthetic in tests). It must store into
// sessionDir bound to host, or return an error.
type captureOne func(role string) error

// runGuidedCapture walks test-a -> test-b -> test-c ->
// test-admin for host. Required roles are always offered;
// optional roles are offered too. Same-account captures FAIL
// and re-ask the same role (max 3 attempts, then skip with
// consequence). Existing sessions offer keep/edit. Returns the
// roles captured or kept, in order.
func runGuidedCapture(sessionDir, host string, ask captureAsk, capture captureOne, out io.Writer) ([]string, error) {
	host = sessions.NormalizeTarget(host)
	st := sessions.NewStore(sessions.DefaultPath(sessionDir))
	var done []string
	for _, role := range sessions.CaptureRoles {
		attempts := 0
		for {
			list, err := st.Load()
			if err != nil {
				return done, err
			}
			existing, has := sessions.FindForTarget(list, host, role)
			var existingPtr *sessions.Session
			if has {
				existingPtr = &existing
			}
			action, err := ask(role, existingPtr)
			if err != nil {
				fmt.Fprintf(out, "session capture stopped at %s (%v) - consequence: %s\n", role, err, sessions.SkipConsequence(role))
				return done, nil
			}
			switch action {
			case "keep":
				if has {
					fmt.Fprintf(out, "  %s: kept existing session for %s\n", role, host)
					done = append(done, role)
				}
				goto nextRole
			case "skip":
				fmt.Fprintf(out, "  %s: skipped - consequence: %s\n", role, sessions.SkipConsequence(role))
				goto nextRole
			case "capture", "edit":
				attempts++
				if err := capture(role); err != nil {
					fmt.Fprintf(out, "  %s: capture failed (%v)\n", role, err)
					if attempts >= 3 {
						fmt.Fprintf(out, "  %s: giving up after %d attempts - consequence: %s\n", role, attempts, sessions.SkipConsequence(role))
						goto nextRole
					}
					continue // re-ask the SAME role
				}
				// Verify what landed: stored for this target and
				// distinct from every other account.
				list, err = st.Load()
				if err != nil {
					return done, err
				}
				got, ok := sessions.FindForTarget(list, host, role)
				if !ok {
					fmt.Fprintf(out, "  %s: FAIL - capture stored nothing for %s\n", role, host)
					if attempts >= 3 {
						goto nextRole
					}
					continue
				}
				if conflict := sessions.DistinctConflict(list, got); conflict != "" {
					fmt.Fprintf(out, "  %s: FAIL - identical cookies to %s (same account captured twice; IDOR would prove nothing). Re-capture %s logged in as a DIFFERENT test account.\n", role, conflict, role)
					_, _ = st.RemoveTarget(got.Target, role)
					if attempts >= 3 {
						fmt.Fprintf(out, "  %s: giving up after %d attempts - consequence: %s\n", role, attempts, sessions.SkipConsequence(role))
						goto nextRole
					}
					continue
				}
				fmt.Fprintf(out, "  %s: captured for %s (distinct verified, value never shown)\n", role, host)
				done = append(done, role)
				goto nextRole
			default:
				fmt.Fprintf(out, "  %s: unknown action %q - treated as skip; consequence: %s\n", role, action, sessions.SkipConsequence(role))
				goto nextRole
			}
		}
	nextRole:
	}
	return done, nil
}

// promptAddSessionsForTarget is the target-entry capture loop:
// seed resumable sessions, show the plan, then (on a TTY) walk
// the guided loop. Non-TTY prints the plan and the exact next
// role instead of silently doing nothing.
func promptAddSessionsForTarget(base, sessionDir, host string) error {
	for _, line := range seedSessionsForTarget(base, sessionDir, host) {
		fmt.Println(line)
	}
	st := sessions.NewStore(sessions.DefaultPath(sessionDir))
	list, err := st.Load()
	if err != nil {
		return err
	}
	for _, line := range sessions.CapturePlanLines(list, host) {
		fmt.Println(line)
	}
	if !tui.IsTTY() {
		if next := sessions.NextMissingRole(list, host, nil); next != "" {
			fmt.Printf("sessions: capture %s next with `shikari tui auth --dir %s` (then %s); skipping %s: %s\n",
				next, sessionDir, strings.Join(sessions.CaptureRoles, " -> "), next, sessions.SkipConsequence(next))
		}
		writeThroughSessions(base, sessionDir, host)
		return nil
	}
	ask := func(role string, existing *sessions.Session) (string, error) {
		return tui.ConfirmCaptureRole(role, host, existing != nil, sessions.RequiredRole(role), sessions.SkipConsequence(role))
	}
	capture := func(role string) error {
		// Browser-login pehle (user sirf login+Enter); chrome
		// na mile/fail ho to paste form fallback named.
		err := cmdAuthCapture([]string{"--role", role, "--target", host, "--own-account", "--store", sessions.DefaultPath(sessionDir)})
		if err != nil {
			fmt.Printf("sessions: browser-login capture nahi hua (%v) - paste form khul raha hai\n", err)
			return tui.RunAuthFormFor(sessionDir, role, host)
		}
		return nil
	}
	if _, err := runGuidedCapture(sessionDir, host, ask, capture, os.Stdout); err != nil {
		return err
	}
	writeThroughSessions(base, sessionDir, host)
	list, _ = st.Load()
	for _, line := range sessions.CapturePlanLines(list, host) {
		fmt.Println(line)
	}
	return nil
}

// pickBridgeAccounts selects the swap arms by ROLE for one
// target (test-a owner, test-b peer, test-c, test-admin), never
// by file order, and drops a peer identical to the owner.
func pickBridgeAccounts(list []sessions.Session, target string) map[string]sessions.Session {
	out := map[string]sessions.Session{}
	for _, role := range sessions.CaptureRoles {
		if s, ok := sessions.FindForTarget(list, target, role); ok {
			out[role] = s
		}
	}
	if a, okA := out["test-a"]; okA {
		for _, role := range []string{"test-b", "test-c", "test-admin"} {
			if s, ok := out[role]; ok && sessions.SameAccount(a, s) {
				delete(out, role)
			}
		}
	}
	return out
}

// bindSessionsToTarget binds unbound sessions in sessionDir to
// host (capture surfaces that store by role only, e.g. the
// wizard paste loop Worker A drives at target entry), drops a
// same-account duplicate with a FAIL line, and writes the bound
// pair through to the base vault. Returns masked lines.
func bindSessionsToTarget(base, sessionDir, host string) []string {
	host = sessions.NormalizeTarget(host)
	st := sessions.NewStore(sessions.DefaultPath(sessionDir))
	var lines []string
	for _, s := range mustLoad(st) {
		if sessions.NormalizeTarget(s.Target) == "" {
			bound := s
			bound.Target = host
			if err := st.Add(bound); err == nil {
				_, _ = st.RemoveTarget("", s.Role)
				lines = append(lines, fmt.Sprintf("sessions: bound %s to %s (preserved across target switches)", s.Role, host))
			}
		}
	}
	list := mustLoad(st)
	for _, role := range sessions.CaptureRoles {
		s, ok := sessions.FindForTarget(list, host, role)
		if !ok {
			continue
		}
		if conflict := sessions.DistinctConflict(list, s); conflict != "" {
			_, _ = st.RemoveTarget(s.Target, role)
			lines = append(lines, fmt.Sprintf("sessions: FAIL - %s carried identical cookies to %s (same account twice) - removed; re-capture %s logged in as a DIFFERENT test account", role, conflict, role))
			list = mustLoad(st)
		}
	}
	writeThroughSessions(base, sessionDir, host)
	return lines
}
