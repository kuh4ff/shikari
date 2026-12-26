package main

// Lane D authenticated-lane truth (fix-wave 19 Dec 2026, P0-4).
//
// Live fact: 11,845 requests, 6,111 x 401 unauthenticated,
// authenticated surface 0, and no named coverage hole anywhere a
// reader would see it. Now: the 401/403 bucket folds into
// distinct auth-surface patterns (events.AuthSurface), hunt end
// writes auth-surface.json (bucket + IDOR a/b/no-session plan +
// banner), emits an auth_coverage journal event, and prints the
// coverage-hole banner when no live session exists. A session is
// user input: absent session = named BLOCKED/coverage-hole,
// never a fake PASS, never an invented session.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"shikari/core/events"
)

// authSurfaceFile is auth-surface.json: the auth bucket, the
// deterministic own-objects IDOR plan, and the banner verdict.
type authSurfaceFile struct {
	LiveSessions     int                    `json:"live_sessions"`
	RawUnauth        int                    `json:"raw_unauth_401_403"`
	DistinctPatterns int                    `json:"distinct_patterns"`
	Patterns         []events.AuthPattern   `json:"patterns"`
	IDORPlan         []events.IDORPlanEntry `json:"idor_plan"`
	Banner           string                 `json:"banner,omitempty"`
	Blocked          string                 `json:"blocked,omitempty"`
}

// writeAuthCoverage records the auth-surface truth at hunt end
// and returns the banner ("" when a live session exists).
// liveSessions is the live-checked session count from cmdHunt.
func writeAuthCoverage(runDir string, liveSessions int) string {
	patterns, raw := events.AuthSurface()
	banner := events.AuthCoverageBanner(liveSessions, raw, len(patterns))
	rec := authSurfaceFile{
		LiveSessions:     liveSessions,
		RawUnauth:        raw,
		DistinctPatterns: len(patterns),
		Patterns:         patterns,
		IDORPlan:         events.IDORPlan(patterns),
		Banner:           banner,
	}
	if liveSessions == 0 {
		rec.Blocked = "BLOCKED: authenticated IDOR/access-control lane needs user-supplied test-a/test-b sessions " +
			"(capture: shikari auth capture --role test-a --target <host> --own-account, then test-b); plan recorded, execution not faked"
	} else if liveSessions == 1 {
		rec.Blocked = "DEGRADED: only 1 live session - single-account surface testable, cross-account IDOR swap NOT tested " +
			"(capture/re-capture the missing or expired role: shikari auth capture --role test-b --target <host> --own-account, then shikari auth test); plan recorded, swap execution not faked"
	}
	if rec.Patterns == nil {
		rec.Patterns = []events.AuthPattern{}
	}
	if rec.IDORPlan == nil {
		rec.IDORPlan = []events.IDORPlanEntry{}
	}
	if data, err := json.MarshalIndent(rec, "", "  "); err == nil && runDir != "" {
		_ = os.WriteFile(filepath.Join(runDir, "auth-surface.json"), append(data, '\n'), 0o644)
	}
	events.Emit(events.AuthCoverage(liveSessions, raw, len(patterns)))
	return banner
}

// authSessionPrompt is the target-choice capture prompt printed
// at hunt start when no live session exists. Non-blocking: the
// hunt proceeds unauthenticated, but the hole is named up front
// instead of discovered in the report. Existing capture flow:
// `shikari auth add --role <role> --paste` (also setup sessions).
func authSessionPrompt(liveSessions int) string {
	if liveSessions >= 2 {
		return ""
	}
	if liveSessions == 1 {
		// NEXT21: expired/missing test-b with live test-a used
		// to print nothing -- hunt read as fully authenticated
		// while the swap lane was dead.
		return "auth: degraded - only 1 live test-account session, IDOR swap will NOT run (needs test-a AND test-b live+distinct). " +
			"Capture or re-capture the missing/expired role: `shikari auth capture --role test-b --target <host> --own-account`, verify with `shikari auth test`, then re-run. Continuing single-account + unauthenticated."
	}
	return fmt.Sprintf("auth: no live test-account session - authenticated surface will NOT be tested " +
		"(IDOR/access-control coverage 0). Capture your own test accounts first: " +
		"`shikari auth capture --role test-a --target <host> --own-account` then `--role test-b`, and re-run. Continuing unauthenticated.")
}
