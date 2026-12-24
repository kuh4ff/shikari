// Batch 5 (cred-lane) tests — shared keys model (keys.go).
package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/keys"
	"shikari/core/preflight"
)

// fakeValidator is a KeysValidator that returns a canned
// result and records what it was asked to validate.
type fakeValidator struct {
	result keys.Result
	calls  int
	lastID string
	last   keys.Entry
}

func (f *fakeValidator) Validate(_ context.Context, id string, e keys.Entry) keys.Result {
	f.calls++
	f.lastID, f.last = id, e
	return f.result
}

func mustTempStore(t *testing.T) (*keys.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st := keys.NewStore(filepath.Join(dir, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	return st, dir
}

func TestKeysSummaryDistinctCounts(t *testing.T) {
	rows := []KeyRow{
		{Status: keys.StatusOK}, {Status: keys.StatusOK},
		{Status: keys.StatusExpired}, {Status: keys.StatusInvalid},
		{Status: keys.StatusMissing},
	}
	// Distinct identities only: 2 ok of 5, one of each bad state.
	want := "keys 2/5 ok · 1 expired · 1 invalid · 1 missing"
	if got := KeysSummary(rows); got != want {
		t.Fatalf("KeysSummary = %q, want %q", got, want)
	}
	if worst := WorstStatus(rows); worst != keys.StatusInvalid {
		t.Fatalf("WorstStatus = %q, want invalid", worst)
	}
	// An all-ok set is the only green indicator.
	if worst := WorstStatus([]KeyRow{{Status: keys.StatusOK}}); worst != keys.StatusOK {
		t.Fatalf("WorstStatus(all ok) = %q, want ok", worst)
	}
}

func TestBuildKeyRowsEmptyStore(t *testing.T) {
	st, _ := mustTempStore(t)
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	rows := BuildKeyRows(st, nil, now)
	if len(rows) != 14 {
		t.Fatalf("empty store must give 14 rows, got %d", len(rows))
	}
	for _, r := range rows {
		if r.Status != keys.StatusMissing || r.Source != "missing" {
			t.Fatalf("row %s must be missing/missing, got %s/%s", r.IdentityID, r.Status, r.Source)
		}
		if r.LastValidatedRel(now) != "never" {
			t.Fatalf("row %s last_validated must be 'never', got %q", r.IdentityID, r.LastValidatedRel(now))
		}
		if r.ExpiryRel(now) != "" {
			t.Fatalf("row %s expiry must be empty, got %q", r.IdentityID, r.ExpiryRel(now))
		}
	}
	if got := KeysSummary(rows); got != "keys 0/14 ok · 14 missing" {
		t.Fatalf("empty summary = %q", got)
	}
}

func TestBuildKeyRowsStoredOKAndEnv(t *testing.T) {
	st, _ := mustTempStore(t)
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	if err := st.Put("wpscan", &keys.Entry{
		Value:         "0123456789abcdefghij0123456789ab",
		LastValidated: now.Format(time.RFC3339),
		LastStatus:    keys.StatusOK,
		Expires:       now.Add(6 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	// Env-resolved identity: Shodan via env var only.
	t.Setenv("SHODAN_API_KEY", "0123456789abcdefghij0123456789")
	rows := BuildKeyRows(st, nil, now)
	byID := map[string]KeyRow{}
	for _, r := range rows {
		byID[r.IdentityID] = r
	}
	wp := byID["wpscan"]
	if wp.Status != keys.StatusOK || wp.Source != "store" {
		t.Fatalf("wpscan must be ok/store, got %s/%s", wp.Status, wp.Source)
	}
	if wp.LastValidatedRel(now) != "just now" {
		t.Fatalf("wpscan last_validated must be 'just now', got %q", wp.LastValidatedRel(now))
	}
	if wp.ExpiryRel(now) != "expires in 6d" {
		t.Fatalf("wpscan expiry must be 'expires in 6d', got %q", wp.ExpiryRel(now))
	}
	if wp.PillText() != "[ok]" {
		t.Fatalf("wpscan pill must be [ok], got %q", wp.PillText())
	}
	sh := byID["shodan"]
	if sh.Status != keys.StatusUnknown || sh.Source != "env" {
		t.Fatalf("env shodan must be unknown/env, got %s/%s", sh.Status, sh.Source)
	}
}

func TestFormatRelativeAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	rel := map[string]string{
		"":           "never",
		"not-a-time": "never",
		now.Add(-30 * time.Second).Format(time.RFC3339):    "just now",
		now.Add(-2 * time.Hour).Format(time.RFC3339):       "2h ago",
		now.Add(-45 * time.Minute).Format(time.RFC3339):    "45m ago",
		now.Add(-3 * 24 * time.Hour).Format(time.RFC3339):  "3d ago",
		now.Add(-40 * 24 * time.Hour).Format(time.RFC3339): now.Add(-40 * 24 * time.Hour).Format("2006-01-02"),
	}
	for in, want := range rel {
		if got := FormatRelative(now, in); got != want {
			t.Fatalf("FormatRelative(%q) = %q, want %q", in, got, want)
		}
	}
	if got := FormatExpiry(now, ""); got != "" {
		t.Fatalf("FormatExpiry(empty) = %q, want empty", got)
	}
	if got := FormatExpiry(now, now.Add(6*24*time.Hour).Format(time.RFC3339)); got != "expires in 6d" {
		t.Fatalf("FormatExpiry(+6d) = %q", got)
	}
	if got := FormatExpiry(now, now.Add(-24*time.Hour).Format(time.RFC3339)); !strings.HasPrefix(got, "expired ") {
		t.Fatalf("FormatExpiry(past) = %q, want 'expired …'", got)
	}
}

func TestShapeHintAndMatches(t *testing.T) {
	if got := ShapeHintText("gitlab"); got != "expected shape: `glpat-…`" {
		t.Fatalf("gitlab hint = %q", got)
	}
	if got := ShapeHintText("pdcp"); got != "expected shape: `UUID-style`" {
		t.Fatalf("pdcp hint = %q", got)
	}
	// Shape is not validity: a well-shaped value matches the
	// hint even though only the live validator can call it valid.
	if !ShapeMatches("gitlab", keys.Entry{Value: "glpat-abcdefghij1234"}) {
		t.Fatal("a glpat- value must match the GitLab shape")
	}
	if ShapeMatches("gitlab", keys.Entry{Value: "not-a-gitlab-token"}) {
		t.Fatal("a non-glpat- value must not match the GitLab shape")
	}
	if ShapeMatches("gitlab", keys.Entry{}) {
		t.Fatal("an empty value must not match any shape")
	}
}

func TestReportStatusForAndIndicatorCounts(t *testing.T) {
	// A pre-flight report's per-tool rows collapse to one
	// status per identity: invalid wins over ok, ok wins over
	// missing — and the indicator counts DISTINCT identities.
	rep := &preflight.Report{Command: "discover", Rows: []preflight.Row{
		{Tool: "asnmap", Identity: "pdcp", Status: keys.StatusMissing},
		{Tool: "nuclei", Identity: "pdcp", Status: keys.StatusOK},
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusInvalid},
	}}
	st, _ := mustTempStore(t)
	now := time.Now()
	rows := BuildKeyRows(st, rep, now)
	byID := map[string]KeyRow{}
	for _, r := range rows {
		byID[r.IdentityID] = r
	}
	// pdcp: one tool ok means the key works (ok wins over missing).
	if byID["pdcp"].Status != keys.StatusOK {
		t.Fatalf("pdcp with one ok row must be ok, got %s", byID["pdcp"].Status)
	}
	if byID["wpscan"].Status != keys.StatusInvalid {
		t.Fatalf("wpscan must be invalid, got %s", byID["wpscan"].Status)
	}
	// Indicator counts match the engine verdicts: 1 ok, 1
	// invalid, 12 missing — 14 distinct identities, not 3 rows.
	want := "keys 1/14 ok · 1 invalid · 12 missing"
	if got := KeysSummary(rows); got != want {
		t.Fatalf("KeysSummary = %q, want %q", got, want)
	}
}

func TestOpenBrowserURLRefusesNonHTTP(t *testing.T) {
	if err := OpenBrowserURL("file:///etc/passwd"); err == nil {
		t.Fatal("OpenBrowserURL must refuse a non-http(s) URL")
	}
	if err := OpenBrowserURL("javascript:alert(1)"); err == nil {
		t.Fatal("OpenBrowserURL must refuse a javascript: URL")
	}
}

func TestLoadPreflightReportMissingIsNotFatal(t *testing.T) {
	if _, err := LoadPreflightReport(t.TempDir()); !os.IsNotExist(err) {
		t.Fatalf("a missing report must be a not-exist error, got %v", err)
	}
}
