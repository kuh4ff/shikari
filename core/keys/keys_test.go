package keys

// Batch 1 tests (cred-lane): placeholder rejection, bad-perms
// warning, masking, store round-trip, registry completeness,
// shape checks, resolve precedence. No real credential appears
// anywhere here — every "key" below is a placeholder-shaped or
// synthetic value (e.g. strings.Repeat("a", 40)).

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLooksPlaceholderMatchesRecon(t *testing.T) {
	// These cases pin the canonical predicate to the old
	// modules/external valueLooksPlaceholder behaviour exactly:
	// same fragments, same empty/xxx/... cases. If this test
	// fails, recon.go's delegation has drifted from its old
	// behaviour and existing external tests are at risk.
	cases := []struct {
		in   string
		want bool
	}{
		{"", true},
		{"xxx", true},
		{"...", true},
		{"YOUR_SHODAN_API_KEY", true},
		{"your-api-key", true},
		{"<redacted>", true},
		{"<PASTE_TOKEN_HERE>", true},
		{"changeme", true},
		// "change_me_now" does NOT contain the literal fragment
		// "changeme" — the old predicate misses it too, and this
		// test pins the old behaviour exactly, warts included.
		{"CHANGE_ME_NOW", false},
		{"example-key", true},
		{"placeholder", true},
		{"replace-me", true},
		{"replace this", true},
		{"  xxx  ", true},
		{"sk-live-abc123def456", false},
		{"ghp_abcdefghij1234567890", false},
		{"01234567-89ab-cdef-0123-456789abcdef", false},
		{"a", false},
		{"real-key-no-fragments", false},
	}
	for _, tc := range cases {
		if got := LooksPlaceholder(tc.in); got != tc.want {
			t.Errorf("LooksPlaceholder(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMask(t *testing.T) {
	if got := Mask("abcdefghij"); got != "••••ghij" {
		t.Errorf("Mask long: got %q, want ••••ghij", got)
	}
	if got := Mask("abc"); got != "••••" {
		t.Errorf("Mask short must not leak: got %q", got)
	}
	if got := Mask(""); got != "••••" {
		t.Errorf("Mask empty: got %q", got)
	}
	// The masked form must never contain the value minus its last 4.
	v := "0123456789abcdef0123456789abcdef"
	m := Mask(v)
	if strings.Contains(m, v[:len(v)-4]) {
		t.Errorf("Mask leaked value material: %q", m)
	}
}

func TestMaskedEntryNeverShowsValue(t *testing.T) {
	e := Entry{Value: "0123456789abcdef0123456789abcdef"}
	if got := e.Masked(); strings.Contains(got, e.Value) || strings.Contains(got, e.Value[:8]) {
		t.Errorf("Masked() leaked value: %q", got)
	}
	p := Entry{ID: "user@example.com", Secret: "0123456789abcdef"}
	if got := p.Masked(); strings.Contains(got, p.Secret) || strings.Contains(got, "user@example") {
		t.Errorf("Masked() pair leaked material: %q", got)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "config", "keys.yaml"))
	gh := &Entry{Value: "ghp_abcdefghij1234567890", Note: "classic PAT", Scopes: []string{"public_repo"}, Expires: "2027-11-27T00:00:00Z", LastStatus: StatusOK}
	if err := st.Put("github", gh); err != nil {
		t.Fatal(err)
	}
	fofa := &Entry{ID: "researcher@shikari-test.dev", Secret: "0123456789abcdef", PreviousValue: "oldkey0123456789", PreviousAdded: "2026-01-01T00:00:00Z"}
	if err := st.Put("fofa", fofa); err != nil {
		t.Fatal(err)
	}
	// Re-load from disk and compare every field.
	st2 := NewStore(st.Path)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	got, ok := st2.Get("github")
	if !ok {
		t.Fatal("github entry lost on round-trip")
	}
	if got.Value != gh.Value || got.Note != "classic PAT" || got.LastStatus != StatusOK {
		t.Errorf("github round-trip mismatch: %+v", got)
	}
	if len(got.Scopes) != 1 || got.Scopes[0] != "public_repo" {
		t.Errorf("github scopes lost: %v", got.Scopes)
	}
	if got.Expires != "2027-11-27T00:00:00Z" {
		t.Errorf("github expires lost: %q", got.Expires)
	}
	if got.Added == "" {
		t.Error("Added was not stamped on save")
	}
	gotF, ok := st2.Get("fofa")
	if !ok || gotF.ID != "researcher@shikari-test.dev" || gotF.Secret != "0123456789abcdef" {
		t.Errorf("fofa pair round-trip mismatch: %+v ok=%v", gotF, ok)
	}
	if gotF.PreviousValue != "oldkey0123456789" || gotF.PreviousAdded != "2026-01-01T00:00:00Z" {
		t.Errorf("fofa previous_* lost: %+v", gotF)
	}
	// Unknown fields and unknown identities survive a round-trip.
	raw := "version: 1\nkeys:\n  wpscan:\n    value: \"tok12345678\"\n    future_field: \"keep-me\"\n  brand_new_tool:\n    value: \"tok87654321\"\n    last_status: ok\n"
	if err := os.WriteFile(st.Path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st3 := NewStore(st.Path)
	if err := st3.Load(); err != nil {
		t.Fatal(err)
	}
	w, ok := st3.Get("wpscan")
	if !ok || w.Extra["future_field"] != "keep-me" {
		t.Errorf("unknown field lost: %+v ok=%v", w, ok)
	}
	if _, ok := st3.Get("brand_new_tool"); !ok {
		t.Error("unknown identity lost on load")
	}
	if err := st3.Save(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(st.Path)
	if !strings.Contains(string(data), "future_field") || !strings.Contains(string(data), "brand_new_tool") {
		t.Error("unknown field/identity lost on save — newer files must round-trip")
	}
}

func TestStoreMissingFileIsNotAnError(t *testing.T) {
	st := NewStore(filepath.Join(t.TempDir(), "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		t.Fatalf("missing file must not error: %v", err)
	}
	if len(st.Entries) != 0 {
		t.Errorf("missing file must load zero entries, got %d", len(st.Entries))
	}
	if st.WidePerms {
		t.Error("missing file must not report wide perms")
	}
}

func TestStoreBadPermsWarningAndFixPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits do not exist on Windows — the wide-perms check is skipped there by design")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config", "keys.yaml")
	st := NewStore(path)
	if err := st.Put("shodan", &Entry{Value: "0123456789abcdef0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	st2 := NewStore(path)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if !st2.WidePerms {
		t.Fatal("0644 file must set WidePerms")
	}
	if w := st2.PermsWarning(); w == "" || !strings.Contains(w, "fix-perms") {
		t.Errorf("wide-perms warning must be loud and name fix-perms, got %q", w)
	}
	// The wide file is still READ (warn, not refuse — unlike sessions).
	if _, ok := st2.Get("shodan"); !ok {
		t.Error("wide-perms file must still load (warn, not refuse)")
	}
	if err := st2.FixPerms(); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("FixPerms must tighten to 0600, got %o", info.Mode().Perm())
	}
	st3 := NewStore(path)
	if err := st3.Load(); err != nil {
		t.Fatal(err)
	}
	if st3.WidePerms || st3.PermsWarning() != "" {
		t.Error("warning must clear after fix-perms")
	}
}

func TestStoreSaveIs0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits do not exist on Windows")
	}
	st := NewStore(filepath.Join(t.TempDir(), "config", "keys.yaml"))
	if err := st.Put("wpscan", &Entry{Value: "tok1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(st.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("saved store must be 0600, got %o", info.Mode().Perm())
	}
}

func TestStoreRejectsMalformed(t *testing.T) {
	st := NewStore(filepath.Join(t.TempDir(), "config", "keys.yaml"))
	bad := "version: 1\nkeys:\n  wpscan:\n    this line has no colon at all and is not a list item\n"
	if err := os.MkdirAll(filepath.Dir(st.Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.Path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Load(); err == nil {
		t.Error("malformed keys.yaml must error (strict, like LoadScope)")
	}
	badVer := "version: 99\nkeys:\n"
	if err := os.WriteFile(st.Path, []byte(badVer), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Load(); err == nil {
		t.Error("unsupported version must error")
	}
}

func TestRegistryComplete(t *testing.T) {
	if len(Registry) != 14 {
		t.Fatalf("registry must hold exactly 14 identities (DESIGN §1 minus recon_ng, delete-catalog), got %d", len(Registry))
	}
	seen := map[string]bool{}
	for _, ident := range Registry {
		if ident.ID == "" || ident.Name == "" || ident.Unlocks == "" {
			t.Errorf("identity %+v is missing id/name/unlocks", ident)
		}
		if seen[ident.ID] {
			t.Errorf("duplicate identity id %q", ident.ID)
		}
		seen[ident.ID] = true
		if ident.Validator == "" {
			t.Errorf("identity %q has no validator dispatch", ident.ID)
		}
		// Signup URL required except the cloud family, which
		// has no single signup page (see registry.go count note).
		if ident.SignupURL == "" && ident.ID != "cloud" {
			t.Errorf("identity %q has no signup URL", ident.ID)
		}
		if ident.SignupURL != "" && !strings.HasPrefix(ident.SignupURL, "https://") {
			t.Errorf("identity %q signup URL must be https, got %q", ident.ID, ident.SignupURL)
		}
	}
	for _, want := range []string{"wpscan", "pdcp", "shodan", "censys_legacy", "censys_pat", "github", "gitlab", "fofa", "zoomeye", "hunter", "netlas", "quake", "criminalip", "cloud"} {
		if _, ok := Lookup(want); !ok {
			t.Errorf("registry missing identity %q", want)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup must fail for unknown identities")
	}
}

func TestShapeChecks(t *testing.T) {
	okEntry := func(id string, e Entry) error { return ValidateShape(id, e) }
	if err := okEntry("github", Entry{Value: "ghp_abcdefghij1234567890"}); err != nil {
		t.Errorf("classic ghp_ must pass: %v", err)
	}
	if err := okEntry("github", Entry{Value: "github_pat_11ABCDEFG0abc"}); err != nil {
		t.Errorf("fine-grained github_pat_ must pass: %v", err)
	}
	if err := okEntry("github", Entry{Value: "gho_oauth0123456789"}); err == nil {
		t.Error("OAuth gho_ token must fail the GitHub shape check")
	}
	if err := okEntry("github", Entry{Value: "not-a-token"}); err == nil {
		t.Error("prefix-less GitHub value must fail the shape check")
	}
	if err := okEntry("gitlab", Entry{Value: "glpat-abcdefghij123456"}); err != nil {
		t.Errorf("glpat- must pass: %v", err)
	}
	if err := okEntry("gitlab", Entry{Value: "abc123"}); err == nil {
		t.Error("prefix-less GitLab value must fail")
	}
	if err := okEntry("pdcp", Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"}); err != nil {
		t.Errorf("UUID PDCP must pass: %v", err)
	}
	if err := okEntry("pdcp", Entry{Value: "not-a-uuid"}); err == nil {
		t.Error("non-UUID PDCP must fail")
	}
	if err := okEntry("zoomeye", Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"}); err != nil {
		t.Errorf("UUID ZoomEye must pass: %v", err)
	}
	if err := okEntry("shodan", Entry{Value: "0123456789abcdef0123456789abcdef"}); err != nil {
		t.Errorf("32-char Shodan must pass: %v", err)
	}
	if err := okEntry("shodan", Entry{Value: "short"}); err == nil {
		t.Error("short Shodan value must fail")
	}
	if err := okEntry("hunter", Entry{Value: strings.Repeat("a", 40)}); err != nil {
		t.Errorf("40-hex Hunter must pass: %v", err)
	}
	if err := okEntry("hunter", Entry{Value: "zzzz"}); err == nil {
		t.Error("non-hex Hunter value must fail")
	}
	if err := okEntry("fofa", Entry{ID: "researcher@shikari-test.dev", Secret: "0123456789abcdef"}); err != nil {
		t.Errorf("FOFA pair must pass: %v", err)
	}
	if err := okEntry("fofa", Entry{ID: "not-an-email", Secret: "0123456789abcdef"}); err == nil {
		t.Error("FOFA with a non-email ID must fail")
	}
	if err := okEntry("fofa", Entry{ID: "user@example.com", Secret: "0123456789abcdef"}); err == nil {
		t.Error("FOFA with the placeholder address user@example.com must fail")
	}
	// The email half has its own placeholder rule (see
	// shapeFOFAEmail): a real local part starting with "your"
	// must NOT be flagged the way the key predicate would flag it.
	if err := okEntry("fofa", Entry{ID: "yourname@domain.com", Secret: "0123456789abcdef"}); err != nil {
		t.Errorf("FOFA with a real yourname@ address must pass: %v", err)
	}
	if err := okEntry("censys_legacy", Entry{ID: "01234567-89ab-cdef-0123-456789abcdef", Secret: "0123456789abcdef0123"}); err != nil {
		t.Errorf("Censys legacy pair must pass: %v", err)
	}
	// Placeholders fail every shape check, before any prefix rule.
	for _, id := range []string{"github", "gitlab", "pdcp", "wpscan", "shodan"} {
		if err := okEntry(id, Entry{Value: "YOUR_API_KEY_HERE"}); err == nil {
			t.Errorf("placeholder must fail shape for %s", id)
		}
	}
	if err := okEntry("nope", Entry{Value: "x"}); err == nil {
		t.Error("unknown identity must fail shape")
	}
}

func TestResolvePrecedence(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "config", "keys.yaml"))
	t.Setenv("SHODAN_API_KEY", "0123456789abcdef0123456789abcdef")
	// Env only: resolves from env.
	r, err := st.Resolve("shodan")
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "env" || r.Entry.Value != "0123456789abcdef0123456789abcdef" {
		t.Errorf("env resolve: %+v", r)
	}
	// Store beats env.
	if err := st.Put("shodan", &Entry{Value: "fedcba9876543210fedcba9876543210"}); err != nil {
		t.Fatal(err)
	}
	r, err = st.Resolve("shodan")
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "store" || r.Entry.Value != "fedcba9876543210fedcba9876543210" {
		t.Errorf("store must beat env: %+v", r)
	}
	// A placeholder in env is ignored, not returned.
	t.Setenv("WPSCAN_API_TOKEN", "YOUR_WPSCAN_TOKEN")
	r, err = st.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "missing" {
		t.Errorf("placeholder env must resolve as missing, got %+v", r)
	}
	// Pair env resolution needs both halves.
	t.Setenv("FOFA_EMAIL", "researcher@shikari-test.dev")
	t.Setenv("FOFA_KEY", "0123456789abcdef")
	r, err = st.Resolve("fofa")
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "env" || r.Entry.ID != "researcher@shikari-test.dev" {
		t.Errorf("FOFA pair env resolve: %+v", r)
	}
	// Unknown identity is an error, missing identity is a state.
	if _, err := st.Resolve("nope"); err == nil {
		t.Error("unknown identity must error on resolve")
	}
	if r, err := st.Resolve("quake"); err != nil || r.Source != "missing" {
		t.Errorf("missing identity must resolve as missing state: %+v err=%v", r, err)
	}
}

func TestRemoveAndClearPrevious(t *testing.T) {
	st := NewStore(filepath.Join(t.TempDir(), "config", "keys.yaml"))
	if err := st.Put("wpscan", &Entry{Value: "tok1234567890abcdef", PreviousValue: "old1234567890", PreviousAdded: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearPrevious("wpscan"); err != nil {
		t.Fatal(err)
	}
	e, _ := st.Get("wpscan")
	if e.PreviousValue != "" || e.PreviousAdded != "" {
		t.Errorf("ClearPrevious must drop the old value: %+v", e)
	}
	found, err := st.Remove("wpscan")
	if err != nil || !found {
		t.Errorf("Remove must report found: found=%v err=%v", found, err)
	}
	found, err = st.Remove("wpscan")
	if err != nil || found {
		t.Errorf("second Remove must report not-found: found=%v err=%v", found, err)
	}
}

func TestExpiredByStored(t *testing.T) {
	past := Entry{Expires: time.Now().Add(-time.Hour).Format(time.RFC3339)}
	if !past.ExpiredByStored() {
		t.Error("past stored expiry must report expired")
	}
	future := Entry{Expires: time.Now().Add(time.Hour).Format(time.RFC3339)}
	if future.ExpiredByStored() {
		t.Error("future stored expiry must not report expired")
	}
	if (Entry{}).ExpiredByStored() {
		t.Error("no stored expiry must not report expired")
	}
}

// ExpiredByStoredAt must be deterministic for a fixed now: the
// same entry is not expired before its expiry and expired
// after it, regardless of the wall clock (the tui fixture pins
// now=2026-11-28 with expiry +6d and flipped when real time
// crossed 2026-12-04).
func TestExpiredByStoredAt(t *testing.T) {
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	e := Entry{Expires: now.Add(6 * 24 * time.Hour).Format(time.RFC3339)}
	if e.ExpiredByStoredAt(now) {
		t.Error("expiry 6d after pinned now must not report expired")
	}
	if !e.ExpiredByStoredAt(now.Add(7 * 24 * time.Hour)) {
		t.Error("expiry 1d before pinned now must report expired")
	}
	exact := Entry{Expires: now.Format(time.RFC3339)}
	if exact.ExpiredByStoredAt(now) {
		t.Error("expiry exactly at now must not report expired (After semantics)")
	}
	if (Entry{}).ExpiredByStoredAt(now) {
		t.Error("no stored expiry must not report expired")
	}
	if (Entry{Expires: "not-a-date"}).ExpiredByStoredAt(now) {
		t.Error("unparseable stored expiry must not report expired")
	}
}
