package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWave5ReadinessFreshVsReady(t *testing.T) {
	home := t.TempDir()
	st := computeReadiness(home)
	if st.Ready {
		t.Fatal("fresh empty home must not be ready")
	}
	foundUnknown := false
	for _, r := range st.Rows {
		if r.Status == "UNKNOWN" {
			foundUnknown = true
		}
	}
	_ = foundUnknown
	// scope present -> ready (optional warns never block)
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: example.com\nin_scope:\n  - example.com\nout_of_scope: []\nrate_limit: 5\naccounts:\n  - test-a\ndestructive_tests: false\nallowed:\n  - GET\n"
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	st = computeReadiness(home)
	// env-dependent rows (disk/tools) may FAIL on a tight
	// machine; the ready RULE is unit-tested directly below.
	for _, r := range st.Rows {
		if r.ID == "scope" && r.Status != "PASS" {
			t.Fatalf("scope row must PASS with valid scope: %+v", r)
		}
	}
	if !readinessReady([]readinessRow{{ID: "scope", Status: "PASS"}, {ID: "keys", Status: "WARN"}}) {
		t.Fatal("ready rule: scope PASS + optional WARN must be ready")
	}
	if readinessReady([]readinessRow{{ID: "scope", Status: "PASS"}, {ID: "disk", Status: "FAIL"}}) {
		t.Fatal("ready rule: any FAIL must block")
	}
	if err := saveReadiness(home, st); err != nil {
		t.Fatal(err)
	}
	cached, err := loadReadinessCache(home)
	if err != nil || cached.Ready != st.Ready || len(cached.Rows) != len(st.Rows) {
		t.Fatalf("cache roundtrip: %v %+v", err, cached)
	}
	// skip recorded, scope skip refused
	var out strings.Builder
	if err := runDashboard(home, []string{"--skip", "scope"}, strings.NewReader(""), &out); err == nil {
		t.Fatal("scope skip must be refused")
	}
	out.Reset()
	if err := runDashboard(home, []string{"--skip", "ai"}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "[SKIP]") {
		t.Fatalf("skip not rendered: %s", out.String())
	}
}

// Dashboard stale-cache regression: a fresh-timestamp cache
// saying scope FAIL / core 0/6 must never be displayed after
// the real state changed (scope written, tools installed in
// another terminal). freshReadiness recomputes Tier-0.
func TestDashboardFreshReadinessIgnoresStaleCache(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	stale := &readinessState{Version: 1, Updated: time.Now().Format(time.RFC3339), Rows: []readinessRow{
		{ID: "scope", Title: "Scope & authorization", Tier: "core", Status: "FAIL", Detail: "STALE no scope"},
		{ID: "tools", Title: "Core tools", Tier: "core", Status: "WARN", Detail: "core 0/6 present; missing: STALE"},
	}}
	if err := saveReadiness(home, stale); err != nil {
		t.Fatal(err)
	}
	scope := "target: example.com\nin_scope:\n  - example.com\nout_of_scope: []\nrate_limit: 5\naccounts:\n  - test-a\ndestructive_tests: false\nallowed:\n  - GET\n"
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	st := freshReadiness(home)
	for _, r := range st.Rows {
		if strings.Contains(r.Detail, "STALE") {
			t.Fatalf("stale cache row displayed: %+v", r)
		}
		if r.ID == "scope" && r.Status != "PASS" {
			t.Fatalf("scope must recompute to PASS, got %+v", r)
		}
	}
	// cache file rewritten with fresh rows, not the stale ones
	cached, err := loadReadinessCache(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cached.Rows {
		if strings.Contains(r.Detail, "STALE") {
			t.Fatalf("cache not rewritten: %+v", r)
		}
	}
	if strings.Contains(renderReadiness(st), "cached local checks") {
		t.Fatal("dashboard must not claim cached checks")
	}
}

func TestWave5DownloadResumeChecksumQuarantine(t *testing.T) {
	payload := []byte(strings.Repeat("shikari-wave5-", 1000))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "f.bin", time.Now(), strings.NewReader(string(payload)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "f.bin")
	// pre-seed .part with first half -> resume via Range
	if err := os.WriteFile(dest+".part", payload[:len(payload)/2], 0o644); err != nil {
		t.Fatal(err)
	}
	want, _ := sha256OfBytes(payload)
	var last downloadProgress
	if err := downloadVerified(context.Background(), srv.URL, dest, want, func(p downloadProgress) { last = p }); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != string(payload) {
		t.Fatal("resumed download content mismatch")
	}
	if last.State != "DONE" {
		t.Fatalf("progress final state %q", last.State)
	}
	// checksum mismatch -> quarantine, no dest
	dest2 := filepath.Join(dir, "g.bin")
	err := downloadVerified(context.Background(), srv.URL, dest2, strings.Repeat("0", 64), nil)
	if err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("mismatch must quarantine: %v", err)
	}
	if _, err := os.Stat(dest2); !os.IsNotExist(err) {
		t.Fatal("mismatched file must not be promoted")
	}
	matches, _ := filepath.Glob(dest2 + ".part.quarantine-*")
	if len(matches) != 1 {
		t.Fatalf("quarantine file missing: %v", matches)
	}
}

func TestWave5JournalCrashResume(t *testing.T) {
	home := t.TempDir()
	if banner := crashResumeBanner(home); banner != "" {
		t.Fatal("no journal = no banner")
	}
	_ = journalAppend(home, journalEntry{RunID: "r1", Target: "example.com", Stage: "payloads", Event: "checkpoint", Candidates: 7})
	banner := crashResumeBanner(home)
	if !strings.Contains(banner, "r1") || !strings.Contains(banner, "NEVER auto-replayed") || !strings.Contains(banner, "candidates=7") {
		t.Fatalf("banner missing exact state: %s", banner)
	}
	stage, needs := resumeSafeStage("payloads")
	if stage != "validate" || !needs {
		t.Fatalf("payloads resume must land validate+approval, got %s %v", stage, needs)
	}
	_ = journalAppend(home, journalEntry{RunID: "r1", Stage: "done", Event: "complete"})
	if crashResumeBanner(home) != "" {
		t.Fatal("completed run must not banner")
	}
}

func TestWave5DiskGuardAndCleanupOffer(t *testing.T) {
	home := t.TempDir()
	g := diskGuard(home, 1<<62)
	if g.Level != "FAIL" {
		t.Fatalf("impossible need must FAIL: %+v", g)
	}
	_ = os.WriteFile(filepath.Join(home, "x.part"), []byte("12345"), 0o644)
	var out strings.Builder
	summary := diskCleanupOffer(home, &out, false)
	if !strings.Contains(summary, "none deleted") {
		t.Fatalf("offer must not delete: %s", summary)
	}
	if _, err := os.Stat(filepath.Join(home, "x.part")); err != nil {
		t.Fatal("offer deleted a file")
	}
}

func TestWave5ScopeImportDiff(t *testing.T) {
	in, out, wild := parseScopeImport("In scope:\nhttps://app.example.com/login\n*.example.com\napi.example.com\nOut of scope:\nadmin.example.com\n")
	if len(in) != 2 || len(out) != 1 || len(wild) != 1 {
		t.Fatalf("parse: in=%v out=%v wild=%v", in, out, wild)
	}
	d := diffScope([]string{"app.example.com"}, nil, in, out, wild)
	if len(d.Added) != 1 || len(d.Unchanged) != 1 || len(d.AddedOut) != 1 {
		t.Fatalf("diff: %+v", d)
	}
}

func TestWave5InboxFingerprintUnderMerge(t *testing.T) {
	a := structuralFingerprint("h07", "CWE-918", "https://x.example.com/p?id=1")
	b := structuralFingerprint("h07", "CWE-918", "https://x.example.com/p?id=999")
	c := structuralFingerprint("h07", "CWE-918", "https://x.example.com/p?other=1")
	if a != b {
		t.Fatal("value-only diff must dedup")
	}
	if a == c {
		t.Fatal("different param name must NOT merge (under-merge bias)")
	}
}

func TestWave5PaletteThemeAI(t *testing.T) {
	if len(paletteFilter("dash")) == 0 || paletteFilter("dash")[0].Command != "dashboard" {
		t.Fatal("palette fuzzy failed")
	}
	home := t.TempDir()
	t.Setenv("NO_COLOR", "1")
	if currentTheme(home) != "mono" {
		t.Fatal("NO_COLOR must force mono")
	}
	if !strings.Contains(renderStatusWord(home, "FAIL"), "X FAIL") {
		t.Fatal("status must carry symbol+label")
	}
	found := map[string]bool{}
	for _, p := range aiPresets {
		found[p.ID] = true
	}
	for _, id := range []string{"off", "ollama", "lmstudio", "remote"} {
		if !found[id] {
			t.Fatalf("ai preset %s missing", id)
		}
	}
}

func TestWave5BundleNoSecrets(t *testing.T) {
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "config"), 0o755)
	_ = os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte("target: example.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(home, "config", "keys.yaml"), []byte("secret: should-never-bundle\n"), 0o644)
	dest := filepath.Join(t.TempDir(), "b.zip")
	if err := bundleExport(home, dest); err != nil {
		t.Fatal(err)
	}
	home2 := t.TempDir()
	if err := bundleImport(home2, dest, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home2, "config", "keys.yaml")); !os.IsNotExist(err) {
		t.Fatal("keys.yaml must never be in bundle")
	}
	if !bundleExcluded("config/keys.yaml") || !bundleExcluded("config/shikari-ca-key.pem") {
		t.Fatal("exclusion list broken")
	}
}

func TestWave5SelfUpdateVerifyBeforeParse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"version":"0.122.0","url":"https://example.com/shikari.exe","sha256":"` + strings.Repeat("a", 64) + `"}`)
	sig := signManifestForTest(raw, priv)
	m, err := verifyManifestBeforeParse(raw, sig, pub)
	if err != nil || m.Version != "0.122.0" {
		t.Fatalf("valid manifest: %v %+v", err, m)
	}
	// tampered body must fail verification (never parsed)
	tampered := []byte(strings.Replace(string(raw), "0.122.0", "9.9.9", 1))
	if _, err := verifyManifestBeforeParse(tampered, sig, pub); err == nil {
		t.Fatal("tampered manifest must fail")
	}
	// garbage JSON with valid sig over garbage: verify passes, parse fails cleanly
	garbage := []byte("not json")
	gsig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, garbage))
	if _, err := verifyManifestBeforeParse(garbage, gsig, pub); err == nil {
		t.Fatal("garbage manifest must error")
	}
}

func TestWave5SessionHealthUnverifiable(t *testing.T) {
	home := t.TempDir()
	rows := sessionHealthAll(home)
	if len(rows) != 4 {
		t.Fatalf("want 4 roles, got %d", len(rows))
	}
	for _, r := range rows {
		if r.State != "MISSING" {
			t.Fatalf("empty home role %s state %s", r.Role, r.State)
		}
	}
}

func TestWave5PresetsHeadersPerProgram(t *testing.T) {
	for _, p := range programPresets {
		if p.ID != "hackerone" && len(p.Headers) > 0 {
			t.Fatalf("preset %s carries a header - headers are per-program only", p.ID)
		}
	}
	for _, p := range profilePresets {
		if p.Rate > 5 {
			t.Fatalf("profile %s exceeds rate hard-cap", p.ID)
		}
	}
}
