package authz

// sessions_test.go — session-file tests (DESIGN §4.8).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"shikari/core/intercept"
)

func writeSessionFile(t *testing.T, dir, account string, perm os.FileMode, sf *intercept.SessionFile) string {
	t.Helper()
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	path := filepath.Join(dir, account+".json")
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("write session file: %v", err)
	}
	return path
}

func testSessionValue(account string) *intercept.SessionFile {
	return &intercept.SessionFile{
		Account:    account,
		SessionID:  "test-" + account,
		CapturedAt: time.Now(),
		Source:     "test",
		Hosts: map[string]intercept.SessionHost{
			"example.com": {
				Cookies: map[string]string{"session": "sess-live-value"},
				Headers: map[string]string{"Authorization": "Bearer test-token-value"},
			},
		},
	}
}

func TestSessionFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits do not exist on Windows (Go reports 0666); the refusal is Linux-only by design")
	}
	dir := t.TempDir()
	// 0644 is refused on load.
	bad := writeSessionFile(t, dir, "bad", 0o644, testSessionValue("bad"))
	if _, err := LoadSessionFile(bad); err == nil {
		t.Errorf("0644 session file loaded — must be refused")
	} else if !strings.Contains(err.Error(), "0600") {
		t.Errorf("0644 refusal = %v, want a 0600 message", err)
	}
	// 0600 loads.
	ok := writeSessionFile(t, dir, "good", 0o600, testSessionValue("good"))
	sf, err := LoadSessionFile(ok)
	if err != nil {
		t.Fatalf("0600 session file refused: %v", err)
	}
	if sf.Account != "good" {
		t.Errorf("loaded account = %q, want good", sf.Account)
	}
	// Missing file is an error, never a faked session.
	if _, err := LoadSessionFile(filepath.Join(dir, "nope.json")); err == nil {
		t.Errorf("missing session file loaded — must error, never fake")
	}
	// Empty-hosts file is refused.
	empty := &intercept.SessionFile{Account: "empty", SessionID: "x", CapturedAt: time.Now(), Source: "test", Hosts: map[string]intercept.SessionHost{}}
	emptyPath := writeSessionFile(t, dir, "empty", 0o600, empty)
	if _, err := LoadSessionFile(emptyPath); err == nil {
		t.Errorf("empty session file loaded — must be refused")
	}
}

func TestImportSessionBothShapes(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	// Shape 1: SessionFile-Hosts.
	src1 := filepath.Join(dir, "sessionfile.json")
	data, _ := json.Marshal(testSessionValue("orig-label"))
	if err := os.WriteFile(src1, data, 0o644); err != nil {
		t.Fatalf("write src1: %v", err)
	}
	dest, err := ImportSession("A", src1, runDir)
	if err != nil {
		t.Fatalf("ImportSession (SessionFile shape): %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat imported file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("imported file mode = %04o, want 0600", info.Mode().Perm())
	}
	sf, err := LoadSessionFile(dest)
	if err != nil {
		t.Fatalf("load imported file: %v", err)
	}
	if sf.Account != "A" {
		t.Errorf("imported account = %q, want A (operator label wins over the file's)", sf.Account)
	}
	if sf.Hosts["example.com"].Cookies["session"] != "sess-live-value" {
		t.Errorf("imported cookie value wrong")
	}

	// Shape 2: EditThisCookie array.
	src2 := filepath.Join(dir, "cookies.json")
	etc := `[{"domain":".example.com","name":"session","value":"etc-sess"},{"domain":"example.com","name":"prefs","value":"dark"}]`
	if err := os.WriteFile(src2, []byte(etc), 0o644); err != nil {
		t.Fatalf("write src2: %v", err)
	}
	dest2, err := ImportSession("B", src2, runDir)
	if err != nil {
		t.Fatalf("ImportSession (EditThisCookie shape): %v", err)
	}
	sf2, err := LoadSessionFile(dest2)
	if err != nil {
		t.Fatalf("load imported ETC file: %v", err)
	}
	if sf2.Hosts["example.com"].Cookies["session"] != "etc-sess" {
		t.Errorf("ETC import cookie = %v, want etc-sess", sf2.Hosts["example.com"].Cookies)
	}
	if sf2.Hosts["example.com"].Cookies["prefs"] != "dark" {
		t.Errorf("ETC import prefs cookie missing")
	}
	// Missing --account / --from / --run-dir are errors.
	if _, err := ImportSession("", src1, runDir); err == nil {
		t.Errorf("import without --account succeeded")
	}
	if _, err := ImportSession("A", "", runDir); err == nil {
		t.Errorf("import without --from succeeded")
	}
	if _, err := ImportSession("A", src1, ""); err == nil {
		t.Errorf("import without --run-dir succeeded")
	}
	if _, err := ImportSession("A", filepath.Join(dir, "nope.json"), runDir); err == nil {
		t.Errorf("import of a missing file succeeded")
	}
}

func TestResolveSessionAccounts(t *testing.T) {
	dir := t.TempDir()
	sessDir := filepath.Join(dir, "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for _, name := range []string{"zeta.json", "alpha.json", "mid.json", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(sessDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	accounts, err := ResolveSessionAccounts(dir)
	if err != nil {
		t.Fatalf("ResolveSessionAccounts: %v", err)
	}
	if len(accounts) != 3 || accounts[0] != "alpha" || accounts[1] != "mid" || accounts[2] != "zeta" {
		t.Errorf("accounts = %v, want [alpha mid zeta] (sorted, .json only)", accounts)
	}
	// No sessions dir -> no accounts, no error.
	empty, err := ResolveSessionAccounts(t.TempDir())
	if err != nil || len(empty) != 0 {
		t.Errorf("empty run dir: accounts = %v, err = %v, want none", empty, err)
	}
}

func TestSessionHeaders(t *testing.T) {
	sf := testSessionValue("A")
	cookies, auth := SessionHeaders(sf, "example.com")
	if cookies["session"] != "sess-live-value" {
		t.Errorf("cookie = %v", cookies)
	}
	if auth != "Bearer test-token-value" {
		t.Errorf("auth = %q", auth)
	}
	// Host with a port falls back to the bare hostname.
	cookies, auth = SessionHeaders(sf, "example.com:8443")
	if cookies["session"] != "sess-live-value" || auth == "" {
		t.Errorf("port-host lookup failed: cookies %v auth %q", cookies, auth)
	}
	// Unknown host -> nothing.
	cookies, auth = SessionHeaders(sf, "other.com")
	if len(cookies) != 0 || auth != "" {
		t.Errorf("unknown host returned session material")
	}
	// Nil session -> nothing, no panic.
	cookies, auth = SessionHeaders(nil, "example.com")
	if len(cookies) != 0 || auth != "" {
		t.Errorf("nil session returned material")
	}
}
