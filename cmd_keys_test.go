package main

// CLI tests for `shikari keys` (cred-lane Batch 1). The store
// lives in a temp dir (chdir + --store), the validator points at
// httptest servers, and stdin is a temp file — no real credential
// appears anywhere; every "key" is synthetic. WSL2 note for the
// laptop run: these tests use httptest (loopback inside the test
// process), which is fine on the laptop too — the host-IP rule
// applies to servers a WSL process must reach from Windows, not
// to in-process httptest servers.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/keys"
)

func setKeysStdin(t *testing.T, content string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old; _ = f.Close() })
}

func captureKeysStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	// Drain the pipe concurrently: on Windows the anonymous-pipe
	// buffer is 4KB, so a large tools-list table (>4KB) blocks the
	// writer forever if nobody reads until fn() returns. Reading in
	// a goroutine while fn() runs removes the deadlock (Batch 9
	// Windows fix; test helper only, no production change).
	var buf strings.Builder
	done := make(chan struct{})
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, rerr := r.Read(tmp)
			buf.Write(tmp[:n])
			if rerr != nil {
				break
			}
		}
		close(done)
	}()
	outErr := fn()
	_ = w.Close()
	<-done
	os.Stdout = old
	_ = r.Close()
	return buf.String(), outErr
}

func fakeShodanServer(t *testing.T, goodKey string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != goodKey {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"plan":"free","query_credits":100,"scan_credits":100}`)
	}))
}

func useFakeKeysValidator(t *testing.T, c *keys.Client) {
	t.Helper()
	old := keysValidator
	keysValidator = c
	t.Cleanup(func() { keysValidator = old })
}

func TestCmdKeysListEmptyStoreExits0(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"list"}) })
	if err != nil {
		t.Fatalf("keys list on an empty store must exit 0: %v", err)
	}
	if !strings.Contains(out, "no stored keys") {
		t.Errorf("empty list must say no stored keys: %q", out)
	}
}

func TestCmdKeysTestAllEmptyExits0(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"test", "--all"}) })
	if err != nil {
		t.Fatalf("keys test --all on an empty store must exit 0 (acceptance: all-missing table): %v", err)
	}
	if !strings.Contains(out, "no stored keys") {
		t.Errorf("empty test --all must say no stored keys: %q", out)
	}
}

func TestCmdKeysAddRefusesPlaceholder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	setKeysStdin(t, "YOUR_SHODAN_API_KEY\n")
	_, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"add", "shodan"}) })
	if err == nil {
		t.Fatal("keys add must refuse a placeholder value")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "config", "keys.yaml")); !os.IsNotExist(statErr) {
		t.Error("refused add must not create keys.yaml")
	}
}

func TestCmdKeysAddAndListMasked(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	good := "0123456789abcdef0123456789abcdef"
	srv := fakeShodanServer(t, good)
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}})
	setKeysStdin(t, good+"\n")
	if _, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"add", "shodan"}) }); err != nil {
		t.Fatalf("keys add with a valid key must succeed: %v", err)
	}
	path := filepath.Join(dir, "config", "keys.yaml")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("keys.yaml must be 0600, got %o", info.Mode().Perm())
		}
	}
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"list"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, good) {
		t.Errorf("keys list leaked the full token value")
	}
	if !strings.Contains(out, "••••cdef") {
		t.Errorf("keys list must show the masked last-4 form ••••cdef: %q", out)
	}
	if !strings.Contains(out, "ok") {
		t.Errorf("keys list must show the validated status ok: %q", out)
	}
}

func TestCmdKeysRemovePrintsRevokeURL(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	good := "0123456789abcdef0123456789abcdef"
	srv := fakeShodanServer(t, good)
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}})
	setKeysStdin(t, good+"\n")
	if _, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"add", "shodan"}) }); err != nil {
		t.Fatalf("add: %v", err)
	}
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"remove", "shodan"}) })
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if !strings.Contains(out, "shodan.io") {
		t.Errorf("remove must print the vendor revoke/signup URL: %q", out)
	}
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Get("shodan"); ok {
		t.Error("remove must delete the entry locally")
	}
}

func TestCmdKeysRotateKeepsPrevious(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	oldKey := "0123456789abcdef0123456789abcdef"
	newKey := "fedcba9876543210fedcba9876543210"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := r.URL.Query().Get("key")
		if k != oldKey && k != newKey {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"plan":"free","query_credits":100,"scan_credits":100}`)
	}))
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}})
	setKeysStdin(t, oldKey+"\n")
	if _, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"add", "shodan"}) }); err != nil {
		t.Fatalf("add: %v", err)
	}
	setKeysStdin(t, newKey+"\n")
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"rotate", "shodan"}) })
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if strings.Contains(out, newKey) || strings.Contains(out, oldKey) {
		t.Errorf("rotate output leaked a full key value: %q", out)
	}
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	e, ok := st.Get("shodan")
	if !ok {
		t.Fatal("rotated entry missing")
	}
	if e.Value != newKey {
		t.Errorf("rotated value must be the new key, got masked %s", e.Masked())
	}
	if e.PreviousValue != oldKey {
		t.Error("rotate must keep the old value under previous_value (never leave the user keyless)")
	}
}

func TestCmdKeysTestInvalidExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Put("shodan", &keys.Entry{Value: "fedcba9876543210fedcba9876543210"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}})
	_, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"test", "shodan"}) })
	if err == nil {
		t.Fatal("keys test must exit non-zero when a tested key is invalid")
	}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	e, _ := st.Get("shodan")
	if e.LastStatus != keys.StatusInvalid {
		t.Errorf("failed test must record last_status invalid, got %q", e.LastStatus)
	}
	if e.LastValidated == "" {
		t.Error("failed test must still stamp last_validated")
	}
}

func TestCmdKeysFixPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits do not exist on Windows")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Put("wpscan", &keys.Entry{Value: "tok1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config", "keys.yaml")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	// list must warn loudly on the wide file.
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"list"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WARNING") || !strings.Contains(out, "fix-perms") {
		t.Errorf("list must warn loudly on wide perms: %q", out)
	}
	if _, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"fix-perms"}) }); err != nil {
		t.Fatalf("fix-perms: %v", err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("fix-perms must tighten to 0600, got %o", info.Mode().Perm())
	}
}

func TestCmdKeysUnknownIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := cmdKeys([]string{"add", "nope"}); err == nil {
		t.Error("add with an unknown identity must fail")
	}
	if err := cmdKeys([]string{"test", "nope"}); err == nil {
		t.Error("test with an unknown identity must fail")
	}
	if err := cmdKeys([]string{"bogus"}); err == nil {
		t.Error("unknown keys subcommand must fail")
	}
}
