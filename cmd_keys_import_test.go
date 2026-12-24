package main

// CLI tests for `shikari keys import` (cred-lane Batch 3). The
// store lives in a temp dir (chdir), the tool-config files in a
// temp HOME, the validator points at httptest servers — no real
// credential appears anywhere; every "key" is synthetic. The
// PDCP case needs no fake server (its validator is
// unknown-by-design: validation needs the asnmap binary).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

func importHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func writeImportConfig(t *testing.T, home, rel, content string) {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeWPScanImportServer(t *testing.T, goodToken string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token token="+goodToken {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"requests_remaining":25}`)
	}))
}

// importStore reloads the store from the test working directory
// (the tests chdir into a temp dir first).
func importStore(t *testing.T) *keys.Store {
	t.Helper()
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestKeysImportWPScanValid(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	good := "wpscan-fixture-token-0123456789abcdef"
	srv := fakeWPScanImportServer(t, good)
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"wpscan": srv.URL}})
	home := importHome(t)
	writeImportConfig(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: '"+good+"'\n")
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "wpscan"}) })
	if err != nil {
		t.Fatalf("keys import with a valid tool-config value must succeed: %v", err)
	}
	for _, want := range []string{"source: wpscan-config", "imported", "••••cdef"} {
		if !strings.Contains(out, want) {
			t.Errorf("import output %q must contain %q", out, want)
		}
	}
	if strings.Contains(out, good) {
		t.Errorf("import output leaked the full token value: %q", out)
	}
	st := importStore(t)
	e, ok := st.Get("wpscan")
	if !ok || e.Value != good {
		t.Fatalf("import must store the tool-config value, got ok=%v masked=%s", ok, e.Masked())
	}
	if e.LastStatus != keys.StatusOK {
		t.Errorf("imported value must record last_status ok, got %q", e.LastStatus)
	}
}

func TestKeysImportInvalidRefused(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	good := "wpscan-fixture-token-0123456789abcdef"
	srv := fakeWPScanImportServer(t, good)
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"wpscan": srv.URL}})
	home := importHome(t)
	writeImportConfig(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-invalid-0123456789abcdef'\n")
	_, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "wpscan"}) })
	if err == nil {
		t.Fatal("keys import must refuse a value that fails live validation")
	}
	st := importStore(t)
	if _, ok := st.Get("wpscan"); ok {
		t.Error("refused import must not store the value")
	}
}

func TestKeysImportNoConfigValue(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "wpscan"}) })
	if err != nil {
		t.Fatalf("keys import with no tool-config value must NOT be an error: %v", err)
	}
	if !strings.Contains(out, "no value") {
		t.Errorf("import with no tool-config value must say so: %q", out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "config", "keys.yaml")); !os.IsNotExist(statErr) {
		t.Error("no-value import must not create keys.yaml")
	}
}

func TestKeysImportPDCPUnknownValidator(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// No fake validator: PDCP has no lightweight endpoint, so
	// the real client reports unknown-by-design and import
	// saves with a warning (same rule as keys add).
	home := importHome(t)
	writeImportConfig(t, home, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"api-key: 01234567-89ab-cdef-0123-456789abcdef\n")
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "pdcp"}) })
	if err != nil {
		t.Fatalf("keys import pdcp must succeed as unknown-by-design: %v", err)
	}
	for _, want := range []string{"source: pdcp-config", "imported", "warning"} {
		if !strings.Contains(out, want) {
			t.Errorf("pdcp import output %q must contain %q", out, want)
		}
	}
	st := importStore(t)
	e, ok := st.Get("pdcp")
	if !ok || e.Value != "01234567-89ab-cdef-0123-456789abcdef" {
		t.Fatalf("pdcp import must store the value, got ok=%v masked=%s", ok, e.Masked())
	}
	if e.LastStatus != keys.StatusUnknown {
		t.Errorf("pdcp import must record last_status unknown, got %q", e.LastStatus)
	}
}

func TestKeysImportAlreadyStored(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	st := keys.NewStore(keys.DefaultPath("."))
	if err := st.Put("wpscan", &keys.Entry{Value: "wpscan-fixture-token-stored-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	home := importHome(t)
	writeImportConfig(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-from-config-0123456789abcdef'\n")
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "wpscan"}) })
	if err != nil {
		t.Fatalf("keys import over a stored key must NOT be an error: %v", err)
	}
	if !strings.Contains(out, "already stored") {
		t.Errorf("import over a stored key must say so: %q", out)
	}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	e, _ := st.Get("wpscan")
	if e.Value != "wpscan-fixture-token-stored-0123456789abcdef" {
		t.Errorf("import must never overwrite a stored key, got masked %s", e.Masked())
	}
}

func TestKeysImportAll(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	good := "wpscan-fixture-token-0123456789abcdef"
	srv := fakeWPScanImportServer(t, good)
	defer srv.Close()
	useFakeKeysValidator(t, &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"wpscan": srv.URL}})
	home := importHome(t)
	writeImportConfig(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: '"+good+"'\n")
	writeImportConfig(t, home, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"api-key: 01234567-89ab-cdef-0123-456789abcdef\n")
	out, err := captureKeysStdout(t, func() error { return cmdKeys([]string{"import", "--all"}) })
	if err != nil {
		t.Fatalf("keys import --all must succeed when every found value validates: %v", err)
	}
	for _, want := range []string{"source: wpscan-config", "source: pdcp-config", "no value", "no tool-config file"} {
		if !strings.Contains(out, want) {
			t.Errorf("import --all output %q must contain %q", out, want)
		}
	}
	st := importStore(t)
	if _, ok := st.Get("wpscan"); !ok {
		t.Error("import --all must store the wpscan value")
	}
	if _, ok := st.Get("pdcp"); !ok {
		t.Error("import --all must store the pdcp value")
	}
}

func TestKeysImportUnknownIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := cmdKeys([]string{"import", "nope"}); err == nil {
		t.Error("import with an unknown identity must fail")
	}
}
