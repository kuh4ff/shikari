package external

// Batch 3 tests (cred-lane): the key checks resolve
// store-first, tokens reach tools via the child env only, and
// no token ever appears in argv. Every "key" here is synthetic;
// no real credential appears. HOME is pointed at a temp dir
// (both HOME and USERPROFILE — Windows reads USERPROFILE, not
// HOME) and the store seam at a temp file, so a real scan.yml
// / pdcp.yaml / provider-config.yaml in the operator's profile
// cannot flip an assertion.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

// fixtureStore writes a temp keys.yaml with the given entries
// and points the credentialStorePath seam at it (restored on
// cleanup).
func fixtureStore(t *testing.T, entries map[string]*keys.Entry) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config", "keys.yaml")
	st := keys.NewStore(path)
	for id, e := range entries {
		if err := st.Put(id, e); err != nil {
			t.Fatal(err)
		}
	}
	old := credentialStorePath
	credentialStorePath = path
	t.Cleanup(func() { credentialStorePath = old })
}

// emptyCredentialStore points the seam at a store file that
// does not exist (loads as an empty store), so a test sees no
// stored keys regardless of the working directory.
func emptyCredentialStore(t *testing.T) {
	t.Helper()
	old := credentialStorePath
	credentialStorePath = filepath.Join(t.TempDir(), "config", "keys.yaml")
	t.Cleanup(func() { credentialStorePath = old })
}

// neutraliseCredEnv clears every credential env var and points
// HOME at an empty temp dir, so a test sees only the fixture
// store (or the fixture config it writes afterwards).
func neutraliseCredEnv(t *testing.T) {
	t.Helper()
	for _, env := range append([]string{"WPSCAN_API_TOKEN", "PDCP_API_KEY", "PD_API_KEY"}, uncoverEnvKeys...) {
		t.Setenv(env, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

func TestHasWPScanTokenStoreFirst(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if hasWPScanToken() {
		t.Fatal("no env, no config file, no stored key must mean no token")
	}
	fixtureStore(t, map[string]*keys.Entry{
		"wpscan": {Value: "wpscan-fixture-token-from-store-0123456789abcdef"},
	})
	if !hasWPScanToken() {
		t.Fatal("a stored wpscan token must count as configured")
	}
}

func TestHasPDCPKeyStoreAndConfig(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if hasPDCPKey() {
		t.Fatal("no env, no config file, no stored key must mean no PDCP key")
	}
	// Stored leg.
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: "01234567-89ab-cdef-0123-456789abcdef"},
	})
	if !hasPDCPKey() {
		t.Fatal("a stored PDCP key must count as configured")
	}
	// Tool-config leg (pdcp.yaml written by `asnmap -auth`).
	emptyCredentialStore(t)
	writeFixtureConfig(t, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"username: fixture-user\napi-key: 01234567-89ab-cdef-0123-456789abcdef\n")
	if !hasPDCPKey() {
		t.Fatal("an api-key in pdcp.yaml must count as configured")
	}
	// Placeholder in pdcp.yaml does not count.
	writeFixtureConfig(t, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"api-key: YOUR_PDCP_API_KEY\n")
	if hasPDCPKey() {
		t.Fatal("a placeholder api-key in pdcp.yaml must NOT count as configured")
	}
}

func TestHasUncoverKeysStore(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if hasUncoverKeys() {
		t.Fatal("no env, no config file, no stored key must mean no uncover keys")
	}
	fixtureStore(t, map[string]*keys.Entry{
		"shodan": {Value: "0123456789abcdef0123456789abcdef"},
	})
	if !hasUncoverKeys() {
		t.Fatal("a stored shodan key must count as an uncover key")
	}
}

func TestHasCloudlistKeysStore(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if hasCloudlistKeys() {
		t.Fatal("no config file, no stored key must mean no cloudlist keys")
	}
	fixtureStore(t, map[string]*keys.Entry{
		"cloud": {Value: "fixture-key-for-tests-only-1", Note: "provider: aws"},
	})
	if !hasCloudlistKeys() {
		t.Fatal("a stored cloud entry must count as configured")
	}
}

func TestWpscanEnumFlipsWithStoredToken(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if got := wpscanEnum(); got != "p,t" {
		t.Fatalf("no token must enumerate p,t, got %q", got)
	}
	fixtureStore(t, map[string]*keys.Entry{
		"wpscan": {Value: "wpscan-fixture-token-from-store-0123456789abcdef"},
	})
	if got := wpscanEnum(); got != "vp,vt" {
		t.Fatalf("a stored token must flip the enum to vp,vt, got %q", got)
	}
	// Back to no token when the store is empty again.
	emptyCredentialStore(t)
	if got := wpscanEnum(); got != "p,t" {
		t.Fatalf("an emptied store must enumerate p,t again, got %q", got)
	}
}

func TestNoTokenInArgv(t *testing.T) {
	neutraliseCredEnv(t)
	wpscanTok := "wpscan-fixture-token-0123456789abcdef"
	pdcpTok := "01234567-89ab-cdef-0123-456789abcdef"
	shodanTok := "0123456789abcdef0123456789abcdef"
	censysID, censysSecret := "censys-id-fixture-01", "censys-secret-fixture-01"
	fofaEmail, fofaKey := "fofa-user@testmail.org", "fofa-key-fixture-01"
	fixtureStore(t, map[string]*keys.Entry{
		"wpscan":        {Value: wpscanTok},
		"pdcp":          {Value: pdcpTok},
		"shodan":        {Value: shodanTok},
		"censys_legacy": {ID: censysID, Secret: censysSecret},
		"fofa":          {ID: fofaEmail, Secret: fofaKey},
	})
	tokens := []string{wpscanTok, pdcpTok, shodanTok, censysID, censysSecret, fofaEmail, fofaKey}
	// No argv the runners build may contain any token value.
	argvs := [][]string{
		wpscanArgv("https://example.com", wpscanEnum(), "/tmp/wpscan-out.json"),
		asnmapArgv("/usr/bin/asnmap", "example.com"),
		uncoverArgv("/usr/bin/uncover", "ssl.cert.subject.cn:example.com"),
		cloudlistArgv("/usr/bin/cloudlist", "/tmp/cloudlist-out.json"),
	}
	for i, argv := range argvs {
		for _, arg := range argv {
			for _, tok := range tokens {
				if strings.Contains(arg, tok) {
					t.Errorf("argv[%d] leaks a token value: %q", i, arg)
				}
			}
		}
	}
	// The same values DO reach the child — via env only.
	envs := [][]string{wpscanChildEnv(), pdcpChildEnv(), uncoverChildEnv()}
	joined := strings.Join([]string{
		strings.Join(envs[0], "\n"),
		strings.Join(envs[1], "\n"),
		strings.Join(envs[2], "\n"),
	}, "\n")
	for _, want := range []string{
		"WPSCAN_API_TOKEN=" + wpscanTok,
		"PDCP_API_KEY=" + pdcpTok,
		"SHODAN_API_KEY=" + shodanTok,
		"CENSYS_API_ID=" + censysID,
		"CENSYS_API_SECRET=" + censysSecret,
		"FOFA_EMAIL=" + fofaEmail,
		"FOFA_KEY=" + fofaKey,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("child env must carry %q, got:\n%s", want, joined)
		}
	}
}

func TestChildEnvStoreBeatsProcessEnv(t *testing.T) {
	neutraliseCredEnv(t)
	// A stale env var must not win over the stored value: the
	// injected env carries the STORE value (§3.1 precedence,
	// enforced at the child boundary).
	t.Setenv("PDCP_API_KEY", "env-pdcp-key-fixture-000000000000000000000000")
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: "01234567-89ab-cdef-0123-456789abcdef"},
	})
	env := pdcpChildEnv()
	if len(env) != 1 || env[0] != "PDCP_API_KEY=01234567-89ab-cdef-0123-456789abcdef" {
		t.Errorf("child env must carry the stored PDCP value, got %v", env)
	}
	// And the process env itself is untouched (injection is
	// child-only, never a process-wide export).
	if got := os.Getenv("PDCP_API_KEY"); got != "env-pdcp-key-fixture-000000000000000000000000" {
		t.Errorf("injection must not rewrite the process env, got %q", got)
	}
}

func TestCredentialChildEnvMissingIsNil(t *testing.T) {
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	if env := wpscanChildEnv(); env != nil {
		t.Errorf("no wpscan credential must inject nothing, got %v", env)
	}
	if env := pdcpChildEnv(); env != nil {
		t.Errorf("no PDCP credential must inject nothing, got %v", env)
	}
	if env := uncoverChildEnv(); env != nil {
		t.Errorf("no uncover credential must inject nothing, got %v", env)
	}
}
