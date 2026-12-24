package keys

// Tests for the Batch 3 tool-config leg (toolconfig.go): the
// per-tool config files are read shape-only (presence, never
// validity), and ToolConfigResolver implements the full §3.1
// precedence store → env → tool-config. Every "key" here is
// synthetic; no real credential appears. HOME is pointed at a
// temp dir (both HOME and USERPROFILE — Windows reads
// USERPROFILE, not HOME).

import (
	"os"
	"path/filepath"
	"testing"
)

func toolconfigHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func writeToolconfigFile(t *testing.T, home, rel, content string) {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestToolConfigWPScan(t *testing.T) {
	home := toolconfigHome(t)
	// No file at all — but the source label is still reported,
	// so `keys import` can name it in the clean message.
	if _, src, found := ReadToolConfig("wpscan"); found || src != "wpscan-config" {
		t.Fatalf("want no value but source wpscan-config with no scan.yml, got found=%v src=%q", found, src)
	}
	// Placeholder does not count.
	writeToolconfigFile(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'YOUR_API_TOKEN'\n")
	if _, _, found := ReadToolConfig("wpscan"); found {
		t.Fatal("want a placeholder api_token to count as no tool-config value")
	}
	// Real-shaped value counts, with the wpscan-config source.
	writeToolconfigFile(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-0123456789abcdef'\n")
	e, src, found := ReadToolConfig("wpscan")
	if !found {
		t.Fatal("want api_token in scan.yml to count as a tool-config value")
	}
	if src != "wpscan-config" {
		t.Errorf("want source wpscan-config, got %q", src)
	}
	if e.Value != "wpscan-fixture-token-0123456789abcdef" {
		t.Errorf("want the scan.yml value back, got masked %s", e.Masked())
	}
	// Legacy path works when the new one is absent.
	if err := os.Remove(filepath.Join(home, ".config", "wpscan", "scan.yml")); err != nil {
		t.Fatal(err)
	}
	writeToolconfigFile(t, home, filepath.Join(".wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-legacy-0123456789abcdef'\n")
	e, _, found = ReadToolConfig("wpscan")
	if !found || e.Value != "wpscan-fixture-token-legacy-0123456789abcdef" {
		t.Errorf("want the legacy ~/.wpscan/scan.yml value back, found=%v masked=%s", found, e.Masked())
	}
}

func TestToolConfigPDCP(t *testing.T) {
	home := toolconfigHome(t)
	// Canonical key (upstream PDCPCredentials yaml tag).
	writeToolconfigFile(t, home, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"username: fixture-user\nemail: fixture@example.com\napi-key: 01234567-89ab-cdef-0123-456789abcdef\nserver: https://cloud.projectdiscovery.io\n")
	e, src, found := ReadToolConfig("pdcp")
	if !found {
		t.Fatal("want api-key in pdcp.yaml to count as a tool-config value")
	}
	if src != "pdcp-config" {
		t.Errorf("want source pdcp-config, got %q", src)
	}
	if e.Value != "01234567-89ab-cdef-0123-456789abcdef" {
		t.Errorf("want the pdcp.yaml value back, got masked %s", e.Masked())
	}
	// api_key alias is accepted too.
	writeToolconfigFile(t, home, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"api_key: fedcba98-7654-3210-fedc-ba9876543210\n")
	e, _, found = ReadToolConfig("pdcp")
	if !found || e.Value != "fedcba98-7654-3210-fedc-ba9876543210" {
		t.Errorf("want the api_key alias value back, found=%v masked=%s", found, e.Masked())
	}
	// Placeholder does not count.
	writeToolconfigFile(t, home, filepath.Join(".config", "projectdiscovery", "pdcp.yaml"),
		"api-key: YOUR_PDCP_API_KEY\n")
	if _, _, found := ReadToolConfig("pdcp"); found {
		t.Fatal("want a placeholder api-key to count as no tool-config value")
	}
}

func TestToolConfigUncover(t *testing.T) {
	home := toolconfigHome(t)
	writeToolconfigFile(t, home, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"shodan:\n  - 0123456789abcdef0123456789abcdef\ncensys:\n  - censys-id-fixture-01:censys-secret-fixture-01\nfofa:\n  - fofa-user@testmail.org:fofa-key-fixture-01\nzoomeye:\n  - 01234567-89ab-cdef-0123-456789abcdef\nshodan-internetdb:\n  - internetdb-needs-no-key\n")
	// Single-token provider.
	e, src, found := ReadToolConfig("shodan")
	if !found || e.Value != "0123456789abcdef0123456789abcdef" || src != "uncover-config" {
		t.Errorf("want shodan value + uncover-config source, found=%v src=%q masked=%s", found, src, e.Masked())
	}
	// Pair providers split on the first colon.
	e, _, found = ReadToolConfig("censys_legacy")
	if !found || e.ID != "censys-id-fixture-01" || e.Secret != "censys-secret-fixture-01" {
		t.Errorf("want censys pair split on the first colon, found=%v masked=%s", found, e.Masked())
	}
	e, _, found = ReadToolConfig("fofa")
	if !found || e.ID != "fofa-user@testmail.org" || e.Secret != "fofa-key-fixture-01" {
		t.Errorf("want fofa email:key split on the first colon, found=%v masked=%s", found, e.Masked())
	}
	// UUID-shaped provider.
	e, _, found = ReadToolConfig("zoomeye")
	if !found || e.Value != "01234567-89ab-cdef-0123-456789abcdef" {
		t.Errorf("want zoomeye value, found=%v masked=%s", found, e.Masked())
	}
	// A provider with no section is not found.
	if _, _, found := ReadToolConfig("hunter"); found {
		t.Fatal("want no hunter value when the file has no hunter section")
	}
	// shodan-internetdb alone never counts (covered by the
	// section map: there is no internetdb identity).
	writeToolconfigFile(t, home, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"shodan-internetdb:\n  - 0123456789abcdef0123456789abcdef\n")
	if _, _, found := ReadToolConfig("shodan"); found {
		t.Fatal("want shodan-internetdb alone to count as no shodan value")
	}
	// Placeholder entry skipped, next real entry used.
	writeToolconfigFile(t, home, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"shodan:\n  - YOUR_SHODAN_API_KEY\n  - 0123456789abcdef0123456789abcdef\n")
	e, _, found = ReadToolConfig("shodan")
	if !found || e.Value != "0123456789abcdef0123456789abcdef" {
		t.Errorf("want the placeholder skipped for the next real entry, found=%v masked=%s", found, e.Masked())
	}
	// Pair entry without a colon does not count.
	writeToolconfigFile(t, home, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"censys:\n  - censys-id-without-secret\n")
	if _, _, found := ReadToolConfig("censys_legacy"); found {
		t.Fatal("want a censys entry without a colon to count as no value")
	}
	// A FOFA email on a reserved example.* domain is a
	// placeholder by the Batch 1 email rule, even though the
	// key half is real.
	writeToolconfigFile(t, home, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"fofa:\n  - fofa-user@example.org:fofa-key-fixture-01\n")
	if _, _, found := ReadToolConfig("fofa"); found {
		t.Fatal("want a fofa entry with an example.org email to count as no value")
	}
}

func TestToolConfigCloudlist(t *testing.T) {
	home := toolconfigHome(t)
	// Template only: commented provider block counts as NOT configured.
	writeToolconfigFile(t, home, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"# - provider: aws\n#   aws_access_key: YOUR_AWS_ACCESS_KEY\n")
	if _, _, found := ReadToolConfig("cloud"); found {
		t.Fatal("want commented cloudlist template to count as no value")
	}
	// Provider block without any credential line does NOT count.
	writeToolconfigFile(t, home, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"- provider: aws\n  id: prod\n")
	if _, _, found := ReadToolConfig("cloud"); found {
		t.Fatal("want a provider block with no credential to count as no value")
	}
	// Provider block + credential-shaped line counts, and the
	// provider name is kept in Note.
	writeToolconfigFile(t, home, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"- provider: aws\n  id: prod\n  aws_access_key: fixture-key-for-tests-only-1\n  aws_secret_key: fixture-key-for-tests-only-2\n")
	e, src, found := ReadToolConfig("cloud")
	if !found {
		t.Fatal("want cloudlist provider + credential to count as a tool-config value")
	}
	if src != "cloudlist-config" {
		t.Errorf("want source cloudlist-config, got %q", src)
	}
	if e.Value != "fixture-key-for-tests-only-1" {
		t.Errorf("want the first credential line back, got masked %s", e.Masked())
	}
	if e.Note != "provider: aws" {
		t.Errorf("want the provider name in Note, got %q", e.Note)
	}
}

func TestToolConfigSourceLabels(t *testing.T) {
	want := map[string]string{
		"wpscan": "wpscan-config", "pdcp": "pdcp-config",
		"shodan": "uncover-config", "censys_legacy": "uncover-config",
		"fofa": "uncover-config", "zoomeye": "uncover-config",
		"hunter": "uncover-config", "netlas": "uncover-config",
		"quake": "uncover-config", "criminalip": "uncover-config",
		"cloud":  "cloudlist-config",
		"github": "", "gitlab": "", "censys_pat": "",
	}
	for _, id := range IDs() {
		if got := ToolConfigSource(id); got != want[id] {
			t.Errorf("ToolConfigSource(%q): want %q, got %q", id, want[id], got)
		}
	}
	if _, _, found := ReadToolConfig("github"); found {
		t.Fatal("want no tool-config value for github (it has no tool-owned config file)")
	}
	if p := ToolConfigPath("github"); p != "" {
		t.Errorf("want no tool-config path for github, got %q", p)
	}
}

func TestToolConfigResolverPrecedence(t *testing.T) {
	home := toolconfigHome(t)
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	resolver := ToolConfigResolver{Store: st}
	writeToolconfigFile(t, home, filepath.Join(".config", "wpscan", "scan.yml"),
		"cli_options:\n  api_token: 'wpscan-fixture-token-from-config'\n")
	// Tool-config only: used and reported.
	res, err := resolver.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "wpscan-config" || res.Entry.Value != "wpscan-fixture-token-from-config" {
		t.Errorf("want tool-config value + source, got source=%q masked=%s", res.Source, res.Entry.Masked())
	}
	// Env beats tool-config.
	t.Setenv("WPSCAN_API_TOKEN", "wpscan-fixture-token-from-env")
	res, err = resolver.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "env" || res.Entry.Value != "wpscan-fixture-token-from-env" {
		t.Errorf("want env to beat tool-config, got source=%q masked=%s", res.Source, res.Entry.Masked())
	}
	// Store beats env.
	if err := st.Put("wpscan", &Entry{Value: "wpscan-fixture-token-from-store"}); err != nil {
		t.Fatal(err)
	}
	res, err = resolver.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "store" || res.Entry.Value != "wpscan-fixture-token-from-store" {
		t.Errorf("want store to beat env, got source=%q masked=%s", res.Source, res.Entry.Masked())
	}
	// Missing everywhere is a state, not an error.
	res, err = resolver.Resolve("shodan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "missing" {
		t.Errorf("want missing when no leg holds a value, got %q", res.Source)
	}
	// Unknown identity is an error.
	if _, err := resolver.Resolve("nope"); err == nil {
		t.Error("want an unknown identity to be an error")
	}
	// A nil store still resolves the tool-config leg.
	res, err = ToolConfigResolver{Store: nil}.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "env" {
		t.Errorf("want env (no store) to resolve, got %q", res.Source)
	}
	t.Setenv("WPSCAN_API_TOKEN", "")
	res, err = ToolConfigResolver{Store: nil}.Resolve("wpscan")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "wpscan-config" {
		t.Errorf("want tool-config (no store, no env) to resolve, got %q", res.Source)
	}
}
