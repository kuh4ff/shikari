package external

// Batch 9 PDCP tests (cred-lane): chaos parser/argv/runner,
// subfinder provider-config merge, interactsh argv, and the
// nuclei/interactsh PDCP env patches. Synthetic key only.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"shikari/core/keys"
	"shikari/discovery"
)

const b9ChaosOut = `{"subdomain": "api.example.com", "domain": "example.com"}
{"subdomain": "www.example.com", "domain": "example.com"}
{"subdomain": "other.com", "domain": "other.com"}
plain.example.com
`

func TestBatch9ParseChaos(t *testing.T) {
	names := parseChaos([]byte(b9ChaosOut), "example.com")
	if len(names) != 3 || names[0] != "api.example.com" || names[2] != "www.example.com" {
		t.Errorf("chaos names = %v, want [api.example.com plain.example.com www.example.com]", names)
	}
}

func TestBatch9ChaosArgvHasNoKey(t *testing.T) {
	argv := chaosArgv("chaos", "example.com")
	if len(argv) != 6 || argv[0] != "chaos" || argv[1] != "-d" || argv[2] != "example.com" || argv[3] != "-silent" || argv[4] != "-json" || argv[5] != "-duc" {
		t.Errorf("chaos argv = %v, want [chaos -d example.com -silent -json -duc] (batch06)", argv)
	}
	for _, a := range argv {
		if a == "-key" {
			t.Error("chaos argv passes -key (key on argv is forbidden)")
		}
	}
}

func TestBatch9BuildSubfinderProviderConfig(t *testing.T) {
	// No user config: chaos-only file.
	got := buildSubfinderProviderConfig("", b9PDCPKey)
	if !strings.Contains(got, "chaos:") || !strings.Contains(got, "- "+b9PDCPKey) {
		t.Errorf("empty-user config = %q", got)
	}
	// User config with other sections: preserved verbatim,
	// chaos appended.
	user := "virustotal:\n  - 0123456789abcdef0123456789abcdef\n# a comment\n\n"
	got = buildSubfinderProviderConfig(user, b9PDCPKey)
	if !strings.Contains(got, "virustotal:") || !strings.Contains(got, "# a comment") {
		t.Errorf("user sections lost:\n%s", got)
	}
	if !strings.Contains(got, "chaos:\n  - "+b9PDCPKey) {
		t.Errorf("chaos section not appended:\n%s", got)
	}
	if strings.Count(got, "chaos:") != 1 {
		t.Errorf("chaos section appears %d times:\n%s", strings.Count(got, "chaos:"), got)
	}
	// User config WITH a chaos section: replaced, not
	// duplicated; the old key is gone.
	user = "chaos:\n  - oldkey-oldkey-oldkey-oldkey-oldkey00\nvirustotal:\n  - 0123456789abcdef0123456789abcdef\n"
	got = buildSubfinderProviderConfig(user, b9PDCPKey)
	if strings.Contains(got, "oldkey") {
		t.Errorf("old chaos key survived the merge:\n%s", got)
	}
	if strings.Count(got, "chaos:") != 1 || !strings.Contains(got, "- "+b9PDCPKey) {
		t.Errorf("chaos section not replaced:\n%s", got)
	}
	if !strings.Contains(got, "virustotal:") {
		t.Errorf("virustotal section lost:\n%s", got)
	}
}

func TestBatch9SubfinderProviderConfigFile(t *testing.T) {
	neutraliseB9Env(t)
	// No PDCP key → no file (subfinder runs as today).
	emptyCredentialStore(t)
	if path, err := writeSubfinderProviderConfig(); err != nil || path != "" {
		t.Errorf("no-key config file = %q err = %v, want empty", path, err)
	}
	// Stored key → 0600 temp file with the key, user file
	// untouched (HOME is a temp dir with no provider-config).
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey},
	})
	path, err := writeSubfinderProviderConfig()
	if err != nil || path == "" {
		t.Fatalf("stored-key config file: path=%q err=%v", path, err)
	}
	defer os.Remove(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Unix permission bits do not map to Windows ACLs: Go
	// only honors the read-only bit, so a file written 0600
	// stats as 0666 on Windows (proven in the verify log).
	// The content assertion below is the real check; the
	// mode is asserted on non-Windows only.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("generated provider-config mode = %v, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), b9PDCPKey) {
		t.Errorf("generated provider-config lacks the stored key:\n%s", data)
	}
	// The user's own file was never created.
	if _, err := os.Stat(subfinderProviderConfigPath()); !os.IsNotExist(err) {
		t.Errorf("user provider-config was created at %s", subfinderProviderConfigPath())
	}
	// A user file that already has a chaos section is merged
	// in, not overwritten: same path, same bytes.
	home := os.Getenv("HOME")
	userPath := filepath.Join(home, ".config", "subfinder", "provider-config.yaml")
	if err := os.MkdirAll(filepath.Dir(userPath), 0o755); err != nil {
		t.Fatal(err)
	}
	userBody := "virustotal:\n  - 0123456789abcdef0123456789abcdef\nchaos:\n  - oldkey-oldkey-oldkey-oldkey-oldkey00\n"
	if err := os.WriteFile(userPath, []byte(userBody), 0o644); err != nil {
		t.Fatal(err)
	}
	path2, err := writeSubfinderProviderConfig()
	if err != nil || path2 == "" {
		t.Fatalf("merge config file: path=%q err=%v", path2, err)
	}
	defer os.Remove(path2)
	data2, _ := os.ReadFile(path2)
	if strings.Contains(string(data2), "oldkey") {
		t.Errorf("old chaos key survived in the generated file:\n%s", data2)
	}
	if !strings.Contains(string(data2), "virustotal:") || !strings.Contains(string(data2), b9PDCPKey) {
		t.Errorf("user sections / stored key missing in the generated file:\n%s", data2)
	}
	after, _ := os.ReadFile(userPath)
	if string(after) != userBody {
		t.Errorf("user provider-config was modified:\n%s", after)
	}
}

func TestBatch9RunChaosFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "chaos")
	capture := b9Capture(t, b9ChaosOut)
	s := testScope()
	s.Target = "example.com"
	names, st := RunChaos(s, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("fake chaos run did not run: %+v", st)
	}
	if len(names) != 3 {
		t.Errorf("chaos names = %v, want 3", names)
	}
	cap := readCapture(t, capture)
	if !strings.Contains(cap, "PDCP_API_KEY="+b9PDCPKey) {
		t.Errorf("fake chaos never saw PDCP_API_KEY in its env:\n%s", cap)
	}
	if !strings.Contains(cap, "argv: -d example.com -silent -json") {
		t.Errorf("fake chaos argv wrong:\n%s", cap)
	}
}

func TestBatch9RunChaosMissingKeySkips(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	s := testScope()
	s.Target = "example.com"
	if _, st := RunChaos(s, t.TempDir(), nil); st.Ran || !strings.Contains(st.Note, "keys add pdcp") {
		t.Errorf("missing-key run = %+v, want a skip naming `keys add pdcp`", st)
	}
	// An IP target has no Chaos subdomains.
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey},
	})
	s.Target = "8.8.8.8"
	if _, st := RunChaos(s, t.TempDir(), nil); st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Errorf("IP-target run = %+v, want an IP skip", st)
	}
}

func TestBatch9InteractshClientArgvHasNoAuth(t *testing.T) {
	argv := interactshClientArgv("interactsh-client", "oast.example", "/tmp/out.jsonl", "/tmp/payload.txt")
	for _, a := range argv {
		if a == "-auth" {
			t.Error("interactsh argv passes -auth (boolean interactive flag — forbidden)")
		}
	}
	want := []string{"interactsh-client", "-s", "oast.example", "-n", "1", "-json", "-o", "/tmp/out.jsonl", "-psf", "/tmp/payload.txt", "-pi", "5", "-duc", "-auth=false"} // batch11: -auth defaults true in 1.4.1 -- pin false
	if len(argv) != len(want) {
		t.Fatalf("interactsh argv = %v, want %v", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Errorf("interactsh argv = %v, want %v", argv, want)
		}
	}
}

func TestBatch9NucleiPDCPEnvFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "nuclei")
	// A templates dir with one dummy template (hasTemplates
	// only needs a *.yaml file present).
	tdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tdir, "dummy.yaml"), []byte("id: dummy\ninfo:\n  name: Dummy\n  severity: info\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TEMPLATES_DIR", tdir)
	canned := "{\"template-id\":\"dummy\",\"info\":{\"name\":\"Dummy\",\"severity\":\"info\"},\"matched-at\":\"http://127.0.0.1:1/\"}\n"
	capture := b9Capture(t, canned)
	inv := discovery.Inventory{Target: "http://127.0.0.1:1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "http://127.0.0.1:1/", Kind: "api"},
	}}
	cands, skip, err := RunNuclei(inv, "")
	if err != nil {
		t.Fatalf("RunNuclei: %v", err)
	}
	if skip != "" && !strings.Contains(skip, "WARNING") {
		t.Fatalf("RunNuclei skipped: %s", skip)
	}
	if len(cands) != 1 {
		t.Fatalf("RunNuclei candidates = %d, want 1", len(cands))
	}
	cap := readCapture(t, capture)
	if !strings.Contains(cap, "PDCP_API_KEY="+b9PDCPKey) {
		t.Errorf("fake nuclei never saw PDCP_API_KEY in its env:\n%s", cap)
	}
	if strings.Contains(cap, "-auth") {
		t.Errorf("fake nuclei saw -auth on argv (must never be passed):\n%s", cap)
	}
}

func TestBatch9InteractshPDCPEnvFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "interactsh-client")
	capture := b9Capture(t, "{\"id\":\"b9test123\"}\n")
	sess, err := StartInteractshSession("https://oast.example", 10*time.Second)
	if err != nil {
		t.Fatalf("StartInteractshSession: %v", err)
	}
	defer sess.Close()
	if sess.PayloadURL() != "https://b9test123.oast.example" {
		t.Errorf("payload URL = %q, want https://b9test123.oast.example", sess.PayloadURL())
	}
	cap := readCapture(t, capture)
	if !strings.Contains(cap, "PDCP_API_KEY="+b9PDCPKey) {
		t.Errorf("fake interactsh-client never saw PDCP_API_KEY in its env:\n%s", cap)
	}
	if !strings.Contains(cap, "-auth=false") {
		t.Errorf("fake interactsh-client did not see -auth=false (default true = interactive prompt):\n%s", cap)
	}
}
