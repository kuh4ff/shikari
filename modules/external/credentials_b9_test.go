package external

// Batch 9 tests (cred-lane): the Batch 9 runners resolve their
// key from the store (B3 chain) and inject it only via the
// child env or a generated config file — never on argv, never
// into the user's own config files. Every "key" here is
// synthetic; no real credential appears. HOME is pointed at a
// temp dir and the store seam at a temp file, so a real
// provider-config in the operator's profile cannot flip an
// assertion.
//
// Fake binaries are POSIX shell scripts on Linux
// (plantFakeScript) and .bat twins on Windows (plantFakeBat,
// same assertions): they record argv + the credential env
// vars they see into $B9_CAPTURE / %B9_CAPTURE% and write the
// canned content ($B9_CANNED file) to the -o / -l targets
// named on argv (a -psf target gets a bare payload domain),
// else print it to stdout. The .bat twin was proven live on
// the Windows laptop 2026-11-28 (tools.Resolve finds name.bat
// for the bare name; Go exec runs it; the fake wins over a
// real .exe on PATH). An "MZ fake binary" bare file does NOT
// execute on Windows and must never be used as a runnable fake.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/keys"
)

// Synthetic fixtures only — never a real key. Shapes match
// the Batch 1 validators so a fixture that passes here would
// also pass `keys add` shape checks.
const (
	b9ShodanKey     = "0123456789abcdef0123456789abcdef" // 32 alnum
	b9PDCPKey       = "01234567-89ab-cdef-0123-456789abcdef"
	b9GitHubClassic = "ghp_" + "0123456789abcdefghij0123456789abcdef"                                                      // ghp_ + 36
	b9GitHubFine    = "github_pat_" + "0123456789abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abcdefghij01" // github_pat_ + 82
	b9GitLabToken   = "glpat-0123456789abcdefghij"
	b9CensysPAT     = "censys-pat-synthetic-0123456789abcdef"
	b9CensysID      = "01234567-89ab-cdef-0123-456789abcdef"
	b9CensysSecret  = "0123456789abcdef0123456789abcdef"
)

// b9CredentialEnvVars are the env vars Batch 9 tests clear so
// no ambient credential leaks into a test.
var b9CredentialEnvVars = []string{
	"SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "CENSYS_PAT",
	"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN",
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
	"SUBFINDER_PROVIDER_CONFIG",
}

// neutraliseB9Env clears every credential env var a Batch 9
// runner could read (on top of neutraliseCredEnv's WPSCAN /
// PDCP / uncover vars) and points HOME at an empty temp dir.
func neutraliseB9Env(t *testing.T) {
	t.Helper()
	t.Setenv("SHIKARI_DISABLE_WSL", "1") // laneN6 hermetic fakes
	neutraliseCredEnv(t)
	for _, env := range b9CredentialEnvVars {
		t.Setenv(env, "")
	}
}

// plantFakeScript writes an executable fake binary `name`
// into dir: the POSIX shell script on non-Windows, the .bat
// twin (plantFakeBat) on Windows. The fake appends "argv: ..."
// plus every set credential env var to $B9_CAPTURE /
// %B9_CAPTURE%, copies a -pc file's contents into the capture
// (so a generated provider-config can be asserted without
// racing its deletion), writes the canned content ($B9_CANNED
// file) to the -o / -l targets named on argv, writes a bare
// payload domain to a -psf target, and otherwise prints the
// canned content to stdout. It always exits 0.
func plantFakeScript(t *testing.T, dir, name string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		plantFakeBat(t, dir, name)
		return
	}
	script := "#!/bin/sh\n" +
		"echo \"argv: $@\" >> \"$B9_CAPTURE\"\n" +
		"for v in SHODAN_API_KEY CENSYS_API_ID CENSYS_API_SECRET CENSYS_PAT GITHUB_TOKEN GH_TOKEN GITLAB_TOKEN PDCP_API_KEY PD_API_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do\n" +
		"  eval \"val=\\$$v\"\n" +
		"  if [ -n \"$val\" ]; then echo \"$v=$val\" >> \"$B9_CAPTURE\"; fi\n" +
		"done\n" +
		"out=\"\"; log=\"\"; psf=\"\"; pc=\"\"; prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  case \"$prev\" in\n" +
		"    -o) out=\"$a\";;\n" +
		"    -l) log=\"$a\";;\n" +
		"    -psf) psf=\"$a\";;\n" +
		"    -pc) pc=\"$a\";;\n" +
		"  esac\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"if [ -n \"$pc\" ]; then echo \"--- pc file: $pc ---\" >> \"$B9_CAPTURE\"; cat \"$pc\" >> \"$B9_CAPTURE\" 2>/dev/null; echo \"--- end pc file ---\" >> \"$B9_CAPTURE\"; fi\n" +
		"if [ -n \"$psf\" ]; then printf 'b9test123.oast.example\\n' > \"$psf\"; fi\n" +
		"if [ -n \"$out\" ]; then cat \"$B9_CANNED\" > \"$out\"; fi\n" +
		"if [ -n \"$log\" ]; then cat \"$B9_CANNED\" > \"$log\"; fi\n" +
		"if [ -z \"$out\" ] && [ -z \"$log\" ]; then cat \"$B9_CANNED\"; fi\n" +
		"exit 0\n"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
}

// plantFakeBat writes the Windows twin of plantFakeScript:
// `name`.bat in dir. (b9-winfix-family1: a .bat is the only
// fake that both resolves and executes on Windows -- proven
// live on the laptop 2026-11-28: tools.Resolve finds
// name.bat for the bare name, Go exec runs it directly, and
// the .bat in SHIKARI_TOOLS_DIR wins over a real .exe on
// PATH. An "MZ fake binary" bare file resolves -- it starts
// with the MZ magic -- but Windows refuses to execute it, and
// an extensionless shell script does not resolve at all.)
// The batch replicates the shell fake line for line: argv +
// credential env vars to %B9_CAPTURE%, -pc file contents into
// the capture, canned content to -o / -l targets, a bare
// payload domain to a -psf target, else canned content to
// stdout. CRLF endings: cmd.exe reads the file, so the
// script is normalised to \r\n on write.
func plantFakeBat(t *testing.T, dir, name string) {
	t.Helper()
	bat := `@echo off
echo argv: %* >> "%B9_CAPTURE%"
if defined SHODAN_API_KEY echo SHODAN_API_KEY=%SHODAN_API_KEY%>> "%B9_CAPTURE%"
if defined CENSYS_API_ID echo CENSYS_API_ID=%CENSYS_API_ID%>> "%B9_CAPTURE%"
if defined CENSYS_API_SECRET echo CENSYS_API_SECRET=%CENSYS_API_SECRET%>> "%B9_CAPTURE%"
if defined CENSYS_PAT echo CENSYS_PAT=%CENSYS_PAT%>> "%B9_CAPTURE%"
if defined GITHUB_TOKEN echo GITHUB_TOKEN=%GITHUB_TOKEN%>> "%B9_CAPTURE%"
if defined GH_TOKEN echo GH_TOKEN=%GH_TOKEN%>> "%B9_CAPTURE%"
if defined GITLAB_TOKEN echo GITLAB_TOKEN=%GITLAB_TOKEN%>> "%B9_CAPTURE%"
if defined PDCP_API_KEY echo PDCP_API_KEY=%PDCP_API_KEY%>> "%B9_CAPTURE%"
if defined PD_API_KEY echo PD_API_KEY=%PD_API_KEY%>> "%B9_CAPTURE%"
if defined AWS_ACCESS_KEY_ID echo AWS_ACCESS_KEY_ID=%AWS_ACCESS_KEY_ID%>> "%B9_CAPTURE%"
if defined AWS_SECRET_ACCESS_KEY echo AWS_SECRET_ACCESS_KEY=%AWS_SECRET_ACCESS_KEY%>> "%B9_CAPTURE%"
set "out="
set "log="
set "psf="
set "pc="
set "prev="
:argloop
if "%~1"=="" goto argdone
if "%prev%"=="-o" set "out=%~1"
if "%prev%"=="-l" set "log=%~1"
if "%prev%"=="-psf" set "psf=%~1"
if "%prev%"=="-pc" set "pc=%~1"
set "prev=%~1"
shift
goto argloop
:argdone
if defined pc (
echo --- pc file: %pc% --->> "%B9_CAPTURE%"
type "%pc%">> "%B9_CAPTURE%" 2>nul
echo --- end pc file --->> "%B9_CAPTURE%"
)
if defined psf echo b9test123.oast.example> "%psf%"
if defined out copy /y "%B9_CANNED%" "%out%" >nul
if defined log copy /y "%B9_CANNED%" "%log%" >nul
if not defined out if not defined log type "%B9_CANNED%"
exit /b 0
`
	bat = strings.ReplaceAll(bat, "\n", "\r\n")
	p := filepath.Join(dir, name+".bat")
	if err := os.WriteFile(p, []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
}

// fakeToolsDir plants fake scripts for names into a fresh dir
// and points the resolver at it (bundled dir emptied so no
// real binary shadows the fake). It returns the dir.
func fakeToolsDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		plantFakeScript(t, dir, name)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	return dir
}

// b9Capture returns the capture file path + canned file path
// for a test: B9_CAPTURE is the file the fake appends argv/env
// to, B9_CANNED is the file it serves as output.
func b9Capture(t *testing.T, canned string) (capturePath string) {
	t.Helper()
	dir := t.TempDir()
	capturePath = filepath.Join(dir, "capture.txt")
	cannedPath := filepath.Join(dir, "canned.txt")
	if err := os.WriteFile(cannedPath, []byte(canned), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B9_CAPTURE", capturePath)
	t.Setenv("B9_CANNED", cannedPath)
	return capturePath
}

func readCapture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("capture file %s not written — fake binary did not run: %v", path, err)
	}
	return string(data)
}

// TestBatch9UncoverAllEightStoredKeys proves Batch 9 item 4:
// every one of uncover's 8 provider keys resolves from the
// STORE (B3 chain) and lands in the child env for the uncover
// run. shodan-internetdb is NOT in the list: it needs no key
// and never counts (existing rule, kept).
func TestBatch9UncoverAllEightStoredKeys(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"shodan":        {Value: b9ShodanKey},
		"censys_legacy": {ID: b9CensysID, Secret: b9CensysSecret},
		"fofa":          {ID: "b9user@example.com", Secret: "0123456789abcdef0123456789abcdef"},
		"zoomeye":       {Value: b9PDCPKey},
		"hunter":        {Value: "0123456789abcdef0123456789abcdef"},
		"quake":         {Value: "0123456789abcdef0123456789abcdef"},
		"criminalip":    {Value: "0123456789abcdef0123456789abcdef"},
		"netlas":        {Value: "0123456789abcdef0123456789abcdef"},
	})
	env := uncoverChildEnv()
	got := map[string]string{}
	for _, kv := range env {
		if i := strings.Index(kv, "="); i > 0 {
			got[kv[:i]] = kv[i+1:]
		}
	}
	// One env var (or pair) per provider, all from the store.
	want := map[string]string{
		"SHODAN_API_KEY":     b9ShodanKey,
		"CENSYS_API_ID":      b9CensysID,
		"CENSYS_API_SECRET":  b9CensysSecret,
		"FOFA_EMAIL":         "b9user@example.com",
		"FOFA_KEY":           "0123456789abcdef0123456789abcdef",
		"ZOOMEYE_API_KEY":    b9PDCPKey,
		"HUNTER_API_KEY":     "0123456789abcdef0123456789abcdef",
		"QUAKE_API_KEY":      "0123456789abcdef0123456789abcdef",
		"CRIMINALIP_API_KEY": "0123456789abcdef0123456789abcdef",
		"NETLAS_API_KEY":     "0123456789abcdef0123456789abcdef",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("uncover env %s = %q, want stored value %q", k, got[k], v)
		}
	}
	// Netlas is injected but never validated (unknown-stub):
	// its presence here is injection, not validation.
	if got["NETLAS_API_KEY"] == "" {
		t.Error("netlas key must still be injected (unknown-stub means unvalidated, not absent)")
	}
	// No provider key may appear in the argv.
	argv := uncoverArgv("uncover", "example.com")
	for _, a := range argv {
		for _, v := range want {
			if strings.Contains(a, v) {
				t.Errorf("uncover argv contains a credential value: %q", a)
			}
		}
	}
}

// TestBatch9NoToolAsksForStoredKey proves the acceptance
// criterion "no tool asks for a key the store already holds":
// with a stored key and NO binary installed, each Batch 9
// runner must skip on the missing binary, never on the
// missing key. (The gate runs first; the binary check runs
// second — a "no key configured" note with a stored key
// would mean the gate asked twice.)
func TestBatch9NoToolAsksForStoredKey(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"shodan":     {Value: b9ShodanKey},
		"censys_pat": {Value: b9CensysPAT},
		"github":     {Value: b9GitHubClassic},
		"gitlab":     {Value: b9GitLabToken},
		"pdcp":       {Value: b9PDCPKey},
		"cloud":      {Value: "0123456789abcdef0123456789abcdef", Note: "provider: aws", Extra: map[string]string{"credential_access_key": "AKIAIOSFODNN7ABCDEF12", "credential_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789"}},
	})
	// No fake binaries planted: tools.Resolve finds nothing
	// (the resolver is pointed at an empty dir; the VM has
	// no real shodan/chaos/github-subdomains). Each runner
	// must then skip on the missing binary, never on the
	// missing key — the gate runs first, the binary check
	// second, so a "no key configured" note with a stored
	// key would mean the gate asked twice.
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	sIP := testScope()
	sIP.Target = "8.8.8.8" // IP target: no DNS lookup involved
	if st := RunShodan(sIP, t.TempDir(), nil); strings.Contains(st.Note, "no Shodan API key") {
		t.Errorf("shodan asked for a stored key: %+v", st)
	}
	// Censys is a direct HTTP runner (no binary to miss), so
	// its gate is proven by resolution, not by a run: a live
	// run would call the real vendor API with a fake PAT.
	// (The fake-server run test is in censys_test.go.)
	if form, _, _ := ResolveCensysForm(); form != FormCensysPAT {
		t.Errorf("ResolveCensysForm with a stored PAT = %q, want pat", form)
	}
	sDom := testScope()
	sDom.Target = "example.com"
	if _, st := RunGitHubSubdomains(sDom, t.TempDir(), nil); strings.Contains(st.Note, "no GitHub token") {
		t.Errorf("github-subdomains asked for a stored key: %+v", st)
	}
	if _, st := RunGitLabSubdomains(sDom, t.TempDir(), nil); strings.Contains(st.Note, "no GitLab token") {
		t.Errorf("gitlab-subdomains asked for a stored key: %+v", st)
	}
	if _, st := RunChaos(sDom, t.TempDir(), nil); strings.Contains(st.Note, "no PDCP API key") {
		t.Errorf("chaos asked for a stored key: %+v", st)
	}
}

// TestBatch9ChildEnvHelpers proves the Batch 9 child-env
// helpers inject the resolved value under the exact var the
// tool reads, and nothing when the identity is missing.
func TestBatch9ChildEnvHelpers(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	for _, tc := range []struct {
		name string
		fn   func() []string
	}{
		{"shodan", shodanChildEnv},
		{"censys-legacy", censysLegacyChildEnv},
		{"github", githubChildEnv},
		{"gitlab", gitlabChildEnv},
		{"chaos", chaosChildEnv},
		{"nuclei", nucleiPDCPEnv},
		{"interactsh", interactshPDCPEnv},
	} {
		if got := tc.fn(); len(got) != 0 {
			t.Errorf("%s child env with no credential = %v, want empty", tc.name, got)
		}
	}
	fixtureStore(t, map[string]*keys.Entry{
		"shodan":        {Value: b9ShodanKey},
		"censys_legacy": {ID: b9CensysID, Secret: b9CensysSecret},
		"github":        {Value: b9GitHubClassic},
		"gitlab":        {Value: b9GitLabToken},
		"pdcp":          {Value: b9PDCPKey},
	})
	contains := func(env []string, kv string) bool {
		for _, e := range env {
			if e == kv {
				return true
			}
		}
		return false
	}
	if !contains(shodanChildEnv(), "SHODAN_API_KEY="+b9ShodanKey) {
		t.Errorf("shodanChildEnv = %v", shodanChildEnv())
	}
	legacy := censysLegacyChildEnv()
	if !contains(legacy, "CENSYS_API_ID="+b9CensysID) || !contains(legacy, "CENSYS_API_SECRET="+b9CensysSecret) {
		t.Errorf("censysLegacyChildEnv = %v", legacy)
	}
	// The PAT must NEVER be stuffed into the legacy vars
	// (the censys CLI has no PAT channel).
	for _, e := range legacy {
		if strings.Contains(e, b9CensysPAT) {
			t.Errorf("legacy child env contains the PAT: %q", e)
		}
	}
	if !contains(githubChildEnv(), "GITHUB_TOKEN="+b9GitHubClassic) {
		t.Errorf("githubChildEnv = %v", githubChildEnv())
	}
	if !contains(gitlabChildEnv(), "GITLAB_TOKEN="+b9GitLabToken) {
		t.Errorf("gitlabChildEnv = %v", gitlabChildEnv())
	}
	for _, tc := range []struct {
		name string
		fn   func() []string
	}{
		{"chaos", chaosChildEnv},
		{"nuclei", nucleiPDCPEnv},
		{"interactsh", interactshPDCPEnv},
	} {
		if !contains(tc.fn(), "PDCP_API_KEY="+b9PDCPKey) {
			t.Errorf("%s child env = %v, want PDCP_API_KEY=%s", tc.name, tc.fn(), b9PDCPKey)
		}
	}
}

// TestBatch9PDCPOneIdentityFourConsumers proves PLAN.md Batch
// 9 item 5: ONE stored PDCP key feeds all four consumers
// (asnmap + chaos + subfinder + nuclei + interactsh-client =
// five consumers of one identity; the "four" in the plan is
// the four new ones on top of asnmap). Each consumer's
// channel carries the same stored value; no consumer prompts.
func TestBatch9PDCPOneIdentityFourConsumers(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"pdcp": {Value: b9PDCPKey},
	})
	// asnmap (Batch 3, exists) + chaos + nuclei +
	// interactsh-client: the same child env value.
	for _, tc := range []struct {
		name string
		fn   func() []string
	}{
		{"asnmap", pdcpChildEnv},
		{"chaos", chaosChildEnv},
		{"nuclei", nucleiPDCPEnv},
		{"interactsh-client", interactshPDCPEnv},
	} {
		found := false
		for _, e := range tc.fn() {
			if e == "PDCP_API_KEY="+b9PDCPKey {
				found = true
			}
		}
		if !found {
			t.Errorf("%s did not receive the stored PDCP key: %v", tc.name, tc.fn())
		}
	}
	// subfinder: the same key inside the generated
	// provider-config (chaos section).
	path, err := writeSubfinderProviderConfig()
	if err != nil || path == "" {
		t.Fatalf("writeSubfinderProviderConfig: path=%q err=%v", path, err)
	}
	defer os.Remove(path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "chaos:") || !strings.Contains(string(data), b9PDCPKey) {
		t.Errorf("generated subfinder provider-config lacks the chaos section with the stored key:\n%s", data)
	}
	// The table pins the channel per consumer (REPORT.md
	// quotes it).
	if len(PDCPConsumers) != 5 {
		t.Fatalf("PDCPConsumers = %d rows, want 5 (asnmap, chaos, subfinder, nuclei, interactsh-client)", len(PDCPConsumers))
	}
	for _, c := range PDCPConsumers {
		if c.Channel == "" {
			t.Errorf("PDCPConsumers row %s has no channel", c.Tool)
		}
		if c.AuthArg == "-auth" && !strings.Contains(c.Channel, "no -auth") {
			t.Errorf("PDCPConsumers row %s passes -auth: %q", c.Tool, c.Channel)
		}
	}
}

// TestBatch9NoTokenInArgv proves no Batch 9 runner puts a
// credential on argv: every argv builder is checked against
// the synthetic values.
func TestBatch9NoTokenInArgv(t *testing.T) {
	secrets := []string{b9ShodanKey, b9PDCPKey, b9GitHubClassic, b9GitLabToken, b9CensysPAT, b9CensysID, b9CensysSecret}
	argvs := [][]string{
		shodanArgv("shodan", "8.8.8.8"),
		chaosArgv("chaos", "example.com"),
		githubArgv("github-subdomains", "example.com", "/tmp/out.txt"),
		gitlabArgv("gitlab-subdomains", "example.com", "/tmp/out.txt"),
		subfinderPDCPArgv("subfinder", "example.com", "/tmp/pc.yaml"),
		s3scannerArgv("s3scanner", "/tmp/buckets.txt"),
		cloudEnumArgv("cloud_enum", "example", "/tmp/cloud-enum.log"),
		cloudlistArgvWithConfig("cloudlist", "/tmp/out.json", "/tmp/pc.yaml"),
		interactshClientArgv("interactsh-client", "oast.example", "/tmp/out.jsonl", "/tmp/payload.txt"),
	}
	for _, argv := range argvs {
		for i, a := range argv {
			for _, s := range secrets {
				if strings.Contains(a, s) {
					t.Errorf("argv %v contains a credential value in %q", argv, a)
				}
			}
			// batch07 fix: cloud_enum -t is THREADS (batch05 rate
			// pin -t 1), not a token -- the blanket -t ban read it
			// as a credential flag. -t is banned everywhere else
			// (github-subdomains token flag).
			isCloudThreads := len(argv) > 0 && argv[0] == "cloud_enum" &&
				a == "-t" && i+1 < len(argv) && argv[i+1] == "1"
			if (a == "-auth" || a == "-key" || a == "-t") && !isCloudThreads {
				t.Errorf("argv %v passes a credential flag %q", argv, a)
			}
		}
	}
}
