package external

// Batch 9 cloud tests (cred-lane): the generated
// provider-config channel (Batch 3 open question), the
// s3scanner AWS env pair, and the keyless cloud-enum runner.
// Synthetic credentials only; the user's own provider-config
// is never written.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

const b9CloudUserConfig = `# user provider-config — must survive untouched
- provider: gcp
  service_account: /home/b9user/gcp-sa.json
`

var b9CloudAWSEntry = keys.Entry{
	Value: "AKIAIOSFODNN7ABCDEF12",
	Note:  "provider: aws",
	Extra: map[string]string{
		"credential_access_key": "AKIAIOSFODNN7ABCDEF12",
		"credential_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789",
	},
}

func TestBatch9BuildCloudlistProviderConfig(t *testing.T) {
	// No user file: generated file is just the stored block.
	body, ok := buildCloudlistProviderConfig("", b9CloudAWSEntry)
	if !ok {
		t.Fatal("stored aws entry must be injectable")
	}
	if !strings.Contains(body, "- provider: aws") ||
		!strings.Contains(body, "access_key: AKIAIOSFODNN7ABCDEF12") ||
		!strings.Contains(body, "secret_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789") {
		t.Errorf("generated config lacks the stored block:\n%s", body)
	}
	// User file with another provider: user content verbatim
	// first, stored block appended.
	body, ok = buildCloudlistProviderConfig(b9CloudUserConfig, b9CloudAWSEntry)
	if !ok {
		t.Fatal("stored aws entry must be injectable alongside a gcp block")
	}
	if !strings.Contains(body, b9CloudUserConfig) {
		t.Errorf("user content not preserved verbatim:\n%s", body)
	}
	if strings.Count(body, "- provider: aws") != 1 {
		t.Errorf("aws block appears %d times:\n%s", strings.Count(body, "- provider: aws"), body)
	}
	// User file that already has an aws block: NOT injectable
	// (the user's own block wins — no duplicate-block
	// ambiguity).
	userHasAWS := "- provider: aws\n  access_key: AKIAUSEROWNED0000000000\n  secret_key: usersownsecretkey0000000000000000\n"
	if _, ok := buildCloudlistProviderConfig(userHasAWS, b9CloudAWSEntry); ok {
		t.Error("stored entry must NOT be injected when the user file already has an aws block")
	}
	// Gate-only entry (no provider, no Extra): not injectable.
	if _, ok := buildCloudlistProviderConfig("", keys.Entry{Value: "0123456789abcdef0123456789abcdef"}); ok {
		t.Error("gate-only entry (no provider/key names) must not be injectable")
	}
	// A stored value with a provider but only one credential
	// line is still injectable — it rebuilds exactly what
	// was imported.
	partial := keys.Entry{Value: "0123456789abcdef0123456789abcdef", Note: "provider: digitalocean",
		Extra: map[string]string{"credential_token": "0123456789abcdef0123456789abcdef"}}
	if body, ok := buildCloudlistProviderConfig("", partial); !ok || !strings.Contains(body, "token: 0123456789abcdef0123456789abcdef") {
		t.Errorf("single-line entry must be injectable: ok=%v body=%q", ok, body)
	}
}

func TestBatch9S3ScannerAWSEnv(t *testing.T) {
	env := s3scannerAWSEnv(b9CloudAWSEntry)
	if len(env) != 2 || env[0] != "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7ABCDEF12" || env[1] != "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789" {
		t.Errorf("s3scanner AWS env = %v", env)
	}
	// Partial pair (only the access key): NOT injected — the
	// AWS SDK ignores incomplete pairs anyway.
	partial := keys.Entry{Note: "provider: aws", Extra: map[string]string{"credential_access_key": "AKIAIOSFODNN7ABCDEF12"}}
	if env := s3scannerAWSEnv(partial); env != nil {
		t.Errorf("partial pair must not be injected: %v", env)
	}
	// Non-AWS provider: no AWS env (other providers have no
	// credential channel in s3scanner).
	gcp := keys.Entry{Note: "provider: gcp", Extra: map[string]string{"credential_service_account": "/home/b9user/gcp-sa.json"}}
	if env := s3scannerAWSEnv(gcp); env != nil {
		t.Errorf("non-aws provider must not get AWS env: %v", env)
	}
}

func TestBatch9CloudlistGeneratedConfigChannel(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"cloud": {Value: b9CloudAWSEntry.Value, Note: b9CloudAWSEntry.Note, Extra: b9CloudAWSEntry.Extra, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "cloudlist")
	// No user provider-config: canned cloudlist output (one
	// asset) is served from the -o file.
	canned := "{\"provider\":\"aws\",\"dns_name\":\"api.example.com\",\"public\":true}\n"
	capture := b9Capture(t, canned)
	s := testScope()
	s.Target = "example.com"
	outDir := t.TempDir()
	st := RunCloudlist(s, outDir, nil)
	if !st.Ran {
		t.Fatalf("fake cloudlist run did not run: %+v", st)
	}
	cap := readCapture(t, capture)
	// The fake received -pc pointing at a GENERATED file
	// holding the stored block — and the run says so.
	if !strings.Contains(cap, "-pc ") {
		t.Errorf("fake cloudlist never received -pc:\n%s", cap)
	}
	if !strings.Contains(cap, "access_key: AKIAIOSFODNN7ABCDEF12") || !strings.Contains(cap, "secret_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789") {
		t.Errorf("generated provider-config did not reach the tool:\n%s", cap)
	}
	if !strings.Contains(st.Note, "[config: generated]") {
		t.Errorf("run note does not record the generated channel: %q", st.Note)
	}
	// The generated temp file is gone after the run, and no
	// user provider-config was created.
	for _, line := range strings.Split(cap, "\n") {
		// The Windows .bat twin writes CRLF, so a capture line
		// ends with "\r" after the split on "\n". Strip it
		// before parsing: without this, TrimSuffix(" ---")
		// misses (the line ends with " ---\r"), the extracted
		// path keeps a trailing " ---\r", and os.Stat fails
		// with ERROR_INVALID_NAME -- which is not IsNotExist,
		// so the test wrongly reports the (already deleted)
		// file as still existing (b9-winfix-family1b).
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "--- pc file: ") {
			pcPath := strings.TrimSuffix(strings.TrimPrefix(line, "--- pc file: "), " ---")
			if _, err := os.Stat(pcPath); !os.IsNotExist(err) {
				t.Errorf("generated provider-config %s still exists after the run", pcPath)
			}
		}
	}
	if _, err := os.Stat(cloudlistProviderConfigPath()); !os.IsNotExist(err) {
		t.Errorf("user provider-config was created at %s", cloudlistProviderConfigPath())
	}
}

func TestBatch9CloudlistUserConfigWins(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"cloud": {Value: b9CloudAWSEntry.Value, Note: b9CloudAWSEntry.Note, Extra: b9CloudAWSEntry.Extra, LastStatus: keys.StatusOK},
	})
	// The user's own file already has an aws block.
	home := os.Getenv("HOME")
	userPath := filepath.Join(home, ".config", "cloudlist", "provider-config.yaml")
	if err := os.MkdirAll(filepath.Dir(userPath), 0o755); err != nil {
		t.Fatal(err)
	}
	userBody := "- provider: aws\n  access_key: AKIAUSEROWNED0000000000\n  secret_key: usersownsecretkey0000000000000000\n"
	if err := os.WriteFile(userPath, []byte(userBody), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeToolsDir(t, "cloudlist")
	capture := b9Capture(t, "{}\n")
	s := testScope()
	s.Target = "example.com"
	st := RunCloudlist(s, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("fake cloudlist run did not run: %+v", st)
	}
	cap := readCapture(t, capture)
	// -pc points at the USER file (channel user-config), and
	// the stored block is nowhere in it.
	if !strings.Contains(cap, "--- pc file: "+userPath+" ---") {
		t.Errorf("fake cloudlist -pc did not point at the user file:\n%s", cap)
	}
	if strings.Contains(cap, "AKIAIOSFODNN7ABCDEF12") {
		t.Errorf("stored value was injected despite the user block:\n%s", cap)
	}
	if !strings.Contains(st.Note, "[config: user-config]") {
		t.Errorf("run note does not record the user-config channel: %q", st.Note)
	}
	after, _ := os.ReadFile(userPath)
	if string(after) != userBody {
		t.Errorf("user provider-config was modified:\n%s", after)
	}
}

func TestBatch9CloudlistGateOnlyStoredValue(t *testing.T) {
	// A `keys add cloud` single value (no provider, no
	// Extra) gates but cannot be injected: the run still
	// works from the user's own file and says the stored
	// value is gate-only.
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"cloud": {Value: "0123456789abcdef0123456789abcdef", LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "cloudlist")
	capture := b9Capture(t, "{}\n")
	s := testScope()
	s.Target = "example.com"
	st := RunCloudlist(s, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("fake cloudlist run did not run: %+v", st)
	}
	if !strings.Contains(st.Note, "gate only") {
		t.Errorf("run note does not say the stored value is gate-only: %q", st.Note)
	}
	if cap := readCapture(t, capture); strings.Contains(cap, "0123456789abcdef0123456789abcdef") {
		t.Errorf("gate-only stored value leaked into the tool channel:\n%s", cap)
	}
}

func TestBatch9RunS3ScannerFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"cloud": {Value: b9CloudAWSEntry.Value, Note: b9CloudAWSEntry.Note, Extra: b9CloudAWSEntry.Extra, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "s3scanner")
	canned := "{\"bucket\":{\"name\":\"example-assets\",\"exists\":1,\"perm_all_users_read\":1}}\n{\"bucket\":{\"name\":\"example-private\",\"exists\":1,\"perm_all_users_read\":0}}\n" // batch11 real nested JSONL shape (lab)
	capture := b9Capture(t, canned)
	st := RunS3Scanner([]string{"example-assets", "example-private"}, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("fake s3scanner run did not run: %+v", st)
	}
	cap := readCapture(t, capture)
	// phase374: stored AWS pair must NEVER reach s3scanner env.
	if strings.Contains(cap, "AWS_ACCESS_KEY_ID=") || strings.Contains(cap, "AWS_SECRET_ACCESS_KEY=") {
		t.Errorf("s3scanner env leaked stored AWS credentials: %s", cap)
	}
	if !strings.Contains(st.Note, "1 of 2 bucket(s) publicly readable") {
		t.Errorf("s3scanner note = %q", st.Note)
	}
	if !strings.Contains(st.Note, "anonymous-only: true") {
		t.Errorf("s3scanner must always run anonymous (phase374): %q", st.Note)
	}
}

func TestBatch9RunS3ScannerAnonymousOnly(t *testing.T) {
	// No cloud key at all: the run still happens,
	// anonymous-only, and says so (a public-read check does
	// not need credentials).
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	fakeToolsDir(t, "s3scanner")
	capture := b9Capture(t, "{\"bucket\":{\"name\":\"example-assets\",\"exists\":1,\"perm_all_users_read\":1}}\n") // batch11 real shape
	st := RunS3Scanner([]string{"example-assets"}, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("anonymous s3scanner run did not run: %+v", st)
	}
	if !strings.Contains(st.Note, "anonymous-only: true") {
		t.Errorf("anonymous run note = %q, want anonymous-only: true", st.Note)
	}
	if cap := readCapture(t, capture); strings.Contains(cap, "AWS_ACCESS_KEY_ID=") {
		t.Errorf("anonymous run injected AWS vars:\n%s", cap)
	}
}

func TestBatch9ParseS3Scanner(t *testing.T) {
	pub := parseS3Scanner([]byte("{\"bucket\":{\"name\":\"a\",\"exists\":1,\"perm_all_users_read\":1}}\n{\"bucket\":{\"name\":\"b\",\"exists\":1,\"perm_all_users_read\":0}}\n")) // batch11 real nested shape; flat {public:true} never existed upstream
	if len(pub) != 1 || pub[0] != "a" {
		t.Errorf("parse array = %v, want [a]", pub)
	}
	pub = parseS3Scanner([]byte("{\"bucket\":{\"name\":\"c\",\"exists\":1,\"perm_all_users_read\":1,\"owner_id\":\"never-carried\"}}\n"))
	if len(pub) != 1 || pub[0] != "c" {
		t.Errorf("parse JSONL = %v, want [c]", pub)
	}
	if pub := parseS3Scanner([]byte("not json at all\n")); len(pub) != 0 {
		t.Errorf("parse garbage = %v, want none", pub)
	}
}

func TestBatch9RunCloudEnumKeyless(t *testing.T) {
	// cloud-enum has NO credential channel: it runs with NO
	// cloud key at all (UNGATED-WITH-REASON) and returns
	// candidates for s3scanner.
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	fakeToolsDir(t, "cloud_enum")
	canned := "{\"bucket\": \"example-assets\"}\n{\"bucket\": \"example-backup\"}\n"
	capture := b9Capture(t, canned)
	s := testScope()
	s.Target = "example"
	st := RunCloudEnum(s, t.TempDir(), nil)
	if !st.Ran {
		t.Fatalf("keyless cloud-enum run did not run: %+v", st)
	}
	if !strings.Contains(st.Note, "keyless run") {
		t.Errorf("cloud-enum note = %q, want it to say keyless", st.Note)
	}
	_ = capture // the fake wrote the log; the parse is
	// asserted via the summary note, not the capture.
}

func TestBatch9ParseCloudEnumLog(t *testing.T) {
	names := parseCloudEnumLog([]byte("{\"bucket\": \"example-assets\"}\n{\"url\": \"https://example-backup.s3.amazonaws.com/\"}\n{\"bucket\": \"unrelated\"}\n"), "example")
	if len(names) != 2 || names[0] != "example-assets" || names[1] != "example-backup.s3.amazonaws.com" {
		t.Errorf("cloud-enum names = %v, want [example-assets example-backup.s3.amazonaws.com]", names)
	}
}
