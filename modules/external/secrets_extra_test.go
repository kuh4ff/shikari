package external

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// randomSecretValue returns crypto-random hex for secret-scanner
// fixtures. Patterned/low-entropy fixtures are DROPPED by the
// scanners (trufflehog lesson, 2026-11-27), so every fixture
// secret below is crypto-random — never "AKIAIOSFODNN7EXAMPLE"
// or a repeated character.
func randomSecretValue(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func randomAlnum(n int) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

// parseJSLuiceSecrets: JSONL kind/data, values hashed and
// dropped, context ignored. Two different secrets of the same
// kind in one file are two hits.
func TestParseJSLuiceSecrets(t *testing.T) {
	secret1 := randomSecretValue(20)
	secret2 := randomSecretValue(20)
	in := fmt.Sprintf(
		"{\"kind\":\"AWSAccessKey\",\"data\":{\"key\":\"AKIA%s\",\"secret\":\"%s\"},\"filename\":\"a.js\",\"severity\":\"high\"}\n"+
			"{\"kind\":\"AWSAccessKey\",\"data\":{\"key\":\"AKIA%s\",\"secret\":\"%s\"},\"filename\":\"a.js\",\"severity\":\"high\"}\n"+
			"not json\n",
		randomAlnum(16), secret1, randomAlnum(16), secret2)
	hits := parseJSLuiceSecrets([]byte(in))
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %v", hits)
	}
	for _, h := range hits {
		if h.Rule != "AWSAccessKey" || h.File != "a.js" || len(h.RawHash) != 64 {
			t.Fatalf("bad hit: %+v", h)
		}
	}
	if hits[0].RawHash == hits[1].RawHash {
		t.Fatal("two different secrets hashed identically")
	}
}

// parseJSLuiceSecrets hashes the SORTED key=value join: the
// same secret in a different key order hashes the same.
func TestParseJSLuiceSecretsHashIsOrderStable(t *testing.T) {
	v := randomSecretValue(16)
	in1 := fmt.Sprintf("{\"kind\":\"K\",\"data\":{\"a\":\"%s\",\"b\":\"x\"},\"filename\":\"a.js\"}\n", v)
	in2 := fmt.Sprintf("{\"kind\":\"K\",\"data\":{\"b\":\"x\",\"a\":\"%s\"},\"filename\":\"a.js\"}\n", v)
	h1 := parseJSLuiceSecrets([]byte(in1))
	h2 := parseJSLuiceSecrets([]byte(in2))
	if len(h1) != 1 || len(h2) != 1 || h1[0].RawHash != h2[0].RawHash {
		t.Fatalf("hash must be key-order stable: %v vs %v", h1, h2)
	}
}

// parseJSLuiceURLs: relative URLs resolve against the source
// origin; absolute out-of-scope URLs are dropped; a filename
// with no staged mapping is dropped.
func TestParseJSLuiceURLs(t *testing.T) {
	fileOf := map[string]string{"/tmp/abc.js": "https://kuashal.tech/static/app.js"}
	in := "{\"url\":\"/api/users?id=EXPR\",\"filename\":\"/tmp/abc.js\"}\n" +
		"{\"url\":\"https://kuashal.tech/api/other\",\"filename\":\"/tmp/abc.js\"}\n" +
		"{\"url\":\"https://evil.example.com/x\",\"filename\":\"/tmp/abc.js\"}\n" +
		"{\"url\":\"/api/nope\",\"filename\":\"/tmp/unknown.js\"}\n"
	got := parseJSLuiceURLs([]byte(in), fileOf, &core.Scope{Target: "kuashal.tech"})
	want := []string{
		"https://kuashal.tech/api/other", // EXPR placeholder URLs dropped (phase374)
	}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

// parseJSLeak: Url/Pattern/Match triples; a Match without a
// preceding Url is dropped; the value is hashed, never kept.
func TestParseJSLeak(t *testing.T) {
	secret := randomSecretValue(20)
	in := "[+] Match: orphan\n" +
		"[+] Url: http://127.0.0.1:3000/app.js\n" +
		"[+] Pattern: AKIA[0-9A-Z]{16}\n" +
		"[+] Match: " + secret + "\n"
	hits := parseJSLeak([]byte(in))
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %v", hits)
	}
	if hits[0].Rule != "AKIA[0-9A-Z]{16}" || hits[0].File != "http://127.0.0.1:3000/app.js" {
		t.Fatalf("bad hit: %+v", hits[0])
	}
	sum := sha256.Sum256([]byte(secret))
	if hits[0].RawHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash mismatch: got %s", hits[0].RawHash)
	}
}

// parseJSubfinderSecrets: README-shaped lines, rule names with
// spaces, secret token hashed.
func TestParseJSubfinderSecrets(t *testing.T) {
	token := "AIza" + randomAlnum(32)
	in := "Google Cloud API Key " + token + " found in content of https://example.com/app.js\n" +
		"garbage line\n" +
		"AWS Access Key AKIA" + randomAlnum(16) + " found in content of https://example.com/other.js\n"
	hits := parseJSubfinderSecrets([]byte(in))
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %v", hits)
	}
	if hits[0].Rule != "Google Cloud API Key" || hits[0].File != "https://example.com/app.js" {
		t.Fatalf("bad hit 0: %+v", hits[0])
	}
	sum := sha256.Sum256([]byte(token))
	if hits[0].RawHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash mismatch: got %s", hits[0].RawHash)
	}
	if hits[1].Rule != "AWS Access Key" {
		t.Fatalf("bad hit 1: %+v", hits[1])
	}
}

// parseGitleaks: JSON report array; RuleID + Secret hashed;
// rows without a secret are dropped.
func TestParseGitleaks(t *testing.T) {
	secret := "ghp_" + randomAlnum(36)
	in := fmt.Sprintf(`[{"RuleID":"github-pat","Secret":%q,"File":"config","Commit":"abc"}]`, secret)
	hits := parseGitleaks([]byte(in))
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %v", hits)
	}
	if hits[0].Rule != "github-pat" || hits[0].File != "config" {
		t.Fatalf("bad hit: %+v", hits[0])
	}
	sum := sha256.Sum256([]byte(secret))
	if hits[0].RawHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash mismatch: got %s", hits[0].RawHash)
	}
	if got := parseGitleaks([]byte(`[{"RuleID":"x","Secret":"","File":"f"}]`)); len(got) != 0 {
		t.Fatalf("empty-secret rows must be dropped, got %v", got)
	}
}

// secretCandidates: the raw secret value NEVER appears in any
// candidate field — only its sha256.
func TestSecretCandidatesNeverStoreValue(t *testing.T) {
	secret := randomSecretValue(32)
	hits := []secretHit{
		{Rule: "AWSAccessKey", File: "https://example.com/app.js", RawHash: hashSecretValue(secret)},
		{Rule: "AWSAccessKey", File: "https://example.com/app.js", RawHash: hashSecretValue(secret)},
	}
	cands := secretCandidates("jsluice", "tools_jsluice", "EV-JSLUICE", hits, nil)
	if len(cands) != 1 {
		t.Fatalf("want 1 deduped candidate, got %d", len(cands))
	}
	cd := cands[0]
	if cd.Module != "tools_jsluice" || cd.Severity != "Low" || cd.Confidence != "Medium" || cd.CWE != "CWE-798" {
		t.Fatalf("bad candidate shape: %+v", cd)
	}
	blob, _ := json.Marshal(cd)
	if strings.Contains(string(blob), secret) {
		t.Fatal("candidate contains the raw secret value")
	}
	if !strings.Contains(cd.Proof, "sha256:"+hashSecretValue(secret)) {
		t.Fatalf("proof must carry the hash, got %q", cd.Proof)
	}
}

// secretProof round-trip: ReconfirmJSSecret parses rule/hash/
// file out of the proof — verify the tokens parse back.
func TestSecretProofTokens(t *testing.T) {
	p := secretProof("jsluice", "Google Cloud API Key", "abc123", "https://example.com/app.js")
	if !strings.Contains(p, "tool:jsluice rule:Google Cloud API Key sha256:abc123 file=https://example.com/app.js") {
		t.Fatalf("proof tokens malformed: %q", p)
	}
}

// resolveJSLeakPatterns: env var wins; missing everywhere is "".
func TestResolveJSLeakPatterns(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SHIKARI_JSLEAK_PATTERNS", "")
	if got := resolveJSLeakPatterns(); got != "" {
		t.Fatalf("want no patterns file, got %q", got)
	}
	p := filepath.Join(t.TempDir(), "patterns.txt")
	if err := os.WriteFile(p, []byte("AKIA[0-9A-Z]{16}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_JSLEAK_PATTERNS", p)
	if got := resolveJSLeakPatterns(); got != p {
		t.Fatalf("want env patterns file %q, got %q", p, got)
	}
}

// The missing-binary contract: skip with a reason, no
// candidates, no error, nothing faked.
func TestRunJSLuiceMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	cands, skip, err := RunJSLuice(c, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"}, t.TempDir(), nil)
	if err != nil || skip == "" || len(cands) != 0 {
		t.Fatalf("want a skip, got cands=%v skip=%q err=%v", cands, skip, err)
	}
	if !strings.Contains(skip, "jsluice not installed") {
		t.Fatalf("want a not-installed skip, got %q", skip)
	}
}

func TestRunJSLeakMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	cands, skip, err := RunJSLeak(c, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"}, t.TempDir(), nil)
	if err != nil || skip == "" || len(cands) != 0 {
		t.Fatalf("want a skip, got cands=%v skip=%q err=%v", cands, skip, err)
	}
}

func TestRunJSubfinderMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	cands, skip, err := RunJSubfinder(discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"}, t.TempDir(), nil)
	if err != nil || skip == "" || len(cands) != 0 {
		t.Fatalf("want a skip, got cands=%v skip=%q err=%v", cands, skip, err)
	}
}

func TestRunGitleaksMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	cands, skip, err := RunGitleaks(c, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"}, t.TempDir(), nil)
	if err != nil || skip == "" || len(cands) != 0 {
		t.Fatalf("want a skip, got cands=%v skip=%q err=%v", cands, skip, err)
	}
}

// stageSecretJS: only the in-scope JS file is fetched and staged;
// the out-of-scope file is never requested (the server would
// 500 if it were — it counts hits per path).
func TestStageSecretJS(t *testing.T) {
	hits := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		hits["/app.js"]++
		fmt.Fprint(w, `var x = 1;`)
	})
	mux.HandleFunc("/evil.js", func(w http.ResponseWriter, r *http.Request) {
		hits["/evil.js"]++
		fmt.Fprint(w, `var y = 2;`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Kind: "static"},
		{Method: "GET", Path: "/evil.js", URL: "http://localhost/evil.js", Kind: "static"},
	}}
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	tmp, fileOf, fetched, skip := stageSecretJS(c, inv, &core.Scope{Target: "127.0.0.1"}, "test")
	defer os.RemoveAll(tmp)
	if skip != "" {
		t.Fatalf("want no skip, got %q", skip)
	}
	if fetched != 1 || len(fileOf) != 1 {
		t.Fatalf("want 1 staged file, got fetched=%d fileOf=%v", fetched, fileOf)
	}
	if hits["/evil.js"] != 0 {
		t.Fatal("out-of-scope JS file was fetched")
	}
	for p, src := range fileOf {
		if src != srv.URL+"/app.js" {
			t.Fatalf("bad mapping %q -> %q", p, src)
		}
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("staged file missing: %v", err)
		}
	}
}

// gitHEADExposed: 200 + "ref:" body is an exposure; anything
// else is not.
func TestGitHEADExposed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/closed/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	if !gitHEADExposed(c, srv.URL) {
		t.Fatal("want HEAD exposure detected")
	}
	if gitHEADExposed(c, srv.URL+"/closed") {
		t.Fatal("want 404 HEAD to be no exposure")
	}
}

// ReconfirmJSSecret with an unknown tool refuses instead of
// guessing a scan.
func TestReconfirmJSSecretUnknownTool(t *testing.T) {
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	ok, reason := ReconfirmJSSecret(c, "secretz", "https://example.com/app.js", "x", "y")
	if ok || !strings.Contains(reason, "unknown JS secret tool") {
		t.Fatalf("want unknown-tool refusal, got ok=%v reason=%q", ok, reason)
	}
}

// Live tests: skip on the VM (binaries not installed), RUN on
// the laptop. The server's /app.js carries a crypto-random fake
// AWS key + secret (jsluice's built-in AWSAccessKey matcher) and
// an /api/hidden fetch (urls mode). The .git tree exposes HEAD
// + a config carrying a crypto-random fake GitHub PAT (gitleaks
// github-pat rule). Fixtures are crypto-random per the
// trufflehog lesson — patterned values are dropped by the
// scanners and would make these tests lie.
func jsSecretsTestServer(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	awsKey := "AKIA" + randomAlnum(16)
	awsSecret := randomSecretValue(20) // 40 hex chars, high entropy
	ghToken := "ghp_" + randomAlnum(36)
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "var config = {awsKey: %q, awsSecret: %q};\nfetch(\"/api/hidden\");\n", awsKey, awsSecret)
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "[remote \"origin\"]\n\turl = https://%s@github.com/example/repo.git\n", ghToken)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>hi</body></html>")
	})
	return httptest.NewServer(mux), awsKey, ghToken
}

func jsSecretsInventory(srv *httptest.Server) discovery.Inventory {
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/", Kind: "route"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Kind: "static"},
	}}
}

func TestRunJSLuiceLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("jsluice"); !ok {
		t.Skip("jsluice not installed")
	}
	srv, _, _ := jsSecretsTestServer(t)
	defer srv.Close()
	inv := jsSecretsInventory(srv)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	outDir := t.TempDir()
	cands, skip, err := RunJSLuice(c, inv, &core.Scope{Target: "127.0.0.1"}, outDir, nil)
	if err != nil {
		t.Fatalf("RunJSLuice error: %v", err)
	}
	if skip != "" {
		t.Fatalf("want a real run, got skip %q", skip)
	}
	if len(cands) == 0 {
		t.Fatal("want at least 1 jsluice candidate from the fake AWS key")
	}
	for _, cd := range cands {
		if cd.Module != "tools_jsluice" || cd.Severity != "Low" {
			t.Fatalf("bad candidate: %+v", cd)
		}
		if !strings.Contains(cd.Proof, "sha256:") || !strings.Contains(cd.Proof, "verified=false") {
			t.Fatalf("proof must carry sha256 + verified=false: %q", cd.Proof)
		}
	}
	data, err := os.ReadFile(filepath.Join(outDir, "jsluice.json"))
	if err != nil {
		t.Fatalf("jsluice.json not written: %v", err)
	}
	var sum JSLuiceSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("jsluice.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.SecretsFound == 0 {
		t.Fatalf("want a ran summary with secrets, got %+v", sum)
	}
}

func TestRunJSLeakLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("jsleak"); !ok {
		t.Skip("jsleak not installed")
	}
	srv, awsKey, _ := jsSecretsTestServer(t)
	defer srv.Close()
	// The live patterns file: one regex matching the fixture
	// key. jsleak needs a patterns file to run at all.
	patFile := filepath.Join(t.TempDir(), "patterns.txt")
	if err := os.WriteFile(patFile, []byte("AKIA[0-9A-Z]{16}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_JSLEAK_PATTERNS", patFile)
	// Batch01 DROP-AUTO: default run must skip; this live test
	// exercises the manual opt-in path only.
	if _, skip0, _ := RunJSLeak(core.NewClient(&core.Scope{Target: "127.0.0.1"}), jsSecretsInventory(srv), &core.Scope{Target: "127.0.0.1"}, t.TempDir(), nil); skip0 == "" {
		t.Fatal("jsleak default run must DROP-AUTO skip")
	}
	t.Setenv("SHIKARI_ALLOW_SUPERSEDED", "1")
	inv := jsSecretsInventory(srv)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	outDir := t.TempDir()
	cands, skip, err := RunJSLeak(c, inv, &core.Scope{Target: "127.0.0.1"}, outDir, nil)
	if err != nil {
		t.Fatalf("RunJSLeak error: %v", err)
	}
	if skip != "" {
		t.Fatalf("want a real run, got skip %q", skip)
	}
	if len(cands) == 0 {
		t.Fatal("want at least 1 jsleak candidate from the fake AWS key")
	}
	for _, cd := range cands {
		if strings.Contains(cd.Proof, awsKey) {
			t.Fatal("candidate proof contains the raw secret value")
		}
	}
}

func TestRunJSubfinderLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("jsubfinder"); !ok {
		t.Skip("jsubfinder not installed")
	}
	srv, _, _ := jsSecretsTestServer(t)
	defer srv.Close()
	inv := jsSecretsInventory(srv)
	outDir := t.TempDir()
	cands, skip, err := RunJSubfinder(inv, &core.Scope{Target: "127.0.0.1"}, outDir, nil)
	if err != nil {
		t.Fatalf("RunJSubfinder error: %v", err)
	}
	if skip != "" {
		t.Fatalf("want a real run, got skip %q", skip)
	}
	// Secrets need ~/.jsf_signatures.yaml; subdomains do not.
	// The run must succeed either way — candidates are 0 when
	// signatures are absent, never an error.
	_ = cands
	data, err := os.ReadFile(filepath.Join(outDir, "jsubfinder.json"))
	if err != nil {
		t.Fatalf("jsubfinder.json not written: %v", err)
	}
	var sum JSubfinderSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("jsubfinder.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsScanned == 0 {
		t.Fatalf("want a ran summary with scanned URLs, got %+v", sum)
	}
}

func TestRunGitleaksLiveLocalhost(t *testing.T) {
	path, _, ok := tools.Resolve("gitleaks")
	if !ok {
		t.Skip("gitleaks not installed")
	}
	if why := tools.CapabilityError("gitleaks", path); why != "" {
		t.Skip("gitleaks binary incapable (named env skip lane-suitefix-C): " + why)
	}
	srv, _, ghToken := jsSecretsTestServer(t)
	defer srv.Close()
	inv := jsSecretsInventory(srv)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	outDir := t.TempDir()
	cands, skip, err := RunGitleaks(c, inv, &core.Scope{Target: "127.0.0.1"}, outDir, nil)
	if err != nil {
		t.Fatalf("RunGitleaks error: %v", err)
	}
	if skip != "" {
		t.Fatalf("want a real run, got skip %q", skip)
	}
	if len(cands) == 0 {
		t.Fatal("want at least 1 gitleaks candidate from the fake GitHub PAT in .git/config")
	}
	for _, cd := range cands {
		if strings.Contains(cd.Proof, ghToken) {
			t.Fatal("candidate proof contains the raw secret value")
		}
	}
	data, err := os.ReadFile(filepath.Join(outDir, "gitleaks.json"))
	if err != nil {
		t.Fatalf("gitleaks.json not written: %v", err)
	}
	var sum GitleaksSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("gitleaks.json is not valid JSON: %v", err)
	}
	if !sum.Ran || len(sum.ExposedRoots) != 1 || sum.SecretsFound == 0 {
		t.Fatalf("want a ran summary with 1 exposed root + secrets, got %+v", sum)
	}
}
