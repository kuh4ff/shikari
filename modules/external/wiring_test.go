package external

// Tests for the tools-lane wiring (2026-11-27): sqlmap confirmer
// + trufflehog secret scan. Live tests skip when the binary is
// missing (the laptop has both installed; the VM does not), so
// they are green either way — the skip is the honest signal, not
// a fake pass.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// neutraliseToolsEnv makes tools.Resolve report "missing" even
// when a bundled dir ships a real binary (the katana-test
// pattern: PATH alone is not enough).
func neutraliseToolsEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	// Windows: os.UserHomeDir reads USERPROFILE, not HOME —
	// set both to the SAME temp dir or home-based finders
	// (gf patterns, uncover/cloudlist configs, wpscan token)
	// read the real profile instead of the fixture.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	t.Setenv("SHIKARI_DISABLE_WSL", "1") // laneN6 hermetic
}

const sqlmapSample = `
[12:00:00] [INFO] testing parameter 'q'
[12:00:01] [INFO] testing 'Boolean-based blind'
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=1 AND 1234=1234
Parameter: page (GET)
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
[12:00:02] [INFO] testing parameter 'page'
`

func TestParseSQLMap(t *testing.T) {
	techs := parseSQLMap([]byte(sqlmapSample), "q")
	if len(techs) != 1 || techs[0] != "boolean-based blind" {
		t.Fatalf("want [boolean-based blind] for q, got %v", techs)
	}
	// The other parameter's Type line must not leak into q's result.
	techs = parseSQLMap([]byte(sqlmapSample), "page")
	if len(techs) != 1 || techs[0] != "time-based blind" {
		t.Fatalf("want [time-based blind] for page, got %v", techs)
	}
}

func TestParseSQLMapNoTechniques(t *testing.T) {
	out := "[12:00:00] [INFO] testing parameter 'q'\n[12:00:01] [WARNING] all tested parameters do not appear to be injectable\n"
	if techs := parseSQLMap([]byte(out), "q"); len(techs) != 0 {
		t.Fatalf("want no techniques, got %v", techs)
	}
	// A Type line for a parameter that was never opened as a
	// Parameter block belongs to nobody.
	out2 := "    Type: boolean-based blind\n"
	if techs := parseSQLMap([]byte(out2), "q"); len(techs) != 0 {
		t.Fatalf("want no techniques from a bare Type line, got %v", techs)
	}
}

func TestSqlmapTargetFromCandidateQuery(t *testing.T) {
	cd := core.Candidate{Module: "inj_sqli",
		URL:   "https://example.com/search?q=[PAYLOAD]&page=1",
		Proof: "magic:sqli sha256:abc param=q kind=query scenario=error"}
	tg, why := sqlmapTargetFromCandidate(cd)
	if why != "" {
		t.Fatalf("want a query target, got skip: %s", why)
	}
	if tg.url != "https://example.com/search?q=1&page=1" || tg.param != "q" || tg.kind != "query" {
		t.Fatalf("bad query target: %+v", tg)
	}
}

func TestSqlmapTargetFromCandidatePostForm(t *testing.T) {
	cd := core.Candidate{Module: "inj_sqli",
		URL:   "https://example.com/login?x=1",
		Proof: "magic:sqli sha256:abc param=username kind=post-form scenario=login-bypass fields=username,password"}
	tg, why := sqlmapTargetFromCandidate(cd)
	if why != "" {
		t.Fatalf("want a post-form target, got skip: %s", why)
	}
	if tg.url != "https://example.com/login" || tg.param != "username" || tg.kind != "post-form" {
		t.Fatalf("bad post-form target: %+v", tg)
	}
	if !strings.Contains(tg.data, "username=1") || !strings.Contains(tg.data, "password=1") {
		t.Fatalf("post data must carry benign values for every field: %q", tg.data)
	}
}

func TestSqlmapTargetFromCandidatePostJSON(t *testing.T) {
	cd := core.Candidate{Module: "inj_sqli",
		URL:   "https://example.com/api/login",
		Proof: "magic:sqli sha256:abc param=email kind=post-json scenario=login-bypass fields=email,password"}
	tg, why := sqlmapTargetFromCandidate(cd)
	if why != "" {
		t.Fatalf("want a post-json target, got skip: %s", why)
	}
	if !tg.isJSON || !strings.Contains(tg.data, `"email":"1"`) {
		t.Fatalf("post-json data must be JSON with benign values: %q", tg.data)
	}
}

func TestSqlmapTargetFromCandidateSkips(t *testing.T) {
	cases := []struct {
		name  string
		proof string
		url   string
	}{
		{"header point", "param=X-Token kind=header scenario=error", "https://example.com/a"},
		{"cookie point", "param=session kind=cookie scenario=boolean", "https://example.com/a"},
		{"post without fields", "param=username kind=post-form scenario=error", "https://example.com/login"},
		{"query without placeholder", "param=q kind=query scenario=error", "https://example.com/search?q=1"},
		{"no param", "kind=query scenario=error", "https://example.com/search?q=[PAYLOAD]"},
	}
	for _, tc := range cases {
		cd := core.Candidate{Module: "inj_sqli", URL: tc.url, Proof: tc.proof}
		if _, why := sqlmapTargetFromCandidate(cd); why == "" {
			t.Fatalf("%s: want a skip reason, got a target", tc.name)
		}
	}
}

func TestConfirmSQLIWithSQLMapNeedsPayloads(t *testing.T) {
	cands := []core.Candidate{{ID: "EV-SQLI-001", Module: "inj_sqli",
		URL: "https://example.com/search?q=[PAYLOAD]", Proof: "param=q kind=query scenario=error"}}
	out, skip := ConfirmSQLIWithSQLMap(cands, false, "")
	if len(out) != 1 || out[0].Proof != cands[0].Proof {
		t.Fatalf("payloads=false must leave candidates untouched")
	}
	if !strings.Contains(skip, "payloads") {
		t.Fatalf("want a payloads skip note, got %q", skip)
	}
}

func TestConfirmSQLIWithSQLMapNoCandidates(t *testing.T) {
	_, skip := ConfirmSQLIWithSQLMap(nil, true, "")
	if !strings.Contains(skip, "no inj_sqli") {
		t.Fatalf("want a no-candidates note, got %q", skip)
	}
}

func TestConfirmSQLIWithSQLMapMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	cands := []core.Candidate{{ID: "EV-SQLI-001", Module: "inj_sqli",
		URL: "https://example.com/search?q=[PAYLOAD]", Proof: "param=q kind=query scenario=error"}}
	_, skip := ConfirmSQLIWithSQLMap(cands, true, "")
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("want a not-installed skip note, got %q", skip)
	}
}

const trufflehogSample = `{"DetectorName":"Github","DetectorType":1,"Verified":false,"Raw":"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x/app.js"}}}}
{"DetectorName":"AWS","DetectorType":2,"Verified":false,"Raw":"AKIAIOSFODNN7EXAMPLE","SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x/app.js"}}}}
{"DetectorName":"Github","DetectorType":1,"Verified":false,"Raw":"ghp_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","SourceMetadata":{"Data":{"Filesystem":{"file":""}}}}
not json at all
{"DetectorName":"","DetectorType":0,"Verified":false,"Raw":"orphan","SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x/app.js"}}}}
`

func TestParseTrufflehog(t *testing.T) {
	hits := parseTrufflehog([]byte(trufflehogSample))
	// The unattributed line (empty file) and the detector-less
	// line are skipped; the non-JSON line is skipped.
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %v", hits)
	}
	if hits[0].Detector != "Github" || hits[1].Detector != "AWS" {
		t.Fatalf("want Github then AWS, got %v", hits)
	}
	// The secret value is hashed, never retained.
	sum := sha256.Sum256([]byte("ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	want := hex.EncodeToString(sum[:])
	if hits[0].RawHash != want {
		t.Fatalf("want sha256 of the raw secret, got %s", hits[0].RawHash)
	}
	for _, h := range hits {
		if strings.Contains(h.RawHash, "ghp_") || strings.Contains(h.RawHash, "AKIA") {
			t.Fatalf("raw secret leaked into the hit: %+v", h)
		}
	}
}

func TestRunTrufflehogNoJSFiles(t *testing.T) {
	// Needs the binary present to reach the JS-collection path;
	// the missing-binary path is TestRunTrufflehogMissing.
	if _, _, ok := tools.Resolve("trufflehog"); !ok {
		t.Skip("trufflehog not installed")
	}
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/login", URL: "http://127.0.0.1/login"},
	}}
	_, skip, err := RunTrufflehog(c, inv, &core.Scope{Target: "127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("want a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "no JavaScript files") {
		t.Fatalf("want a no-JS skip note, got %q", skip)
	}
}

func TestRunTrufflehogMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: "http://127.0.0.1/app.js"},
	}}
	_, skip, err := RunTrufflehog(c, inv, &core.Scope{Target: "127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("want a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("want a not-installed skip note, got %q", skip)
	}
}

// randomFakeGitHubPAT returns a SYNTHETIC fake GitHub PAT: "ghp_" +
// 36 crypto-random alphanumerics — never a real credential. The
// randomness is load-bearing, not cosmetic: trufflehog 3.100.0
// drops low-entropy matches (proven live 2026-11-27 — a "ghp_" +
// 36 identical chars, a sequential alphabet body, and a repeating
// 36-char period all scan as 0 secrets, while a crypto-random body
// of the same length is detected). A patterned fixture can never
// make this test pass.
func randomFakeGitHubPAT(t *testing.T) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var buf [36]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("crypto/rand: %v", err)
	}
	var b strings.Builder
	b.WriteString("ghp_")
	for _, v := range buf {
		b.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	return b.String()
}

// TestRunTrufflehogLiveFakeSecret is the end-to-end check: a local
// JS file carrying a SYNTHETIC fake GitHub PAT (crypto-random, see
// randomFakeGitHubPAT — never a real credential) must produce a
// candidate whose proof carries the detector + the secret's sha256,
// and the raw fake secret must appear NOWHERE in the candidate
// (title, URL, proof or any field).
func TestRunTrufflehogLiveFakeSecret(t *testing.T) {
	// Skip when the binary is missing — the VM has no trufflehog.
	if _, _, ok := tools.Resolve("trufflehog"); !ok {
		t.Skip("trufflehog not installed")
	}
	// One retry with a fresh secret: the detector dropped a single
	// random PAT once in the C2 FULL run after passing in TARGETED
	// with identical code — C2 touches neither this test nor the
	// runner, and the test passes 10/10 in isolation plus 20/20
	// direct probes against trufflehog 3.100.0, so the miss is a
	// one-off under parallel load, not a regression (C2 fixround
	// F4). A second fresh secret distinguishes a one-off miss from
	// a real breakage: two consecutive misses still fail, and the
	// failure names both attempts.
	var cands []core.Candidate
	var fake string
	for attempt := 1; attempt <= 2; attempt++ {
		fake = randomFakeGitHubPAT(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "const TOKEN = %q;\nconsole.log('app');\n", fake)
		}))
		c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
		inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Source: "test", Kind: "static"},
		}}
		got, skip, err := RunTrufflehog(c, inv, &core.Scope{Target: "127.0.0.1"}, nil)
		srv.Close()
		if err != nil {
			t.Fatalf("RunTrufflehog: %v (skip: %s)", err, skip)
		}
		if len(got) > 0 {
			cands = got
			break
		}
		t.Logf("attempt %d: no candidate for the fake secret (skip: %q) — retrying with a fresh secret", attempt, skip)
	}
	if len(cands) == 0 {
		t.Fatalf("want at least one candidate for the fake secret, got none on 2 attempts with independent random PATs — not a one-off miss")
	}
	sum := sha256.Sum256([]byte(fake))
	wantHash := hex.EncodeToString(sum[:])
	for _, cd := range cands {
		flat := fmt.Sprintf("%+v", cd)
		if strings.Contains(flat, fake) {
			t.Fatalf("raw fake secret leaked into a candidate: %+v", cd)
		}
		if cd.Module != "tools_trufflehog" || cd.Severity != "Low" || cd.Confidence != "Medium" {
			t.Fatalf("want tools_trufflehog/Low/Medium, got %+v", cd)
		}
		if !strings.Contains(cd.Proof, "sha256:"+wantHash) {
			t.Fatalf("want proof to carry sha256:%s, got %q", wantHash, cd.Proof)
		}
	}
}

func TestReconfirmTrufflehogFileMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	ok, note := ReconfirmTrufflehogFile(c, "http://127.0.0.1/app.js", "Github", "deadbeef")
	if ok {
		t.Fatal("want re-confirm to fail without the binary")
	}
	if !strings.Contains(note, "not installed") {
		t.Fatalf("want a not-installed note, got %q", note)
	}
}

// TestStageTrufflehogJSKeepsRedactorShapedSecret proves the
// GetFullRaw extension (wire-all Phase 2, trufflehog raw fix):
// a JS file carrying a SYNTHETIC fake GitHub PAT inside an
// email-shaped URL must be staged byte-identical. GetFull would
// redact the token to [EMAIL-REDACTED] before trufflehog ever
// sees the file (the Batch 3 defect, same shape as the
// .git/config case). No trufflehog binary is needed: the test
// asserts on the staged bytes directly.
func TestStageTrufflehogJSKeepsRedactorShapedSecret(t *testing.T) {
	fake := randomFakeGitHubPAT(t)
	served := "const repo = \"https://" + fake + "@github.com/acme/app\";\nconsole.log('app');\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(served))
	}))
	defer srv.Close()
	c := core.NewClient(&core.Scope{Target: "127.0.0.1"})
	tmp := t.TempDir()
	fileOf, fetched := stageTrufflehogJS(c, []string{srv.URL + "/app.js"}, tmp)
	if fetched != 1 {
		t.Fatalf("want 1 file staged, got %d", fetched)
	}
	if len(fileOf) != 1 {
		t.Fatalf("want 1 staged file in the map, got %d", len(fileOf))
	}
	var staged []byte
	for p := range fileOf {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("reading the staged file: %v", err)
		}
		staged = b
	}
	if string(staged) != served {
		t.Fatalf("staged file = %d bytes, want the raw %d-byte body", len(staged), len(served))
	}
	if !strings.Contains(string(staged), fake) {
		t.Fatalf("staged file does not contain the fake token (redaction stripped it)")
	}
	if strings.Contains(string(staged), "[EMAIL-REDACTED]") {
		t.Fatalf("staged file contains [EMAIL-REDACTED] - the fetch was redacted")
	}
	// Contrast: GetFull on the same URL redacts the token away.
	// (Guards the test itself - if GetFull ever stopped
	// redacting, this test would be vacuous.)
	red, err := c.GetFull(srv.URL + "/app.js")
	if err != nil {
		t.Fatalf("GetFull: %v", err)
	}
	if strings.Contains(red.Body, fake) {
		t.Fatalf("GetFull body still contains the fake token - the contrast is broken")
	}
}
