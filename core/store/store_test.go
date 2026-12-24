package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func tempStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shikari.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func sampleCandidate(id, module, severity string) core.Candidate {
	return core.Candidate{
		ID: id, Module: module, Title: "sample " + id,
		URL: "https://example.test/api/item/1", Severity: severity,
		Confidence: "High", OWASP: "OWASP:2025 A01", CWE: "CWE-639",
		Proof: "re-probe returned 200 for another account",
	}
}

func TestOpenRecordQueryCounts(t *testing.T) {
	s, _ := tempStore(t)

	if err := s.RecordTarget("example.test", "cli"); err != nil {
		t.Fatalf("RecordTarget: %v", err)
	}
	eps := []discovery.Endpoint{
		{Method: "GET", Path: "/api/item/1", URL: "https://example.test/api/item/1", Source: "crawl", Protocol: "rest"},
		{Method: "POST", Path: "/api/item", URL: "https://example.test/api/item", Source: "crawl", Protocol: "rest"},
	}
	if err := s.RecordEndpoints("example.test", eps, "cli"); err != nil {
		t.Fatalf("RecordEndpoints: %v", err)
	}
	if err := s.RecordCandidate("example.test", sampleCandidate("C-1", "a01_access", "Medium"), "cli"); err != nil {
		t.Fatalf("RecordCandidate: %v", err)
	}
	if err := s.RecordFinding("example.test", sampleCandidate("F-1", "a01_access", "High"),
		Evidence{Request: "GET /api/item/1", Response: "200 {\"owner\":\"other\"}", Diff: "owner differs"}, "cli"); err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if err := s.RecordRun(Run{Kind: "hunt", Target: "example.test", Status: "done",
		Endpoints: 2, Candidates: 1, Confirmed: 1, Source: "cli"}); err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	if err := s.RecordAIDraft(AIDraft{Target: "example.test", Model: "rule-engine",
		Content: "# draft\nadvisory only", Source: "cli"}); err != nil {
		t.Fatalf("RecordAIDraft: %v", err)
	}

	c, err := s.Counts()
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if c.Targets != 1 || c.Endpoints != 2 || c.Candidates != 1 || c.Findings != 1 ||
		c.Evidence != 1 || c.Runs != 1 || c.AIDrafts != 1 {
		t.Fatalf("counts mismatch: %+v", c)
	}

	got, err := s.EndpointsByTarget("example.test")
	if err != nil || len(got) != 2 {
		t.Fatalf("EndpointsByTarget: %v, n=%d", err, len(got))
	}
	cands, err := s.CandidatesByTarget("example.test")
	if err != nil || len(cands) != 1 || cands[0].ID != "C-1" {
		t.Fatalf("CandidatesByTarget: %v, %+v", err, cands)
	}
	high, err := s.FindingsBySeverity("High")
	if err != nil || len(high) != 1 || high[0].ID != "F-1" {
		t.Fatalf("FindingsBySeverity(High): %v, %+v", err, high)
	}
	med, err := s.FindingsBySeverity("Medium")
	if err != nil || len(med) != 0 {
		t.Fatalf("FindingsBySeverity(Medium) should be empty: %v, %+v", err, med)
	}
	byTarget, err := s.FindingsByTarget("example.test")
	if err != nil || len(byTarget) != 1 {
		t.Fatalf("FindingsByTarget: %v, n=%d", err, len(byTarget))
	}
	none, err := s.FindingsByTarget("nope.test")
	if err != nil || len(none) != 0 {
		t.Fatalf("FindingsByTarget(unknown) should be empty: %v, %+v", err, none)
	}
	ev, err := s.EvidenceFor("F-1")
	if err != nil || ev.Request != "GET /api/item/1" || ev.Diff != "owner differs" {
		t.Fatalf("EvidenceFor: %v, %+v", err, ev)
	}
	runs, err := s.Runs("example.test", 10)
	if err != nil || len(runs) != 1 || runs[0].Kind != "hunt" || runs[0].Confirmed != 1 {
		t.Fatalf("Runs: %v, %+v", err, runs)
	}
	drafts, err := s.AIDraftsByTarget("example.test")
	if err != nil || len(drafts) != 1 || drafts[0].Model != "rule-engine" {
		t.Fatalf("AIDraftsByTarget: %v, %+v", err, drafts)
	}

	// Reopen: everything persists.
	path := s.Path()
	_ = s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	c2, err := s2.Counts()
	if err != nil || c2 != c {
		t.Fatalf("counts after reopen: %v, %+v (want %+v)", err, c2, c)
	}
}

func TestConcurrentWrites(t *testing.T) {
	s, _ := tempStore(t)
	const goroutines = 8
	const perGoroutine = 25
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*perGoroutine*2)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				id := fmt.Sprintf("CC-%d-%d", g, i)
				if err := s.RecordCandidate("example.test", sampleCandidate(id, "a01_access", "Low"), "cli"); err != nil {
					errs <- err
				}
				fid := fmt.Sprintf("CF-%d-%d", g, i)
				if err := s.RecordFinding("example.test", sampleCandidate(fid, "a05_config", "Low"),
					Evidence{Request: "GET /"}, "tui"); err != nil {
					errs <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write error: %v", err)
	}
	c, err := s.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if c.Candidates != goroutines*perGoroutine || c.Findings != goroutines*perGoroutine {
		t.Fatalf("counts after concurrent writes: %+v", c)
	}
}

// TestCrashSafetyChild is the child half of TestCrashSafety: it writes
// rows and then kills itself with SIGKILL without calling Close, the
// way a real crash (power loss, kill -9) would. It only runs when the
// parent test sets SHIKARI_STORE_CRASH_CHILD.
func TestCrashSafetyChild(t *testing.T) {
	if os.Getenv("SHIKARI_STORE_CRASH_CHILD") == "" {
		t.Skip("crash child: run via TestCrashSafety")
	}
	path := os.Getenv("SHIKARI_STORE_CRASH_DB")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("child Open: %v", err)
	}
	if err := s.RecordFinding("crash.test", sampleCandidate("CRASH-1", "a01_access", "High"),
		Evidence{Request: "GET /api/item/1", Response: "200"}, "cli"); err != nil {
		t.Fatalf("child RecordFinding: %v", err)
	}
	if err := s.RecordRun(Run{Kind: "validate", Target: "crash.test", Status: "done", Confirmed: 1, Source: "cli"}); err != nil {
		t.Fatalf("child RecordRun: %v", err)
	}
	// Deliberately no Close: die mid-flight like a kill -9.
	killSelf()
	t.Fatal("unreachable: SIGKILL should have killed this process")
}

func TestCrashSafety(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shikari.db")
	cmd := exec.Command(os.Args[0], "-test.run", "TestCrashSafetyChild", "-test.v")
	cmd.Env = append(os.Environ(),
		"SHIKARI_STORE_CRASH_CHILD=1",
		"SHIKARI_STORE_CRASH_DB="+path)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("child should have died by SIGKILL, output:\n%s", out)
	}
	// Unix: the child dies by SIGKILL ("signal: killed").
	// Windows: no POSIX signals — the child exits 137 by
	// convention (see kill_self_windows_test.go). (plan/81)
	if runtime.GOOS == "windows" {
		if !strings.Contains(err.Error(), "exit status 137") {
			t.Fatalf("child died the wrong way: %v\n%s", err, out)
		}
	} else if !strings.Contains(err.Error(), "signal: killed") {
		t.Fatalf("child died the wrong way: %v\n%s", err, out)
	}
	// Reopen after the kill: committed rows must be there.
	s, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after kill: %v", err)
	}
	defer s.Close()
	c, err := s.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if c.Findings != 1 || c.Runs != 1 || c.Evidence != 1 {
		t.Fatalf("data lost after kill: %+v", c)
	}
	found, err := s.FindingsByTarget("crash.test")
	if err != nil || len(found) != 1 || found[0].ID != "CRASH-1" {
		t.Fatalf("finding lost after kill: %v, %+v", err, found)
	}
}

func writeFixture(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{
		"inventory.json": `{"target":"fixture.test","generated":"2026-11-22T10:00:00Z","endpoints":[
			{"subdomain":"fixture.test","method":"GET","path":"/","url":"https://fixture.test/","params":null,"auth_required":false,"source":"crawl-homepage","first_seen":"phase0","protocol":"rest"},
			{"subdomain":"fixture.test","method":"GET","path":"/api/item/1","url":"https://fixture.test/api/item/1","params":["id"],"auth_required":true,"source":"crawl-link","first_seen":"phase0","protocol":"rest"}]}`,
		"candidates.json": `[{"id":"EV-H04-001","module":"h04_nexthunt","title":"Next.js app detected","url":"https://fixture.test/","severity":"Info","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-200","proof":"Next.js markers present"},
			{"id":"EV-A01-001","module":"a01_access","title":"Cross-account replay","url":"https://fixture.test/api/item/1","severity":"High","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"other account data returned"}]`,
		"findings.json": `[{"id":"EV-A01-001","module":"a01_access","title":"Cross-account replay","url":"https://fixture.test/api/item/1","severity":"High","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"confirmed on re-probe"}]`,
		"auto-summary.json": `{"started":"2026-11-22T10:00:00Z","finished":"2026-11-22T10:05:00Z","targets_file":"targets.txt","out_dir":"/tmp/auto-out","targets":[
			{"target":"fixture.test","slug":"fixture-test","status":"done","endpoints":2,"candidates":2,"confirmed":1,"rejected":0,"duration_ms":300000,"ai":"rule-engine","started":"2026-11-22T10:00:00Z","finished":"2026-11-22T10:05:00Z"}]}`,
	}
	hashes := map[string]string{}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		hashes[name] = hex.EncodeToString(sum[:])
	}
	return hashes
}

func TestImportFixture(t *testing.T) {
	dir := t.TempDir()
	hashes := writeFixture(t, dir)
	s, _ := tempStore(t)

	res, err := s.Import(dir, "cli")
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Targets != 1 || res.Endpoints != 2 || res.Candidates != 2 || res.Findings != 1 || res.Runs != 1 {
		t.Fatalf("import counts: %+v", res)
	}
	if len(res.Missing) != 0 {
		t.Fatalf("unexpected missing files: %v", res.Missing)
	}
	// Source JSON files must be byte-identical after import.
	for name, want := range hashes {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			t.Fatalf("import modified %s", name)
		}
	}
	c, err := s.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if c.Targets != 1 || c.Endpoints != 2 || c.Candidates != 2 || c.Findings != 1 || c.Runs != 1 {
		t.Fatalf("store counts after import: %+v", c)
	}
	high, err := s.FindingsBySeverity("High")
	if err != nil || len(high) != 1 || high[0].ID != "EV-A01-001" {
		t.Fatalf("FindingsBySeverity after import: %v, %+v", err, high)
	}
	runs, err := s.Runs("fixture.test", 10)
	if err != nil || len(runs) != 1 || runs[0].Kind != "auto" || runs[0].Confirmed != 1 {
		t.Fatalf("Runs after import: %v, %+v", err, runs)
	}
	// Idempotent: a second import changes nothing.
	res2, err := s.Import(dir, "cli")
	if err != nil {
		t.Fatalf("second Import: %v", err)
	}
	_ = res2
	c2, err := s.Counts()
	if err != nil || c2 != c {
		t.Fatalf("second import changed counts: %+v (was %+v)", c2, c)
	}
}

func TestImportMissingFiles(t *testing.T) {
	dir := t.TempDir() // empty dir: nothing to import, no error
	s, _ := tempStore(t)
	res, err := s.Import(dir, "cli")
	if err != nil {
		t.Fatalf("Import of empty dir: %v", err)
	}
	if len(res.Missing) != 4 {
		t.Fatalf("expected 4 missing files, got %v", res.Missing)
	}
	c, err := s.Counts()
	if err != nil || c.Targets != 0 || c.Findings != 0 {
		t.Fatalf("empty import should store nothing: %v, %+v", err, c)
	}
}

func TestRedaction(t *testing.T) {
	s, _ := tempStore(t)
	secretBearer := "Bearer sk-live-9f8e7d6c5b4a39281706"
	secretKey := "x-api-key: ak_live_1234567890abcdef"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	ev := Evidence{
		Request:  "GET /api/item/1 HTTP/1.1\nHost: example.test\nAuthorization: " + secretBearer + "\n" + secretKey + "\nCookie: session=abc123def456\n",
		Response: "200 OK\n{\"token\": \"tok_secret_9988776655\", \"password\": \"hunter2-hunter2\"}\n",
		Diff:     "jwt was " + jwt,
	}
	c := sampleCandidate("RED-1", "a01_access", "High")
	c.Proof = "replayed with Authorization: " + secretBearer
	if err := s.RecordFinding("example.test", c, ev, "cli"); err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	got, err := s.EvidenceFor("RED-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sk-live-9f8e7d6c5b4a39281706", "ak_live_1234567890abcdef",
		"abc123def456", "tok_secret_9988776655", "hunter2-hunter2", jwt, "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"} {
		if strings.Contains(got.Request, secret) || strings.Contains(got.Response, secret) || strings.Contains(got.Diff, secret) {
			t.Fatalf("secret value %q survived redaction in stored evidence: %+v", secret, got)
		}
	}
	if !strings.Contains(got.Request, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in stored request: %q", got.Request)
	}
	found, err := s.FindingsByTarget("example.test")
	if err != nil || len(found) != 1 {
		t.Fatalf("FindingsByTarget: %v", err)
	}
	if strings.Contains(found[0].Proof, "sk-live-9f8e7d6c5b4a39281706") {
		t.Fatalf("bearer token survived in stored proof: %q", found[0].Proof)
	}

	// RedactText unit checks: header lines of every scheme, named fields.
	cases := []struct{ in, mustNotContain string }{
		{"Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"X-Api-Key: abcdefgh12345678", "abcdefgh12345678"},
		{"{\"access_token\": \"tok-abc-1234567890\"}", "tok-abc-1234567890"},
		{"password=hunter2-hunter2", "hunter2-hunter2"},
		{"session_id=deadbeef01234567", "deadbeef01234567"},
	}
	for _, tc := range cases {
		if got := RedactText(tc.in); strings.Contains(got, tc.mustNotContain) {
			t.Fatalf("RedactText(%q) = %q, still contains secret", tc.in, got)
		}
	}
	// Benign text passes through untouched.
	if got := RedactText("GET /api/item/1 -> 200, owner differs"); got != "GET /api/item/1 -> 200, owner differs" {
		t.Fatalf("RedactText mangled benign text: %q", got)
	}
}

func TestStatusOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shikari.db")

	st, err := StatusFile(path)
	if err != nil {
		t.Fatalf("StatusFile(missing): %v", err)
	}
	if st.Exists {
		t.Fatal("StatusFile should report Exists=false before creation")
	}
	if !strings.Contains(FormatStatus(st), "not initialized") {
		t.Fatalf("missing-store status should say not initialized:\n%s", FormatStatus(st))
	}
	if !strings.Contains(FormatStatus(st), "sqlite") {
		t.Fatalf("status should name the sqlite backend:\n%s", FormatStatus(st))
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordFinding("example.test", sampleCandidate("S-1", "a01_access", "Medium"),
		Evidence{}, "web"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRun(Run{Kind: "auto", Target: "example.test", Status: "done", Source: "auto"}); err != nil {
		t.Fatal(err)
	}
	st, err = s.Status()
	if err != nil {
		t.Fatal(err)
	}
	out := FormatStatus(st)
	if !st.Exists || st.Counts.Findings != 1 || st.Counts.Runs != 1 {
		t.Fatalf("status counts wrong: %+v", st)
	}
	for _, want := range []string{"sqlite", "findings=1", "runs=1", "web", "auto"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
	_ = s.Close()

	// StatusFile on an existing store agrees with the live Status.
	st2, err := StatusFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.Exists || st2.Counts.Findings != 1 {
		t.Fatalf("StatusFile(existing): %+v", st2)
	}
}

// TestTargets (plan/73): the dashboard's store fallback needs the
// target list from the store when inventory.json is absent.
func TestTargets(t *testing.T) {
	s, _ := tempStore(t)
	if got, err := s.Targets(); err != nil || len(got) != 0 {
		t.Fatalf("Targets on empty store: %v, %v", got, err)
	}
	for _, h := range []string{"a.test", "b.test"} {
		if err := s.RecordTarget(h, "cli"); err != nil {
			t.Fatalf("RecordTarget %s: %v", h, err)
		}
	}
	got, err := s.Targets()
	if err != nil {
		t.Fatalf("Targets: %v", err)
	}
	// Same-second writes tie on last_seen, so order between the
	// two is not asserted — only that both hosts are listed.
	if len(got) != 2 || got[0] == got[1] ||
		(got[0] != "a.test" && got[0] != "b.test") ||
		(got[1] != "a.test" && got[1] != "b.test") {
		t.Fatalf("want [a.test b.test] in some order, got %v", got)
	}
}
