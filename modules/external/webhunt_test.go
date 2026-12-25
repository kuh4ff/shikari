// Batch 5 web-hunter tests (wire-all Phase 2).
//
// Live tests skip when the binary is missing (VM) and run on the
// laptop. Fake-binary tests run everywhere the resolver can see
// the fake: native tools (afrog, airixss, gxss, ghauri, nosqli,
// wpprobe, kr, x8, bxss, sqlmap) on both platforms; Linux-only
// tools (joomscan, xsser, zaproxy) on Linux only — on Windows
// they resolve through WSL, so the fake-binary tests skip there
// and the live tests cover the laptop path.
//
// Helpers here are Batch 5-local (b5* prefix) so they cannot
// collide with the tree's existing test helpers (testScope,
// neutraliseToolsEnv, skipIfWSLResolves, hostScope, fakeToolsDir,
// plantFakeScript, b9Capture).
package external

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// b5PlantFake writes a fake binary for name into dir: a shell
// script (exec bit) + a .bat (CRLF, Batch 3 convention). The fake
// appends "argv: ..." and its stdin to $B5_CAPTURE, serves
// $B5_CANNED to stdout, and copies $B5_CANNED to any -json / -o /
// -quickout file argument. It also records
// WPPROBE_NO_UPDATE_CHECK so the wpprobe env handoff is observable.
// The .bat uses `set VAR` (not `echo ...=%VAR%>> ...`): a bare
// %VAR% immediately followed by >> expands to EMPTY under cmd.exe,
// so the echo form can never observe the env — `set VAR` lists
// "VAR=value" and proves the handoff. (Fixround 2026-11-28: the
// runner always set the env via runReconEnv; the fake mis-observed
// it. When the var is unset, `set VAR` prints "Environment
// variable VAR not defined", which does not contain "=1", so the
// negative case still fails the test, as it must.)
func b5PlantFake(t *testing.T, dir, name string) {
	t.Helper()
	sh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$B5_CAPTURE\"\n" +
		"echo \"WPPROBE_NO_UPDATE_CHECK=$WPPROBE_NO_UPDATE_CHECK\" >> \"$B5_CAPTURE\"\n" +
		"cat >> \"$B5_CAPTURE\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-json\" ] || [ \"$prev\" = \"-o\" ] || [ \"$prev\" = \"-quickout\" ]; then cp \"$B5_CANNED\" \"$a\" 2>/dev/null; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"cat \"$B5_CANNED\"\n"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(sh), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
	bat := "@echo off\r\n" +
		"echo argv: %* >> \"%B5_CAPTURE%\"\r\n" +
		"set WPPROBE_NO_UPDATE_CHECK >> \"%B5_CAPTURE%\"\r\n" +
		"set \"prev=\"\r\n" +
		":argloop\r\n" +
		"if \"%~1\"==\"\" goto argdone\r\n" +
		"if \"%prev%\"==\"-json\" copy /y \"%B5_CANNED%\" \"%~1\" >nul\r\n" +
		"if \"%prev%\"==\"-o\" copy /y \"%B5_CANNED%\" \"%~1\" >nul\r\n" +
		"if \"%prev%\"==\"-quickout\" copy /y \"%B5_CANNED%\" \"%~1\" >nul\r\n" +
		"set \"prev=%~1\"\r\n" +
		"shift\r\n" +
		"goto argloop\r\n" +
		":argdone\r\n" +
		"type \"%B5_CANNED%\"\r\n" +
		"exit /b 0\r\n"
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake %s.bat: %v", name, err)
	}
}

// b5FakeToolsDir plants fakes for names, serves canned as their
// output, and points the resolver at the fake dir. Returns the
// capture file path (argv + stdin per run).
func b5FakeToolsDir(t *testing.T, canned string, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		b5PlantFake(t, dir, name)
	}
	capDir := t.TempDir()
	capturePath := filepath.Join(capDir, "capture.txt")
	cannedPath := filepath.Join(capDir, "canned.txt")
	if err := os.WriteFile(cannedPath, []byte(canned), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(capturePath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B5_CAPTURE", capturePath)
	t.Setenv("B5_CANNED", cannedPath)
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	return capturePath
}

// b5ReadCapture reads the fake-binary capture file.
func b5ReadCapture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("capture file %s not written — fake binary did not run: %v", path, err)
	}
	return string(data)
}

// b5Inv builds an inventory from URLs. Query keys become Params;
// Kind is "api" (non-static) so the runners consider the rows.
func b5Inv(urls ...string) discovery.Inventory {
	inv := discovery.Inventory{Target: "example.com"}
	for _, u := range urls {
		ep := discovery.Endpoint{Method: "GET", Path: "/", URL: u, Kind: "api"}
		if i := strings.Index(u, "?"); i >= 0 {
			for _, kv := range strings.Split(u[i+1:], "&") {
				if k := strings.SplitN(kv, "=", 2)[0]; k != "" {
					ep.Params = append(ep.Params, k)
				}
			}
		}
		if len(ep.Params) == 0 {
			ep.Params = []string{"q"}
		}
		inv.Endpoints = append(inv.Endpoints, ep)
	}
	return inv
}

// b5SkipLinuxFake skips a Linux-only fake-binary test on Windows:
// the tool resolves through WSL there, so a PATH fake is never
// seen (the live test covers the laptop path instead).
func b5SkipLinuxFake(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("linux-tool fake-binary test: resolves via WSL on Windows; live test covers the laptop")
	}
}

// --- afrog ---

const b5AfrogCanned = `[{"target":"https://example.com","fulltarget":"https://example.com/login","id":"afrog-detect-001","info":{"name":"Test Vuln","severity":"high","description":"d","reference":["https://cwe.mitre.org/data/definitions/89.html"]}},{"target":"https://example.com","fulltarget":"https://example.com/","id":"afrog-detect-002","info":{"name":"Info Finding","severity":"info","description":"d","reference":[]}}]`

func TestB5ParseAfrogReport(t *testing.T) {
	hits, err := parseAfrogReport([]byte(b5AfrogCanned))
	if err != nil || len(hits) != 2 {
		t.Fatalf("parse afrog = %d hits err=%v, want 2", len(hits), err)
	}
	if hits[0].Info.Name != "Test Vuln" || hits[0].Info.Severity != "high" {
		t.Fatalf("first hit = %+v", hits[0])
	}
	// Truncated stream: missing closing bracket still parses.
	trunc := strings.TrimSuffix(b5AfrogCanned, "]")
	hits, err = parseAfrogReport([]byte(trunc))
	if err != nil || len(hits) != 2 {
		t.Fatalf("truncated afrog = %d hits err=%v, want 2", len(hits), err)
	}
	// Empty report = 0 hits, no error. Garbage = error, never 0.
	hits, err = parseAfrogReport([]byte(""))
	if err != nil || len(hits) != 0 {
		t.Fatalf("empty afrog = %d hits err=%v, want 0/nil", len(hits), err)
	}
	if _, err := parseAfrogReport([]byte("not json at all")); err == nil {
		t.Fatalf("garbage afrog report must error")
	}
	if _, err := parseAfrogReport([]byte(`{"not":"an array"}`)); err == nil {
		t.Fatalf("non-array afrog report must error")
	}
}

func TestB5AfrogMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	cands, st, _ := RunAfrog(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	if len(cands) != 0 || !st.Skipped || !strings.Contains(st.Reason, "not installed") {
		t.Fatalf("missing afrog must skip with not-installed, got cands=%d stats=%+v", len(cands), st)
	}
}

func TestB5AfrogFakeBinary(t *testing.T) {
	capture := b5FakeToolsDir(t, b5AfrogCanned, "afrog")
	outDir := t.TempDir()
	cands, st, skips := RunAfrog(nil, b5Inv("https://example.com/", "https://example.com/login"), testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("afrog fake run skips = %v", skips)
	}
	if st.Findings != 2 || len(cands) != 2 {
		t.Fatalf("afrog fake run findings=%d cands=%d, want 2/2 (stats=%+v)", st.Findings, len(cands), st)
	}
	if cands[0].Module != "tools_afrog" || cands[0].Severity != "High" || cands[0].CWE != "CWE-89" {
		t.Fatalf("first afrog candidate = %+v", cands[0])
	}
	if cands[1].Severity != "Info" {
		t.Fatalf("info-severity afrog candidate severity = %q, want Info", cands[1].Severity)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-t https://example.com") || !strings.Contains(cap, "-json") {
		t.Fatalf("afrog argv wrong (want -t <root> -json <file>):\n%s", cap)
	}
	if strings.Contains(cap, "-json-stream") {
		t.Fatalf("afrog must NOT use -json-stream argv:\n%s", cap)
	}
	if _, err := os.Stat(filepath.Join(outDir, "afrog.json")); err != nil {
		t.Fatalf("afrog.json not written: %v", err)
	}
}

// b5PlantFakeNoReport plants a fake that exits 0 and writes NO
// report file at all — afrog 3.5.x zero-findings behaviour
// (proven by direct repro 2026-12-05: found=0, no JSON written).
func b5PlantFakeNoReport(t *testing.T, dir, name string) {
	t.Helper()
	sh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$B5_CAPTURE\"\n" +
		"cat >> \"$B5_CAPTURE\"\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(sh), 0o755); err != nil {
		t.Fatalf("plant no-report fake %s: %v", name, err)
	}
	bat := "@echo off\r\n" +
		"echo argv: %* >> \"%B5_CAPTURE%\"\r\n" +
		"exit /b 0\r\n"
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant no-report fake %s.bat: %v", name, err)
	}
}

// TestB5AfrogZeroFindingsNoReport: afrog exits 0 and writes no
// -json file when it finds nothing. That is a clean 0-findings
// run, not a skip: the runner synthesizes an empty-but-valid
// report ([]), counts the target, and records no failure reason.
// A stale report from a previous run in the same outDir must
// never be read as this run's findings.
func TestB5AfrogZeroFindingsNoReport(t *testing.T) {
	dir := t.TempDir()
	b5PlantFakeNoReport(t, dir, "afrog")
	capturePath := filepath.Join(t.TempDir(), "capture.txt")
	if err := os.WriteFile(capturePath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B5_CAPTURE", capturePath)
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	outDir := t.TempDir()
	// Stale 2-hit report from a previous run: must be ignored.
	if err := os.WriteFile(filepath.Join(outDir, "afrog-1.json"), []byte(b5AfrogCanned), 0o644); err != nil {
		t.Fatal(err)
	}
	cands, st, skips := RunAfrog(nil, b5Inv("https://example.com/"), testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("afrog zero-findings skips = %v, want none (stats=%+v)", skips, st)
	}
	if st.Skipped || st.Reason != "" {
		t.Fatalf("afrog zero-findings must not skip: stats=%+v", st)
	}
	if st.Targets != 1 || st.Findings != 0 || len(cands) != 0 {
		t.Fatalf("afrog zero-findings targets=%d findings=%d cands=%d, want 1/0/0 (stats=%+v)", st.Targets, st.Findings, len(cands), st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "afrog-1.json"))
	if err != nil {
		t.Fatalf("synthesized afrog-1.json not written: %v", err)
	}
	if strings.TrimSpace(string(data)) != "[]" {
		t.Fatalf("synthesized afrog-1.json = %q, want []", string(data))
	}
	if _, err := os.Stat(filepath.Join(outDir, "afrog.json")); err != nil {
		t.Fatalf("afrog.json summary not written: %v", err)
	}
}

// --- airixss ---

func TestB5AirixssPayloadGate(t *testing.T) {
	_, st, _ := RunAirixss(nil, b5Inv("https://example.com/search?q=x"), testScope(), false, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "manual only") {
		t.Fatalf("airixss must skip as manual/superseded, got %+v", st)
	}
}

func TestB5ParseAirixssLine(t *testing.T) {
	// Live format (2026-11-28, airixss.exe on the laptop):
	// "\x1b[1;31mVulnerable - <url>\x1b[0;0m" — ANSI red + the
	// "Vulnerable - " prefix. The fake-binary contract is a bare
	// URL per line. Both must parse; anything else must not.
	probed := "https://example.com/search?q=%22%3E%3Csvg+onload%3Dconfirm%281%29%3E"
	if got, ok := parseAirixssLine("\x1b[1;31mVulnerable - "+probed+"\x1b[0;0m", testScope()); !ok || got != probed {
		t.Fatalf("ANSI Vulnerable line = %q %v, want %q true", got, ok, probed)
	}
	if got, ok := parseAirixssLine(probed, testScope()); ok {
		t.Fatalf("bare URL line must not parse (phase374 B4), got %q", got)
	}
	for _, bad := range []string{
		"",
		"Vulnerable - ",
		"\x1b[1;31mNot Vulnerable - " + probed + "\x1b[0;0m",
		"not a url",
		"https://other.example.com/search?q=x",
	} {
		if got, ok := parseAirixssLine(bad, testScope()); ok {
			t.Fatalf("line %q must not parse, got %q", bad, got)
		}
	}
}

func TestB5AirixssFakeBinary(t *testing.T) {
	// phase374 B4: superseded by kxss+dalfox, manual only.
	_, st, _ := RunAirixss(nil, b5Inv("https://example.com/search?q=x"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "manual only") {
		t.Fatalf("airixss must skip manual, got %+v", st)
	}
}

// Live: a server that reflects the query value must yield an
// airixss candidate end to end. Native tool: loopback is fine.
func TestB5AirixssLiveLocalhost(t *testing.T) {
	t.Skip("phase374: superseded/manual only, never auto-run")
}

// --- gxss ---

func TestB5ParseGxssLine(t *testing.T) {
	u, param, ok := parseGxssLine("https://example.com/search?q=Gxss", testScope())
	if !ok || param != "q" || u == "" {
		t.Fatalf("gxss line = %q %q %v", u, param, ok)
	}
	if _, _, ok := parseGxssLine("https://example.com/search?q=other", testScope()); ok {
		t.Fatalf("gxss line without the marker must not parse")
	}
	if _, _, ok := parseGxssLine("https://other.example.org/search?q=Gxss", testScope()); ok {
		t.Fatalf("out-of-scope gxss line must not parse")
	}
	if _, _, ok := parseGxssLine("not a url Gxss", testScope()); ok {
		t.Fatalf("non-URL gxss line must not parse")
	}
}

func TestB5GxssFakeBinary(t *testing.T) {
	_, st, _ := RunGxss(nil, b5Inv("https://example.com/search?q=x"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "manual only") {
		t.Fatalf("gxss must skip manual, got %+v", st)
	}
}

// Live: the marker reflects, so gxss must find both params.
func TestB5GxssLiveLocalhost(t *testing.T) {
	t.Skip("phase374: superseded/manual only, never auto-run")
}

// --- ghauri / nosqli confirmers ---

func b5SqliCand() core.Candidate {
	return core.Candidate{
		ID: "EV-SQLI-001", Module: "inj_sqli",
		Title: "SQLi candidate", URL: "https://example.com/search?q=[PAYLOAD]",
		Severity: "Medium", Confidence: "Low", OWASP: "A03", CWE: "CWE-89",
		Proof: "magic:sqli sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef param=q kind=query",
	}
}

func b5NosqlCand() core.Candidate {
	return core.Candidate{
		ID: "EV-NOSQL-001", Module: "inj_nosql",
		Title: "NoSQL candidate", URL: "https://example.com/search?q=[PAYLOAD]",
		Severity: "Medium", Confidence: "Low", OWASP: "A03", CWE: "CWE-943",
		Proof: "magic:nosqli sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef param=q kind=query scenario=error",
	}
}

func TestB5ParseGhauri(t *testing.T) {
	res, err := parseGhauri("[12:00:00] parameter 'q' is vulnerable\nback-end DBMS: MySQL\n")
	if err != nil || !res.vulnerable || !strings.Contains(res.dbms, "MySQL") {
		t.Fatalf("ghauri vulnerable = %+v err=%v", res, err)
	}
	res, err = parseGhauri("parameter 'q' does not seem to be injectable\n")
	if err != nil || res.vulnerable {
		t.Fatalf("ghauri negative = %+v err=%v", res, err)
	}
	if _, err := parseGhauri("just some banner text\n"); err == nil {
		t.Fatalf("ghauri output without a verdict must error")
	}
}

func TestB5ParseNosqli(t *testing.T) {
	ok, _, err := parseNosqli("Found Error based NoSQL Injection:\nURL: https://example.com/search?q=1\n")
	if err != nil || ok {
		t.Fatalf("nosqli error-based alone must not confirm (phase374 B5) = %v err=%v", ok, err)
	}
	ok, _, err = parseNosqli("Found Boolean based NoSQL Injection:\nURL: https://example.com/search?q=1\n")
	if err != nil || !ok {
		t.Fatalf("nosqli boolean-based = %v err=%v", ok, err)
	}
	ok, _, err = parseNosqli("No injection found for parameter q\n")
	if err != nil || ok {
		t.Fatalf("nosqli negative = %v err=%v", ok, err)
	}
	if _, _, err := parseNosqli("banner only\n"); err == nil {
		t.Fatalf("nosqli output without a verdict must error")
	}
}

func TestB5GhauriFakeBinary(t *testing.T) {
	capture := b5FakeToolsDir(t, "parameter 'q' is vulnerable\nback-end DBMS: MySQL 8.0\n", "ghauri")
	cands := []core.Candidate{b5SqliCand()}
	st, skips := ConfirmSQLIWithGhauri(nil, testScope(), cands, true, t.TempDir(), nil)
	if len(skips) != 0 {
		t.Fatalf("ghauri fake run skips = %v", skips)
	}
	if st.Confirmed != 1 || st.Checked != 1 {
		t.Fatalf("ghauri fake run confirmed=%d checked=%d, want 1/1", st.Confirmed, st.Checked)
	}
	if !strings.Contains(cands[0].Proof, "ghauri: confirmed") {
		t.Fatalf("ghauri positive must annotate the candidate: %s", cands[0].Proof)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-u https://example.com/search?q=1") || !strings.Contains(cap, "--batch") || !strings.Contains(cap, "--flush-session") || !strings.Contains(cap, "-p q") {
		t.Fatalf("ghauri argv wrong (want -u <url> --batch --flush-session -p q):\n%s", cap)
	}
	if strings.Contains(cap, "--dbs") {
		t.Fatalf("ghauri must never enumerate (--dbs):\n%s", cap)
	}
}

func TestB5GhauriNegativeNeverVetoes(t *testing.T) {
	b5FakeToolsDir(t, "parameter 'q' is not vulnerable\n", "ghauri")
	cands := []core.Candidate{b5SqliCand()}
	st, _ := ConfirmSQLIWithGhauri(nil, testScope(), cands, true, t.TempDir(), nil)
	if st.Confirmed != 0 || st.Checked != 1 {
		t.Fatalf("ghauri negative run confirmed=%d checked=%d, want 0/1", st.Confirmed, st.Checked)
	}
	if !strings.Contains(cands[0].Proof, "ghauri: no injection detected (candidate unchanged)") {
		t.Fatalf("ghauri negative must annotate without removing: %s", cands[0].Proof)
	}
}

func TestB5NosqliFakeBinary(t *testing.T) {
	b5FakeToolsDir(t, "Found Boolean based NoSQL Injection:\nURL: https://example.com/search?q=1\nParameter: q\n", "nosqli")
	cands := []core.Candidate{b5NosqlCand()}
	st, skips := ConfirmNoSQLWithNosqli(nil, testScope(), cands, true, t.TempDir(), nil)
	if len(skips) != 0 {
		t.Fatalf("nosqli fake run skips = %v", skips)
	}
	if st.Confirmed != 1 {
		t.Fatalf("nosqli fake run confirmed=%d, want 1", st.Confirmed)
	}
	if !strings.Contains(cands[0].Proof, "nosqli: confirmed") {
		t.Fatalf("nosqli positive must annotate: %s", cands[0].Proof)
	}
}

func TestB5NosqliPostKindSkipsWithoutFields(t *testing.T) {
	// inj_nosql POST proofs carry no fields= token, so the
	// shared target builder refuses the rebuild — honestly.
	b5FakeToolsDir(t, "Found Error based NoSQL Injection:\n", "nosqli")
	cd := b5NosqlCand()
	cd.Proof = "magic:nosqli sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef param=q kind=post-form scenario=error"
	cd.URL = "https://example.com/login"
	cands := []core.Candidate{cd}
	st, _ := ConfirmNoSQLWithNosqli(nil, testScope(), cands, true, t.TempDir(), nil)
	if st.Checked != 0 || st.SkippedN != 1 {
		t.Fatalf("nosqli post-form run checked=%d skipped=%d, want 0/1", st.Checked, st.SkippedN)
	}
	if !strings.Contains(strings.Join(st.Details, " "), "without field list") {
		t.Fatalf("nosqli post-form skip must name the missing field list: %v", st.Details)
	}
}

// --- joomscan ---

func TestB5LooksJoomla(t *testing.T) {
	inv := b5Inv("https://example.com/administrator/", "https://example.com/index.php?option=com_content&view=article")
	ok, reason := looksJoomla(inv, testScope(), t.TempDir())
	if !ok {
		t.Fatalf("joomla paths must fingerprint: %s", reason)
	}
	inv2 := b5Inv("https://example.com/", "https://example.com/about")
	if ok, _ := looksJoomla(inv2, testScope(), t.TempDir()); ok {
		t.Fatalf("plain inventory must not fingerprint Joomla")
	}
	// whatweb.json path: Tech entry containing Joomla.
	outDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	ww := `{"results":[{"base":"https://example.com","tech":["Joomla[4.2.0]"],"wordpress":false}]}`
	if err := os.WriteFile(filepath.Join(outDir, "discovery", "whatweb.json"), []byte(ww), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, _ := looksJoomla(inv2, testScope(), outDir); !ok {
		t.Fatalf("whatweb Joomla tech must fingerprint")
	}
}

func TestB5JoomscanFakeBinary(t *testing.T) {
	b5SkipLinuxFake(t)
	// Lane suitefix-C: canned output in the real shape —
	// "[+]" is a section header, "[++]" is the finding line
	// (batch03 parser); the old canned "[+]" findings minted 0.
	capture := b5FakeToolsDir(t, "[+] Detecting Joomla Version\n[++] Joomla version: 4.2.0\n[++] Vulnerable component found: com_example\n", "joomscan")
	outDir := t.TempDir()
	// Lane suitefix-C: bare /administrator/ is deliberately NOT
	// a Joomla signal (batch03); fingerprint with the
	// Joomla-specific administrator entry point.
	inv := b5Inv("https://example.com/administrator/index.php")
	cands, st, skips := RunJoomscan(nil, inv, testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("joomscan fake run skips = %v", skips)
	}
	if len(cands) != 2 {
		t.Fatalf("joomscan fake run cands=%d, want 2 (stats=%+v)", len(cands), st)
	}
	if cands[0].Severity != "Low" || cands[1].Severity != "Medium" {
		t.Fatalf("joomscan severities = %q/%q, want Low/Medium", cands[0].Severity, cands[1].Severity)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-u https://example.com") {
		t.Fatalf("joomscan argv wrong (want -u <base>):\n%s", cap)
	}
}

func TestB5JoomscanGateRefusesBlind(t *testing.T) {
	_, st, _ := RunJoomscan(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "never runs blind") {
		t.Fatalf("joomscan without a Joomla fingerprint must skip naming the blind rule, got %+v", st)
	}
}

// Live: only proves the run executes against a local server when
// the binary exists (WSL path on the laptop); 0 candidates is a
// valid outcome against a non-Joomla server.
func TestB5JoomscanLiveLocalhost(t *testing.T) {
	if _, skip := resolveLinuxTool("joomscan"); skip != "" {
		t.Skip("joomscan not installed: " + skip)
	}
	scope := hostScope(t)
	base := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>joomla test</body></html>"))
	}))
	inv := discovery.Inventory{Target: scope.Target, Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/administrator/index.php", URL: base + "/administrator/index.php", Kind: "api"},
	}}
	_, st, _ := RunJoomscan(nil, inv, scope, true, t.TempDir(), nil)
	if st.Skipped && strings.Contains(st.Reason, "failed") {
		t.Fatalf("live joomscan failed: %s", st.Reason)
	}
}

// --- wpprobe ---

const b5WPProbeCanned = `[{"url":"https://example.com","vulnerabilities":[{"title":"Test Plugin XSS","severity":"medium","references":["https://cwe.mitre.org/data/definitions/79.html"]}]}]`

func TestB5ParseWPProbeReport(t *testing.T) {
	found, err := parseWPProbeReport([]byte(b5WPProbeCanned))
	if err != nil || len(found) != 1 || found[0].Title != "Test Plugin XSS" {
		t.Fatalf("wpprobe parse = %v err=%v", found, err)
	}
	found, err = parseWPProbeReport([]byte(`[{"url":"https://example.com","plugins":[]}]`))
	if err != nil || len(found) != 0 {
		t.Fatalf("wpprobe enumeration-only report must yield 0 findings, got %v err=%v", found, err)
	}
	if _, err := parseWPProbeReport([]byte("not json")); err == nil {
		t.Fatalf("garbage wpprobe report must error")
	}
}

func TestB5WPProbeFakeBinary(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".wpprobe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".wpprobe", "db.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	capture := b5FakeToolsDir(t, b5WPProbeCanned, "wpprobe")
	outDir := t.TempDir()
	inv := b5Inv("https://example.com/wp-admin/")
	cands, st, skips := RunWPProbe(nil, inv, testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("wpprobe fake run skips = %v", skips)
	}
	if len(cands) != 1 || cands[0].Module != "tools_wpprobe" || cands[0].CWE != "CWE-79" {
		t.Fatalf("wpprobe fake run cands=%v stats=%+v", cands, st)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "scan -f ") || !strings.Contains(cap, "--mode stealthy") || !strings.Contains(cap, "-o") {
		t.Fatalf("wpprobe argv wrong (want scan -f <list> --mode stealthy -o <file>):\n%s", cap)
	}
	if !strings.Contains(cap, "WPPROBE_NO_UPDATE_CHECK=1") {
		t.Fatalf("wpprobe must run with WPPROBE_NO_UPDATE_CHECK=1:\n%s", cap)
	}
}

func TestB5WPProbeGateRefusesBlind(t *testing.T) {
	_, st, _ := RunWPProbe(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	if !st.Skipped || !strings.Contains(st.Reason, "never runs blind") {
		t.Fatalf("wpprobe without a WordPress fingerprint must skip naming the blind rule, got %+v", st)
	}
}

// --- kiterunner ---

func TestB5ParseKiterunnerLine(t *testing.T) {
	m, status, u, ok := parseKiterunnerLine("GET 200 [1234] https://example.com/api/v1/users")
	if !ok || m != "GET" || status != 200 || u != "https://example.com/api/v1/users" {
		t.Fatalf("kiterunner line = %q %d %q %v", m, status, u, ok)
	}
	if _, _, _, ok := parseKiterunnerLine("scanning..."); ok {
		t.Fatalf("kiterunner progress line must not parse")
	}
}

func TestB5KiterunnerWordlistGate(t *testing.T) {
	// Lane H2/I1: bundled routes wordlist is the fallback, so
	// no env var is no longer a wordlist skip; the named skip
	// is the missing kr binary (or a run when kr exists).
	t.Setenv("SHIKARI_KITERUNNER_WORDLIST", "")
	_, skips := RunKiterunner(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	for _, sk := range skips {
		if strings.Contains(sk, "SHIKARI_KITERUNNER_WORDLIST") {
			t.Fatalf("kiterunner bundled wordlist must not env-skip, got %v", skips)
		}
	}
	if len(skips) > 0 && !strings.Contains(skips[0], "kr") {
		t.Fatalf("kiterunner skip must name kr binary, got %v", skips)
	}
	t.Setenv("SHIKARI_KITERUNNER_WORDLIST", "/nonexistent-routes.txt")
	_, skips = RunKiterunner(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "not readable") {
		t.Fatalf("kiterunner with an unreadable wordlist must skip, got %v", skips)
	}
}

func TestB5KiterunnerFakeBinary(t *testing.T) {
	wl := filepath.Join(t.TempDir(), "routes.txt")
	if err := os.WriteFile(wl, []byte("api/v1/users\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_KITERUNNER_WORDLIST", wl)
	canned := "GET 200 [1234] https://example.com/api/v1/users\nPOST 201 [55] https://example.com/api/v1/login\nGET 404 [9] https://example.com/api/nope\n"
	capture := b5FakeToolsDir(t, canned, "kr")
	outDir := t.TempDir()
	st, skips := RunKiterunner(nil, b5Inv("https://example.com/"), testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("kiterunner fake run skips = %v", skips)
	}
	if len(st.Routes) != 3 {
		t.Fatalf("kiterunner fake run routes=%v, want 3", st.Routes)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "brute https://example.com -w "+wl) || strings.Contains(cap, "scan ") {
		t.Fatalf("kiterunner argv wrong (want `kr brute <base> -w <wordlist>`, not `scan`):\n%s", cap)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "kiterunner.json"))
	if err != nil {
		t.Fatalf("kiterunner.json not written: %v", err)
	}
	var sum map[string]any
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("kiterunner.json is not JSON: %v", err)
	}
}

// --- x8 ---

func TestB5ParseX8Line(t *testing.T) {
	param, reason, ok := parseX8Line("[+] debug (reflected)")
	if !ok || param != "debug" || reason != "reflected" {
		t.Fatalf("x8 line = %q %q %v", param, reason, ok)
	}
	if _, _, ok := parseX8Line("[+] admin (length +412)"); !ok {
		t.Fatalf("x8 length line must parse")
	}
	if _, _, ok := parseX8Line("testing 100 params..."); ok {
		t.Fatalf("x8 progress line must not parse")
	}
}

func TestB5X8WordlistGate(t *testing.T) {
	// Lane H2/I1: bundled param wordlist fallback; no env var
	// runs x8 (fake binary) instead of env-skip.
	t.Setenv("SHIKARI_X8_WORDLIST", "")
	b5FakeToolsDir(t, "[+] debug (reflected)\n", "x8")
	inv9 := b5Inv("https://example.com/search?q=x")
	st, skips := RunX8(nil, &inv9, testScope(), true, t.TempDir(), nil)
	if len(skips) != 0 {
		t.Fatalf("x8 bundled wordlist must run, skips %v", skips)
	}
	if len(st.Params["https://example.com/search?q=x"]) != 1 {
		t.Fatalf("x8 bundled run params=%v, want debug", st.Params)
	}
}

func TestB5X8FakeBinary(t *testing.T) {
	wl := filepath.Join(t.TempDir(), "params.txt")
	if err := os.WriteFile(wl, []byte("debug\nadmin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_X8_WORDLIST", wl)
	canned := "[+] debug (reflected)\n[+] admin (length +412)\n"
	capture := b5FakeToolsDir(t, canned, "x8")
	outDir := t.TempDir()
	inv9 := b5Inv("https://example.com/search?q=x")
	st, skips := RunX8(nil, &inv9, testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("x8 fake run skips = %v", skips)
	}
	params := st.Params["https://example.com/search?q=x"]
	if len(params) != 2 {
		t.Fatalf("x8 fake run params=%v, want 2", st.Params)
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-u https://example.com/search?q=x -w "+wl) || !strings.Contains(cap, "--disable-colors") {
		t.Fatalf("x8 argv wrong (want -u <url> -w <wordlist> --disable-colors):\n%s", cap)
	}
	if _, err := os.Stat(filepath.Join(outDir, "x8.json")); err != nil {
		t.Fatalf("x8.json not written: %v", err)
	}
}
