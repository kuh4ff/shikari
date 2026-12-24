// Batch 9 Metasploit tests (wire-all Phase 2).
//
// Live tests skip when msfconsole is missing (VM) and run on
// the laptop (msfconsole 6.5.3-dev in Kali WSL). Fake-binary
// tests run everywhere the resolver can see the fake:
// msfconsole is Linux-only, so on Windows they resolve
// through WSL and the fake-binary tests skip there (the live
// tests cover the laptop path instead).
//
// Helpers here are Batch 9-local (msf* prefix) so they cannot
// collide with the tree's existing test helpers (testScope,
// hostScope, neutraliseToolsEnv, skipIfWSLResolves, b5*,
// b8*).
package external

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// msfPlantFake writes a fake msfconsole for the test: a shell
// script (exec bit) + a .bat (CRLF, Batch 3 convention). The
// fake appends "argv: ..." to $MSF_CAPTURE, then dumps the
// .rc file it was given (the -r argument) into the capture,
// then serves $MSF_CANNED to stdout. Dumping the .rc matters:
// it proves what the runner actually asked msfconsole to do
// (and proves the .rc is removed after the run — the test
// reads the path out of the capture and stats it).
func msfPlantFake(t *testing.T, dir string) {
	t.Helper()
	sh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$MSF_CAPTURE\"\n" +
		"for a in \"$@\"; do\n" +
		"  case \"$a\" in\n" +
		"    *.rc) cat \"$a\" >> \"$MSF_CAPTURE\" ;;\n" +
		"  esac\n" +
		"done\n" +
		"cat \"$MSF_CANNED\"\n"
	p := filepath.Join(dir, "msfconsole")
	if err := os.WriteFile(p, []byte(sh), 0o755); err != nil {
		t.Fatalf("plant fake msfconsole: %v", err)
	}
	bat := "@echo off\r\n" +
		"echo argv: %*>> \"%MSF_CAPTURE%\"\r\n" +
		"type \"%MSF_CANNED%\"\r\n" +
		"exit /b 0\r\n"
	if err := os.WriteFile(filepath.Join(dir, "msfconsole.bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake msfconsole.bat: %v", err)
	}
}

// msfFakeToolsDir plants the fake, serves canned as its
// output, and points the resolver at the fake dir. Returns
// the capture file path (argv + .rc dumps per run).
func msfFakeToolsDir(t *testing.T, canned string) string {
	t.Helper()
	dir := t.TempDir()
	msfPlantFake(t, dir)
	capDir := t.TempDir()
	capturePath := filepath.Join(capDir, "capture.txt")
	cannedPath := filepath.Join(capDir, "canned.txt")
	if err := os.WriteFile(cannedPath, []byte(canned), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(capturePath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MSF_CAPTURE", capturePath)
	t.Setenv("MSF_CANNED", cannedPath)
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	return capturePath
}

// msfReadCapture reads the fake-binary capture file.
func msfReadCapture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("capture file %s not written — fake binary did not run: %v", path, err)
	}
	return string(data)
}

// msfSkipLinuxFake skips a Linux-only fake-binary test on
// Windows: the tool resolves through WSL there, so a PATH
// fake is never seen (the live test covers the laptop path
// instead).
func msfSkipLinuxFake(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("linux-tool fake-binary test: resolves via WSL on Windows; live test covers the laptop")
	}
}

// msfSkipIfMissing skips a live test when msfconsole is
// absent (VM): a live test must never fail for a missing tool.
func msfSkipIfMissing(t *testing.T) {
	t.Helper()
	if _, skip := resolveLinuxTool("msfconsole"); skip != "" {
		t.Skipf("msfconsole not installed here; live test needs the real binary: %s", skip)
	}
}

// msfScope is a scope whose target is host.
func msfScope(host string) *core.Scope {
	return &core.Scope{Target: host, InScope: []string{host}}
}

// msfInv builds an inventory with one endpoint per url.
func msfInv(urls ...string) discovery.Inventory {
	inv := discovery.Inventory{Target: "192.0.2.1"}
	for _, u := range urls {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{URL: u})
	}
	return inv
}

// msfPortsFile writes a discovery/ports.json under outDir.
func msfPortsFile(t *testing.T, outDir string, rows ...discovery.PortResult) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(outDir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"target": "192.0.2.1", "ports": rows, "scanned": true}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "discovery", "ports.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- check parsing ---

func TestMSFParseCheck(t *testing.T) {
	vuln := "[*] 192.0.2.1:80 - The target appears to be vulnerable.\n[+] 192.0.2.1:80 - CheckCode: Vulnerable\n[*] Auxiliary module execution completed\n"
	code, sig := parseMSFCheck(vuln)
	if code != msfCheckVulnerable {
		t.Fatalf("CheckCode Vulnerable: got %q", code)
	}
	if !strings.Contains(sig, "Vulnerable") {
		t.Fatalf("signal must name the code: %q", sig)
	}
	appears := "[*] 192.0.2.1:80 - The target appears to be vulnerable.\n"
	code, _ = parseMSFCheck(appears)
	if code != msfCheckAppears {
		t.Fatalf("prose appears: got %q", code)
	}
	safe := "[+] 192.0.2.1:80 - CheckCode: Safe\n"
	code, _ = parseMSFCheck(safe)
	if code != msfCheckSafe {
		t.Fatalf("CheckCode Safe: got %q", code)
	}
	safeProse := "[*] 192.0.2.1:80 - The target is not exploitable.\n"
	code, _ = parseMSFCheck(safeProse)
	if code != msfCheckSafe {
		t.Fatalf("prose not exploitable: got %q", code)
	}
	detected := "[+] 192.0.2.1:80 - CheckCode: Detected\n"
	code, _ = parseMSFCheck(detected)
	if code != msfCheckAppears {
		t.Fatalf("CheckCode Detected must map to Appears: got %q", code)
	}
	unknown := "msf6 > use exploit/linux/http/foo\n"
	code, sig = parseMSFCheck(unknown)
	if code != msfCheckUnknown || sig != "" {
		t.Fatalf("garbage must be Unknown with no signal: got %q %q", code, sig)
	}
}

func TestMSFCheckRan(t *testing.T) {
	// The .rc echoes "MSF-MODULE <module>" before `use`, so
	// the marker proves the script reached the module; a load
	// failure proves `use` failed. A module that ran but has
	// no check (handler) is Unknown, not a skip.
	handler := "MSF-MODULE exploit/multi/handler\n" +
		"[*] Using configured payload generic/shell_reverse_tcp\n"
	if !msfCheckRan(handler, "exploit/multi/handler") {
		t.Fatal("handler marker with no load failure must count as ran")
	}
	if msfCheckRan("", "exploit/multi/handler") {
		t.Fatal("empty output must not count as ran")
	}
	if msfCheckRan("msf6 > use exploit/linux/http/foo\n", "exploit/multi/handler") {
		t.Fatal("output without this module's marker must not count as ran")
	}
	if msfCheckRan("MSF-MODULE exploit/multi/handler2\n", "exploit/multi/handler") {
		t.Fatal("a different module's marker (handler2) must not count as ran for handler")
	}
	loadFail := "MSF-MODULE exploit/linux/http/test_module\n" +
		"[-] Failed to load module: exploit/linux/http/test_module\n"
	if msfCheckRan(loadFail, "exploit/linux/http/test_module") {
		t.Fatal("marker plus a load failure must not count as ran")
	}
	// A ran module with a done line must also count (the
	// done path is msfAuxDoneRe in RunMSFCheck, not this
	// helper - but the helper must not contradict it).
	done := "MSF-MODULE auxiliary/scanner/http/http_version\n" +
		"[*] Auxiliary module execution completed\n"
	if !msfCheckRan(done, "auxiliary/scanner/http/http_version") {
		t.Fatal("marker with no load failure must count as ran even with a done line")
	}
}

// --- scanner parsing ---

func TestMSFParseScanner(t *testing.T) {
	out := "MSF-MODULE auxiliary/scanner/http/http_version\n" +
		"[+] 192.0.2.1:80 - Server: Apache/2.4.41 (Ubuntu)\n" +
		"[*] Auxiliary module execution completed\n" +
		"MSF-MODULE auxiliary/scanner/ssl/ssl_version\n" +
		"[+] 192.0.2.1:443 - SSL version: TLSv1.3\n" +
		"[+] 192.0.2.1:80 - Server: Apache/2.4.41 (Ubuntu)\n" +
		"[*] Auxiliary module execution completed\n"
	sigs := parseMSFScanner(out)
	if len(sigs) != 3 {
		t.Fatalf("want 3 signals (dedup is per module+host+text), got %d: %+v", len(sigs), sigs)
	}
	if sigs[0].Module != "auxiliary/scanner/http/http_version" || sigs[0].HostPort != "192.0.2.1:80" {
		t.Fatalf("first signal misattributed: %+v", sigs[0])
	}
	if sigs[1].Module != "auxiliary/scanner/ssl/ssl_version" {
		t.Fatalf("second signal must carry the ssl module: %+v", sigs[1])
	}
	// Same [+] line under a different marker is a different
	// signal (two modules, same host:port).
	if sigs[2].Module != "auxiliary/scanner/ssl/ssl_version" || sigs[2].Text != "Server: Apache/2.4.41 (Ubuntu)" {
		t.Fatalf("third signal wrong: %+v", sigs[2])
	}
	if len(parseMSFScanner("nothing here\n")) != 0 {
		t.Fatal("garbage must parse to 0 signals")
	}
	if len(parseMSFScanner("")) != 0 {
		t.Fatal("empty output must parse to 0 signals")
	}
}

// --- sessions parsing ---

func TestMSFParseSessions(t *testing.T) {
	out := "Active sessions\n" +
		"===============\n" +
		"\n" +
		"  Id  Name  Type                Information  Connection\n" +
		"  --  ----  ----                -----------  ----------\n" +
		"  1         meterpreter x64/linux  uid=0 @ host  192.0.2.1:4444 -> 192.0.2.1:80\n" +
		"  2         shell linux  uid=1000 @ host  192.0.2.1:4445 -> 192.0.2.1:22\n"
	sess := parseMSFSessions(out)
	if len(sess) != 2 {
		t.Fatalf("want 2 sessions, got %d: %+v", len(sess), sess)
	}
	if sess[0].ID != "1" || sess[0].Type != "meterpreter" {
		t.Fatalf("first session wrong: %+v", sess[0])
	}
	if sess[1].Type != "shell" {
		t.Fatalf("second session wrong: %+v", sess[1])
	}
	if len(parseMSFSessions("No active sessions.\n")) != 0 {
		t.Fatal("no sessions must parse to 0")
	}
	if len(parseMSFSessions("")) != 0 {
		t.Fatal("empty output must parse to 0 sessions")
	}
}

// --- resource scripts ---

func TestMSFResourceScriptScanner(t *testing.T) {
	rc, err := msfResourceScript([]msfModuleRun{
		{Module: "auxiliary/scanner/http/http_version", Host: "192.0.2.1", Port: 80, Mode: "scan"},
		{Module: "auxiliary/scanner/ssl/ssl_version", Host: "192.0.2.1", Port: 443, Mode: "scan"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "echo MSF-MODULE auxiliary/scanner/http/http_version\n" +
		"use auxiliary/scanner/http/http_version\n" +
		"set RHOSTS 192.0.2.1\n" +
		"set RPORT 80\n" +
		"set THREADS 1\n" +
		"run\n" +
		"echo MSF-MODULE auxiliary/scanner/ssl/ssl_version\n" +
		"use auxiliary/scanner/ssl/ssl_version\n" +
		"set RHOSTS 192.0.2.1\n" +
		"set RPORT 443\n" +
		"set THREADS 1\n" +
		"run\n" +
		"exit\n"
	if rc != want {
		t.Fatalf("scanner .rc mismatch:\n got:\n%s\nwant:\n%s", rc, want)
	}
}

func TestMSFResourceScriptCheck(t *testing.T) {
	rc, err := msfResourceScript([]msfModuleRun{
		{Module: "exploit/linux/http/test_module", Host: "192.0.2.1", Port: 80, Mode: "check", TargetURI: "/app/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rc, "use exploit/linux/http/test_module\n") {
		t.Fatalf("check .rc must use the module:\n%s", rc)
	}
	if !strings.Contains(rc, "set TARGETURI /app/\n") {
		t.Fatalf("check .rc must set TARGETURI:\n%s", rc)
	}
	if !strings.Contains(rc, "check\n") {
		t.Fatalf("check .rc must run check:\n%s", rc)
	}
	if strings.Contains(rc, "exploit -z") || strings.Contains(rc, "PAYLOAD") {
		t.Fatalf("check .rc must never exploit or set a payload:\n%s", rc)
	}
	if !strings.HasSuffix(rc, "exit\n") {
		t.Fatalf("check .rc must end with exit:\n%s", rc)
	}
}

func TestMSFResourceScriptExploit(t *testing.T) {
	rc, err := msfResourceScript([]msfModuleRun{
		{Module: "exploit/linux/http/test_module", Host: "192.0.2.1", Port: 80, Mode: "exploit", Payload: "linux/x64/meterpreter/reverse_tcp", LHost: "10.0.0.5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"exploit -z\n", "sessions -l\n", "sessions -K\n",
		"set PAYLOAD linux/x64/meterpreter/reverse_tcp\n",
		"set LHOST 10.0.0.5\n",
	} {
		if !strings.Contains(rc, line) {
			t.Fatalf("exploit .rc missing %q:\n%s", line, rc)
		}
	}
	if strings.Contains(rc, "post/") {
		t.Fatalf("exploit .rc must never mention post modules:\n%s", rc)
	}
	// Default payload/lhost: neither line appears.
	rc2, err := msfResourceScript([]msfModuleRun{
		{Module: "exploit/linux/http/test_module", Host: "192.0.2.1", Port: 80, Mode: "exploit"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rc2, "PAYLOAD") || strings.Contains(rc2, "LHOST") {
		t.Fatalf("default exploit .rc must not set PAYLOAD/LHOST:\n%s", rc2)
	}
}

func TestMSFResourceScriptRejects(t *testing.T) {
	bad := []struct {
		name string
		runs []msfModuleRun
	}{
		{"empty", nil},
		{"post module", []msfModuleRun{{Module: "post/linux/gather/enum_users", Host: "192.0.2.1", Port: 80, Mode: "scan"}}},
		{"unknown scanner", []msfModuleRun{{Module: "auxiliary/scanner/http/nope", Host: "192.0.2.1", Port: 80, Mode: "scan"}}},
		{"dotdot module", []msfModuleRun{{Module: "exploit/../../etc/passwd", Host: "192.0.2.1", Port: 80, Mode: "check"}}},
		{"space in module", []msfModuleRun{{Module: "exploit/linux/http/a b", Host: "192.0.2.1", Port: 80, Mode: "check"}}},
		{"bad host", []msfModuleRun{{Module: "auxiliary/scanner/http/http_version", Host: "192.0.2.1; rm -rf /", Port: 80, Mode: "scan"}}},
		{"bad port", []msfModuleRun{{Module: "auxiliary/scanner/http/http_version", Host: "192.0.2.1", Port: 0, Mode: "scan"}}},
		{"bad mode", []msfModuleRun{{Module: "auxiliary/scanner/http/http_version", Host: "192.0.2.1", Port: 80, Mode: "pwn"}}},
		{"auth without creds", []msfModuleRun{{Module: "auxiliary/scanner/smb/smb_login", Host: "192.0.2.1", Port: 445, Mode: "scan"}}},
		{"newline password", []msfModuleRun{{Module: "auxiliary/scanner/smb/smb_login", Host: "192.0.2.1", Port: 445, Mode: "scan", User: "u", Pass: "p\nsessions -K"}}},
		{"bad payload", []msfModuleRun{{Module: "exploit/linux/http/test_module", Host: "192.0.2.1", Port: 80, Mode: "exploit", Payload: "x; rm -rf /"}}},
		{"bad lhost", []msfModuleRun{{Module: "exploit/linux/http/test_module", Host: "192.0.2.1", Port: 80, Mode: "exploit", LHost: "10.0.0.5\nid"}}},
	}
	for _, tc := range bad {
		if _, err := msfResourceScript(tc.runs); err == nil {
			t.Errorf("%s: builder must reject, got no error", tc.name)
		}
	}
	// Over the module cap.
	var many []msfModuleRun
	for i := 0; i < maxMSFModulesPerRun+1; i++ {
		many = append(many, msfModuleRun{Module: "auxiliary/scanner/http/http_version", Host: "192.0.2.1", Port: 80, Mode: "scan"})
	}
	if _, err := msfResourceScript(many); err == nil {
		t.Errorf("over-cap: builder must reject %d modules", len(many))
	}
}

// --- validators ---

func TestMSFValidExploitModule(t *testing.T) {
	good := []string{
		"exploit/linux/http/test_module",
		"exploit/windows/smb/ms17_010_eternalblue",
		"exploit/multi/handler",
	}
	for _, m := range good {
		if !msfValidExploitModule(m) {
			t.Errorf("must accept %q", m)
		}
	}
	bad := []string{
		"", "exploit", "exploit/", "post/linux/gather/enum_users",
		"auxiliary/scanner/http/http_version", "exploit/a b",
		"exploit/../x", "exploit/linux/http/a-b", "EXPLOIT/linux/http/x",
		"exploit/linux/http/x;id",
	}
	for _, m := range bad {
		if msfValidExploitModule(m) {
			t.Errorf("must reject %q", m)
		}
	}
}

func TestMSFValidHost(t *testing.T) {
	for _, h := range []string{"192.0.2.1", "example.com", "host-1.example.com", "127.0.0.1", "::1"} {
		if !msfValidHost(h) {
			t.Errorf("must accept host %q", h)
		}
	}
	for _, h := range []string{"", "a b", "h;id", "h|id", "h`id`", "h$(id)", "h\nid", "http://example.com", "example.com:80", "a_b"} {
		if msfValidHost(h) {
			t.Errorf("must reject host %q", h)
		}
	}
}

func TestMSFProofToken(t *testing.T) {
	proof := "msf:auxiliary/scanner/http/http_version sha256:abc123 host=192.0.2.1 port=80 signal=Apache"
	if got := msfProofToken(proof, "sha256"); got != "abc123" {
		t.Fatalf("sha256 token: got %q", got)
	}
	if got := msfProofToken(proof, "host"); got != "192.0.2.1" {
		t.Fatalf("host token: got %q", got)
	}
	if got := msfProofToken(proof, "nope"); got != "" {
		t.Fatalf("missing token must be empty, got %q", got)
	}
}

// --- ports input ---

func TestMSFLoadPorts(t *testing.T) {
	out := t.TempDir()
	msfPortsFile(t, out, discovery.PortResult{Host: "192.0.2.1", Port: 80}, discovery.PortResult{Host: "192.0.2.1", Port: 443})
	ports, scanned, err := msfLoadPorts(out)
	if err != nil || !scanned || len(ports) != 2 {
		t.Fatalf("load ports: ports=%v scanned=%v err=%v", ports, scanned, err)
	}
	empty := t.TempDir()
	if _, _, err := msfLoadPorts(empty); err == nil {
		t.Fatal("missing ports.json must error")
	}
	badDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badDir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "discovery", "ports.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := msfLoadPorts(badDir); err == nil {
		t.Fatal("invalid ports.json must error")
	}
}

func TestMSFTargetHosts(t *testing.T) {
	out := t.TempDir()
	msfPortsFile(t, out,
		discovery.PortResult{Host: "192.0.2.1", Port: 80},
		discovery.PortResult{Host: "192.0.2.1", Port: 443},
		discovery.PortResult{Host: "198.51.100.7", Port: 22},
	)
	// Out-of-scope host (198.51.100.7) must be dropped.
	hosts, note, warns := msfTargetHosts(msfScope("192.0.2.1"), msfInv(), out, map[int]bool{80: true, 443: true, 22: true})
	if len(warns) != 0 {
		t.Fatalf("ports.json path must not warn: %v", warns)
	}
	if note != "ports.json" {
		t.Fatalf("note wrong: %q", note)
	}
	if len(hosts) != 1 || hosts[0].Host != "192.0.2.1" {
		t.Fatalf("want one in-scope host, got %+v", hosts)
	}
	// Inventory fallback (no ports.json): only web ports.
	noPorts := t.TempDir()
	inv := msfInv("https://192.0.2.1/", "http://192.0.2.1:8080/", "http://198.51.100.7/")
	hosts, note, warns = msfTargetHosts(msfScope("192.0.2.1"), inv, noPorts, map[int]bool{443: true, 8080: true})
	// M7 (2026-12-04): the fallback must NOT warn - a warning is
	// not a skip reason; the detail rides in the note instead.
	if len(warns) != 0 {
		t.Fatalf("fallback must not warn (M7): %v", warns)
	}
	if !strings.Contains(note, "inventory fallback") {
		t.Fatalf("fallback note wrong: %q", note)
	}
	if len(hosts) != 1 || hosts[0].Host != "192.0.2.1" {
		t.Fatalf("fallback: want one in-scope web host, got %+v", hosts)
	}
}

// --- gates ---

// Tier-1 scanners must not run without --approve msf-scan:
// approved=false is a named skip in msf.json, and msfconsole
// is never resolved (no fake planted here on purpose).
func TestMSFScannerRequiresApprove(t *testing.T) {
	out := t.TempDir()
	cands, summary, skips := RunMSFScanners(msfScope("192.0.2.1"), msfInv(), out, false, nil)
	if len(cands) != 0 || summary["ran"] != false {
		t.Fatalf("unapproved scanner must not run: cands=%d summary=%v", len(cands), summary)
	}
	if len(skips) != 1 || !strings.Contains(skips[0], "--approve msf-scan required") {
		t.Fatalf("skip must name the missing approval, got %v", skips)
	}
	data, err := os.ReadFile(filepath.Join(out, "msf.json"))
	if err != nil {
		t.Fatalf("msf.json summary missing: %v", err)
	}
	var sum MSFScanSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("msf.json parse: %v", err)
	}
	if sum.Ran || !strings.Contains(sum.Note, "--approve msf-scan required") {
		t.Fatalf("msf.json must record the named skip, got %+v", sum)
	}
}

func TestMSFScannerNoPorts(t *testing.T) {
	// Plant the fake so msfResolve succeeds where the fake is
	// visible. Where it is not (Windows: msfconsole resolves
	// through WSL and may be absent in the distro) the runner
	// takes the not-installed skip instead - and since the
	// wave3-resume fix BOTH paths write msf.json with the
	// reason, so this test no longer skips on a WSL-less or
	// msf-less machine: it proves the summary either way. The
	// fake is never invoked here (no hosts, no .rc).
	msfFakeToolsDir(t, "")
	out := t.TempDir()
	cands, _, skips := RunMSFScanners(msfScope("192.0.2.1"), msfInv(), out, true, nil)
	if len(cands) != 0 {
		t.Fatalf("no ports must yield 0 candidates, got %d", len(cands))
	}
	if len(skips) == 0 {
		t.Fatal("no ports must yield a skip with a reason")
	}
	data, err := os.ReadFile(filepath.Join(out, "msf.json"))
	if err != nil {
		t.Fatalf("msf.json summary missing: %v", err)
	}
	var sum MSFScanSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("msf.json is not valid JSON: %v", err)
	}
	if sum.Ran || len(sum.Skipped) == 0 {
		t.Fatalf("msf.json = %+v, want ran=false with a skipped reason", sum)
	}
}

func TestMSFAuthGates(t *testing.T) {
	out := t.TempDir()
	if _, _, skips := RunMSFAuth(msfScope("192.0.2.1"), msfInv(), out, false, "u", "p", nil); len(skips) == 0 {
		t.Fatal("approved=false must skip")
	}
	if _, _, skips := RunMSFAuth(msfScope("192.0.2.1"), msfInv(), out, true, "", "p", nil); len(skips) == 0 {
		t.Fatal("missing user must skip")
	}
	if _, _, skips := RunMSFAuth(msfScope("192.0.2.1"), msfInv(), out, true, "u", "", nil); len(skips) == 0 {
		t.Fatal("missing password must skip")
	}
}

func TestMSFExploitNoTarget(t *testing.T) {
	cands := []core.Candidate{{ID: "EV-001", Module: "inj_sqli", URL: "http://192.0.2.1/search?q=1"}}
	if _, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-999", "exploit/linux/http/test_module", "", "", t.TempDir(), nil, true); len(skips) == 0 {
		t.Fatal("unknown target id must skip")
	}
	if _, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-001", "post/linux/gather/enum_users", "", "", t.TempDir(), nil, true); len(skips) == 0 {
		t.Fatal("post module must skip")
	}
	if _, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-001", "exploit/linux/http/test_module", "bad payload;", "", t.TempDir(), nil, true); len(skips) == 0 {
		t.Fatal("unsafe payload must skip")
	}
}

// --- fake-binary end-to-end ---

const msfScannerCanned = "MSF-MODULE auxiliary/scanner/http/http_version\n" +
	"[+] 192.0.2.1:80 - Server: Apache/2.4.41 (Ubuntu)\n" +
	"[*] Auxiliary module execution completed\n" +
	"MSF-MODULE auxiliary/scanner/ssl/ssl_version\n" +
	"[+] 192.0.2.1:443 - SSL version: TLSv1.3\n" +
	"[*] Auxiliary module execution completed\n"

func TestMSFScannerFake(t *testing.T) {
	msfSkipLinuxFake(t)
	capPath := msfFakeToolsDir(t, msfScannerCanned)
	out := t.TempDir()
	msfPortsFile(t, out,
		discovery.PortResult{Host: "192.0.2.1", Port: 80},
		discovery.PortResult{Host: "192.0.2.1", Port: 443},
	)
	cands, summary, skips := RunMSFScanners(msfScope("192.0.2.1"), msfInv(), out, true, nil)
	if len(skips) != 0 {
		t.Fatalf("fake run must not report skips: %v", skips)
	}
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates, got %d: %+v", len(cands), cands)
	}
	if cands[0].Module != "tools_msf" || cands[0].Severity != "Low" || cands[0].CWE != "CWE-200" {
		t.Fatalf("candidate shape wrong: %+v", cands[0])
	}
	if !strings.Contains(cands[0].Proof, "msf:auxiliary/scanner/http/http_version sha256:") {
		t.Fatalf("proof must carry module + sha256: %q", cands[0].Proof)
	}
	if summary["candidates"] != 2 {
		t.Fatalf("summary candidates wrong: %+v", summary)
	}
	if _, err := os.Stat(filepath.Join(out, "msf.json")); err != nil {
		t.Fatalf("msf.json summary missing: %v", err)
	}
	cap := msfReadCapture(t, capPath)
	if !strings.Contains(cap, "argv: -q -r ") {
		t.Fatalf("fake must see `msfconsole -q -r <rc>`, capture:\n%s", cap)
	}
	if !strings.Contains(cap, "use auxiliary/scanner/http/http_version") {
		t.Fatalf("fake .rc dump must contain the module, capture:\n%s", cap)
	}
	// The temp .rc must be removed after the run.
	for _, line := range strings.Split(cap, "\n") {
		if strings.HasPrefix(line, "argv: -q -r ") {
			rcPath := strings.TrimSpace(strings.TrimPrefix(line, "argv: -q -r "))
			if _, err := os.Stat(rcPath); !os.IsNotExist(err) {
				t.Fatalf(".rc file %s must be removed after the run", rcPath)
			}
		}
	}
}

const msfAuthCanned = "MSF-MODULE auxiliary/scanner/ssh/ssh_login\n" +
	"[+] 192.0.2.1:22 - Login Successful: testuser:secretpass\n" +
	"[*] Auxiliary module execution completed\n"

func TestMSFAuthFake(t *testing.T) {
	msfSkipLinuxFake(t)
	capPath := msfFakeToolsDir(t, msfAuthCanned)
	out := t.TempDir()
	msfPortsFile(t, out, discovery.PortResult{Host: "192.0.2.1", Port: 22})
	cands, _, skips := RunMSFAuth(msfScope("192.0.2.1"), msfInv(), out, true, "testuser", "secretpass", nil)
	if len(skips) != 0 {
		t.Fatalf("fake run must not report skips: %v", skips)
	}
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(cands), cands)
	}
	if cands[0].Severity != "Info" || cands[0].CWE != "" { // own test creds = context, not CWE-521
		t.Fatalf("auth candidate shape wrong: %+v", cands[0])
	}
	if !strings.Contains(cands[0].Proof, "user=testuser") {
		t.Fatalf("proof must carry the username: %q", cands[0].Proof)
	}
	if strings.Contains(cands[0].Proof, "secretpass") {
		t.Fatalf("proof must NEVER contain the password: %q", cands[0].Proof)
	}
	summaryBytes, err := os.ReadFile(filepath.Join(out, "msf-auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(summaryBytes), "secretpass") {
		t.Fatal("msf-auth.json must NEVER contain the password")
	}
	cap := msfReadCapture(t, capPath)
	// The password travels ONLY inside the .rc file (which the
	// fake dumps) — it must never appear in the argv line.
	for _, line := range strings.Split(cap, "\n") {
		if strings.HasPrefix(line, "argv:") && strings.Contains(line, "secretpass") {
			t.Fatalf("password must never reach argv: %q", line)
		}
	}
	// The .rc dump proves the credentials reached msfconsole
	// through the file, not argv.
	if !strings.Contains(cap, "set USERNAME testuser") || !strings.Contains(cap, "set PASSWORD secretpass") {
		t.Fatalf("fake .rc dump must carry the credentials via set lines, capture:\n%s", cap)
	}
	// The temp .rc must be removed after the run.
	for _, line := range strings.Split(cap, "\n") {
		if strings.HasPrefix(line, "argv: -q -r ") {
			rcPath := strings.TrimSpace(strings.TrimPrefix(line, "argv: -q -r "))
			if _, err := os.Stat(rcPath); !os.IsNotExist(err) {
				t.Fatalf(".rc file %s must be removed after the run", rcPath)
			}
		}
	}
}

const msfCheckVulnCanned = "[*] 192.0.2.1:80 - The target appears to be vulnerable.\n" +
	"[+] 192.0.2.1:80 - CheckCode: Vulnerable\n" +
	"[*] Auxiliary module execution completed\n"

func TestMSFCheckFake(t *testing.T) {
	msfSkipLinuxFake(t)
	msfFakeToolsDir(t, msfCheckVulnCanned)
	code, sig, skips := RunMSFCheck(msfScope("192.0.2.1"), "exploit/linux/http/test_module", "192.0.2.1", 80, "", t.TempDir())
	if len(skips) != 0 {
		t.Fatalf("fake check must not report skips: %v", skips)
	}
	if code != msfCheckVulnerable {
		t.Fatalf("want Vulnerable, got %q (signal %q)", code, sig)
	}
}

func TestMSFCheckSafeFake(t *testing.T) {
	msfSkipLinuxFake(t)
	msfFakeToolsDir(t, "[+] 192.0.2.1:80 - CheckCode: Safe\n")
	code, _, skips := RunMSFCheck(msfScope("192.0.2.1"), "exploit/linux/http/test_module", "192.0.2.1", 80, "", t.TempDir())
	if len(skips) != 0 {
		t.Fatalf("fake check must not report skips: %v", skips)
	}
	if code != msfCheckSafe {
		t.Fatalf("want Safe, got %q", code)
	}
}

// msfCheckNoCheckCanned is a realistic msfconsole fragment
// for a module that ran but has no check (exploit/multi/handler):
// the .rc's MSF-MODULE echo marker is present (the script
// reached the module and `use` succeeded - no load failure),
// but there is no CheckCode line and no aux-done line.
// FIXTURE derived from code analysis (the .rc builder +
// msfAuxDoneRe + the live failure message), NOT from a live
// capture - the exact live lines are still to be confirmed
// on the laptop (see TestMSFCheckLiveLocalhost).
const msfCheckNoCheckCanned = "MSF-MODULE exploit/multi/handler\n" +
	"[*] Using configured payload generic/shell_reverse_tcp\n"

func TestMSFCheckNoCheckFake(t *testing.T) {
	msfSkipLinuxFake(t)
	msfFakeToolsDir(t, msfCheckNoCheckCanned)
	code, _, skips := RunMSFCheck(msfScope("127.0.0.1"), "exploit/multi/handler", "127.0.0.1", 9, "", t.TempDir())
	if len(skips) != 0 {
		t.Fatalf("no-check module must not report skips: %v", skips)
	}
	if code != msfCheckUnknown {
		t.Fatalf("no-check module must be Unknown, got %q", code)
	}
}

const msfExploitCanned = "[*] 192.0.2.1:80 - The target appears to be vulnerable.\n" +
	"[+] 192.0.2.1:80 - CheckCode: Vulnerable\n" +
	"Active sessions\n" +
	"===============\n" +
	"\n" +
	"  Id  Name  Type                Information  Connection\n" +
	"  --  ----  ----                -----------  ----------\n" +
	"  1         meterpreter x64/linux  uid=0 @ host  192.0.2.1:4444 -> 192.0.2.1:80\n" +
	"[*] Auxiliary module execution completed\n"

func TestMSFExploitFake(t *testing.T) {
	msfSkipLinuxFake(t)
	capPath := msfFakeToolsDir(t, msfExploitCanned)
	out := t.TempDir()
	cands := []core.Candidate{{ID: "EV-001", Module: "inj_sqli", URL: "http://192.0.2.1/search?q=1", Proof: "magic:sqli sha256:abc param=q"}}
	newCands, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-001", "exploit/linux/http/test_module", "", "", out, nil, true)
	if len(skips) != 0 {
		t.Fatalf("fake exploit must not report skips: %v", skips)
	}
	if len(newCands) != 1 {
		t.Fatalf("want 1 session candidate, got %d", len(newCands))
	}
	if newCands[0].Severity != "High" || newCands[0].Confidence != "High" {
		t.Fatalf("session candidate shape wrong: %+v", newCands[0])
	}
	if !strings.Contains(newCands[0].Proof, "check=Vulnerable") || !strings.Contains(newCands[0].Proof, "session=meterpreter") {
		t.Fatalf("session proof must carry check + session: %q", newCands[0].Proof)
	}
	// The target candidate is annotated in place (check result).
	if !strings.Contains(cands[0].Proof, "check=Vulnerable") {
		t.Fatalf("target candidate must be annotated with the check: %q", cands[0].Proof)
	}
	cap := msfReadCapture(t, capPath)
	if !strings.Contains(cap, "exploit -z") {
		t.Fatalf("fake .rc dump must contain `exploit -z`, capture:\n%s", cap)
	}
	if !strings.Contains(cap, "sessions -K") {
		t.Fatalf("fake .rc dump must contain `sessions -K` (kill immediately), capture:\n%s", cap)
	}
	if strings.Count(cap, "argv: -q -r ") != 2 {
		t.Fatalf("want exactly 2 msfconsole invocations (check + exploit), capture:\n%s", cap)
	}
}

func TestMSFExploitCheckSafeFake(t *testing.T) {
	msfSkipLinuxFake(t)
	capPath := msfFakeToolsDir(t, "[+] 192.0.2.1:80 - CheckCode: Safe\n")
	out := t.TempDir()
	cands := []core.Candidate{{ID: "EV-001", Module: "inj_sqli", URL: "http://192.0.2.1/search?q=1", Proof: "magic:sqli sha256:abc param=q"}}
	newCands, _, skips := RunMSFExploit(msfScope("192.0.2.1"), cands, "EV-001", "exploit/linux/http/test_module", "", "", out, nil, true)
	if len(newCands) != 0 {
		t.Fatalf("Safe check must yield 0 session candidates, got %d", len(newCands))
	}
	if len(skips) == 0 {
		t.Fatal("Safe check must report a skip (fail-closed, no exploit run)")
	}
	cap := msfReadCapture(t, capPath)
	if strings.Contains(cap, "exploit -z") {
		t.Fatalf("Safe check must NEVER run `exploit -z`, capture:\n%s", cap)
	}
	if strings.Count(cap, "argv: -q -r ") != 1 {
		t.Fatalf("Safe check must run exactly 1 msfconsole invocation (check only), capture:\n%s", cap)
	}
	// The target candidate still gets the check annotation.
	if !strings.Contains(cands[0].Proof, "check=Safe") {
		t.Fatalf("target candidate must be annotated with the Safe check: %q", cands[0].Proof)
	}
}

// --- reconfirm ---

func TestMSFReconfirmFake(t *testing.T) {
	msfSkipLinuxFake(t)
	msfFakeToolsDir(t, msfScannerCanned)
	signal := "Server: Apache/2.4.41 (Ubuntu)"
	hash := msfProofHash(signal)
	cd := core.Candidate{
		ID:     "EV-MSF-001",
		Module: "tools_msf",
		Proof:  "msf:auxiliary/scanner/http/http_version sha256:" + hash + " host=192.0.2.1 port=80 signal=" + signal,
	}
	ok, reason := ReconfirmMSF(msfScope("192.0.2.1"), cd)
	if !ok {
		t.Fatalf("same signal must re-confirm: %s", reason)
	}
	// A different signal hash must reject.
	cd.Proof = "msf:auxiliary/scanner/http/http_version sha256:deadbeef host=192.0.2.1 port=80 signal=other"
	ok, _ = ReconfirmMSF(msfScope("192.0.2.1"), cd)
	if ok {
		t.Fatal("changed signal must reject")
	}
	// Auth candidates cannot re-confirm without credentials.
	cd.Proof = "msf:auxiliary/scanner/ssh/ssh_login sha256:" + hash + " host=192.0.2.1 port=22 user=testuser"
	ok, reason = ReconfirmMSF(msfScope("192.0.2.1"), cd)
	if ok {
		t.Fatal("auth candidate must not re-confirm without credentials")
	}
	if !strings.Contains(reason, "msf-user") {
		t.Fatalf("auth reject reason must name the missing credentials: %q", reason)
	}
	// A proof without module/host/sha256 cannot re-confirm.
	cd.Proof = "nothing useful here"
	ok, _ = ReconfirmMSF(msfScope("192.0.2.1"), cd)
	if ok {
		t.Fatal("proof without tokens must reject")
	}
}

func TestMSFReconfirmCheckFake(t *testing.T) {
	msfSkipLinuxFake(t)
	msfFakeToolsDir(t, msfCheckVulnCanned)
	signal := "CheckCode: Vulnerable"
	hash := msfProofHash(signal)
	cd := core.Candidate{
		ID:     "EV-MSF-002",
		Module: "tools_msf",
		Proof:  "msf:exploit/linux/http/test_module sha256:" + hash + " host=192.0.2.1 port=80 check=Vulnerable",
	}
	ok, reason := ReconfirmMSF(msfScope("192.0.2.1"), cd)
	if !ok {
		t.Fatalf("Vulnerable check must re-confirm: %s", reason)
	}
}

// --- live tests (laptop only; skip on the VM) ---

func TestMSFScannerLiveLocalhost(t *testing.T) {
	msfSkipIfMissing(t)
	// The http_version scanner only runs for ports in its set
	// (80/443/8080/8443/3000), so the test server must listen
	// on one of them — 3000, the least likely to be busy. A
	// busy port skips the test (it is an environment limit,
	// not a runner failure).
	l, err := net.Listen("tcp", "127.0.0.1:3000")
	if err != nil {
		t.Skipf("port 3000 busy — live scanner test needs it: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestServer/1.0")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	out := t.TempDir()
	// Inventory points at the local server; the http_version
	// scanner runs against it. The test asserts the run
	// completes (Ran) — the version signal itself is a bonus,
	// not the assertion (the module may not report a Go
	// server's version line).
	cands, summary, skips := RunMSFScanners(msfScope("127.0.0.1"), discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{{URL: srv.URL}}}, out, true, nil)
	for _, sk := range skips {
		if strings.Contains(sk, "not installed") || strings.Contains(sk, "WSL") {
			t.Fatalf("live test must not skip on missing binary: %v", skips)
		}
	}
	if summary["ran"] != true {
		t.Fatalf("live scanner run must report ran=true: %+v skips=%v", summary, skips)
	}
	_ = cands
}

func TestMSFCheckLiveLocalhost(t *testing.T) {
	msfSkipIfMissing(t)
	// exploit/multi/handler exists in every msf install but
	// implements no check — the run must complete with
	// Unknown (not an error, not a hang). This proves the
	// .rc + msfconsole path works live on the laptop.
	code, _, skips := RunMSFCheck(msfScope("127.0.0.1"), "exploit/multi/handler", "127.0.0.1", 9, "", t.TempDir())
	if len(skips) != 0 {
		t.Fatalf("live check must not report skips: %v", skips)
	}
	if code != msfCheckUnknown {
		t.Fatalf("handler has no check — want Unknown, got %q", code)
	}
}
