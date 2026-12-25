// Batch 8 service-enum tests (wire-all Phase 2).
//
// Live tests skip when the binary is missing (VM) and run on the
// laptop. Fake-binary tests run everywhere the resolver can see
// the fake: all 15 Batch 8 tools are Linux-only, so on Windows
// they resolve through WSL and the fake-binary tests skip there
// (the live tests cover the laptop path instead).
//
// Helpers here are Batch 8-local (b8* prefix) so they cannot
// collide with the tree's existing test helpers (testScope,
// hostScope, neutraliseToolsEnv, skipIfWSLResolves, b5*).
package external

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// b8PlantFake writes a fake binary for name into dir: a shell
// script (exec bit) + a .bat (CRLF, Batch 3 convention). The fake
// appends "argv: ..." and its stdin to $B8_CAPTURE, then serves
// $B8_CANNED to stdout. Consuming stdin matters: bbqsql's menu
// driver feeds "5\n99\n", and a fake that never reads stdin
// would leave the writer blocked.
func b8PlantFake(t *testing.T, dir, name string) {
	t.Helper()
	sh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$B8_CAPTURE\"\n" +
		"cat >> \"$B8_CAPTURE\"\n" +
		"cat \"$B8_CANNED\"\n"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(sh), 0o755); err != nil {
		t.Fatalf("plant fake %s: %v", name, err)
	}
	bat := "@echo off\r\n" +
		"echo argv: %*>> \"%B8_CAPTURE%\"\r\n" +
		"type \"%B8_CANNED%\"\r\n" +
		"exit /b 0\r\n"
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(bat), 0o644); err != nil {
		t.Fatalf("plant fake %s.bat: %v", name, err)
	}
}

// b8FakeToolsDir plants fakes for names, serves canned as their
// output, and points the resolver at the fake dir. Returns the
// capture file path (argv + stdin per run).
func b8FakeToolsDir(t *testing.T, canned string, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		b8PlantFake(t, dir, name)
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
	t.Setenv("B8_CAPTURE", capturePath)
	t.Setenv("B8_CANNED", cannedPath)
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	return capturePath
}

// b8ReadCapture reads the fake-binary capture file.
func b8ReadCapture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("capture file %s not written — fake binary did not run: %v", path, err)
	}
	return string(data)
}

// b8SkipLinuxFake skips a Linux-only fake-binary test on Windows:
// the tool resolves through WSL there, so a PATH fake is never
// seen (the live test covers the laptop path instead).
func b8SkipLinuxFake(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("linux-tool fake-binary test: resolves via WSL on Windows; live test covers the laptop")
	}
}

// b8SkipIfMissing skips a live test when the binary is absent
// (VM): a live test must never fail for a missing tool.
func b8SkipIfMissing(t *testing.T, names ...string) {
	t.Helper()
	if _, skip := resolveLinuxTool(names...); skip != "" {
		t.Skipf("%s not installed here; live test needs the real binary: %s", strings.Join(names, "/"), skip)
	}
}

// b8Scope is a scope whose target is host.
func b8Scope(host string) *core.Scope {
	return &core.Scope{Target: host, InScope: []string{host}}
}

// b8Ports builds scanned port rows for host.
func b8Ports(host string, ports ...int) []discovery.PortResult {
	var out []discovery.PortResult
	for _, p := range ports {
		out = append(out, discovery.PortResult{Host: host, Port: p})
	}
	return out
}

// --- share-table parsing ---

const b8ShareTableCanned = `Sharename       Type      Comment
---------       ----      -------
IPC$            IPC       Remote IPC
ADMIN$          Disk      Remote Admin
C$              Disk      Default share
DATA            Disk      Team files
`

const b8SmbmapCanned = `IP Address: 192.0.2.10
IPC$                NO ACCESS       Remote IPC
ADMIN$              READ ONLY       Remote Admin
C$                  READ, WRITE     Default share
DATA                READ ONLY       Data
`

// --- SNMP parsing ---

const b8OnesixtyoneCanned = `192.0.2.10 [public] Linux 4.15.0
192.0.2.10 [private] Linux 4.15.0
scanning 192.0.2.10, no community found here
`

const b8SnmpwalkCanned = `SNMPv2-MIB::sysDescr.0 = STRING: Linux lab-host 5.15.0-91-generic
SNMPv2-MIB::sysObjectID.0 = OID: NET-SNMP-MIB::netSnmpAgentOIDs.10
SNMPv2-MIB::sysUpTime.0 = Timeticks: (123456) 0:20:34.56
SNMPv2-MIB::sysContact.0 = STRING: admin@example.com
SNMPv2-MIB::sysName.0 = STRING: lab-host
`

const b8SnmpcheckCanned = `System information:
Hostname : lab-host
Description : Linux lab-host 5.15.0-91-generic
Uptime : 0 days, 0:20:34
Domain : example.com
`

// --- SMTP parsing ---

const b8SwaksNoTLS = `=== Trying 192.0.2.10:25...
<-  220 mail.example.com ESMTP
->  EHLO shikari
<-  250-mail.example.com
<-  250-8BITMIME
<-  250 AUTH PLAIN LOGIN
=== Connection closed ===
`

const b8SwaksRelay = `=== Trying 192.0.2.10:25...
<-  220 mail.example.com ESMTP
->  EHLO shikari
<-  250-mail.example.com
<-  250-STARTTLS
<-  250 AUTH PLAIN LOGIN
->  MAIL FROM:<shikari-probe@example.invalid>
<-  250 OK
->  RCPT TO:<hunter@example.com>
<-  250 OK
=== Connection closed ===
`

func TestB8ParseSwaksTranscript(t *testing.T) {
	tr := parseSwaksTranscript(b8SwaksNoTLS)
	if tr.startTLSOffered {
		t.Fatalf("no-TLS transcript must not report STARTTLS")
	}
	if len(tr.authMechs) != 2 || tr.authMechs[0] != "LOGIN" || tr.authMechs[1] != "PLAIN" {
		t.Fatalf("AUTH mechs wrong: %+v", tr.authMechs)
	}
	if tr.rcptAccepted {
		t.Fatalf("EHLO-only transcript must not report RCPT accepted")
	}
	tr = parseSwaksTranscript(b8SwaksRelay)
	if !tr.startTLSOffered {
		t.Fatalf("relay transcript must report STARTTLS")
	}
	if !tr.rcptAccepted || tr.rcptCode != "250" {
		t.Fatalf("relay transcript must report RCPT 250, got %+v", tr)
	}
}

// --- responder parsing ---

const b8ResponderCanned = `[+] Listening for events...
[LLMNR] Received name query for 'fileserver' from 192.0.2.20
[NBT-NS] Received name query for 'WORKSTATION' from 192.0.2.20
[mDNS] Received query for 'printer.local' from 192.0.2.21
[LLMNR] Received name query for 'fileserver' from 192.0.2.20
`

// --- ports.json loader + port gates ---

func TestB8LoadOpenPorts(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOpenPorts(dir); err == nil {
		t.Fatalf("missing ports.json must error")
	}
	doc := map[string]any{"target": "example.com", "ports": []map[string]any{{"host": "example.com", "port": 445}}, "scanned": true}
	data, _ := json.Marshal(doc)
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "discovery", "ports.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	ports, scanned, err := LoadOpenPorts(dir)
	if err != nil || !scanned || len(ports) != 1 || ports[0].Port != 445 {
		t.Fatalf("scanned doc wrong: ports=%+v scanned=%v err=%v", ports, scanned, err)
	}
	// Unscanned doc: not an error, scanned=false.
	doc["scanned"] = false
	data, _ = json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, "discovery", "ports.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, scanned, err := LoadOpenPorts(dir); err != nil || scanned {
		t.Fatalf("unscanned doc must load with scanned=false, got scanned=%v err=%v", scanned, err)
	}
}

func TestB8SvcHostsOrSkip(t *testing.T) {
	scope := b8Scope("example.com")
	if _, reason := svcHostsOrSkip(b8Ports("example.com", 25), false, scope, svcSMTPPorts, "SMTP", "25/587"); reason == "" || !strings.Contains(reason, "scanned=false") {
		t.Fatalf("unscanned must give the scanned=false reason, got %q", reason)
	}
	if _, reason := svcHostsOrSkip(b8Ports("example.com", 80), true, scope, svcSMTPPorts, "SMTP", "25/587"); reason == "" || !strings.Contains(reason, "no open SMTP ports") {
		t.Fatalf("no SMB port must give the no-open-ports reason, got %q", reason)
	}
	// Out-of-scope host in ports.json never reaches a tool.
	hosts, reason := svcHostsOrSkip(b8Ports("evil.example", 25), true, scope, svcSMTPPorts, "SMTP", "25/587")
	if reason == "" || len(hosts) != 0 {
		t.Fatalf("out-of-scope host must be filtered, got hosts=%+v reason=%q", hosts, reason)
	}
	hosts, reason = svcHostsOrSkip(b8Ports("example.com", 25), true, scope, svcSMTPPorts, "SMTP", "25/587")
	if reason != "" || len(hosts) != 1 {
		t.Fatalf("in-scope SMTP host must pass, got hosts=%+v reason=%q", hosts, reason)
	}
}

// --- gates (no binaries needed: gated runners return first) ---

// --- fake-binary e2e (Linux only) ---

func TestB8SwaksFakeNoStartTLS(t *testing.T) {
	b8SkipLinuxFake(t)
	capPath := b8FakeToolsDir(t, b8SwaksNoTLS, "swaks")
	out := t.TempDir()
	cands, _, reasons := RunSwaks(b8Scope("example.com"), b8Ports("example.com", 25), true, true, false, "", out, nil)
	if len(reasons) != 0 {
		t.Fatalf("fake run must not report reasons: %v", reasons)
	}
	if len(cands) != 1 || !strings.Contains(cands[0].Proof, "verdict=no-starttls") {
		t.Fatalf("want 1 no-starttls candidate, got %+v", cands)
	}
	if cands[0].CWE != "CWE-319" {
		t.Fatalf("no-starttls candidate must be CWE-319, got %q", cands[0].CWE)
	}
	if !strings.Contains(b8ReadCapture(t, capPath), "--quit-after EHLO") {
		t.Fatalf("EHLO probe must quit after EHLO, capture:\n%s", b8ReadCapture(t, capPath))
	}
}

func TestB8SwaksFakeRelay(t *testing.T) {
	b8SkipLinuxFake(t)
	b8FakeToolsDir(t, b8SwaksRelay, "swaks")
	out := t.TempDir()
	// Lane suitefix-C: recipient must be EXTERNAL to the scope
	// target — RCPT acceptance for the target's own domain is
	// normal mail acceptance, not open relay (batch05 rule in
	// RunSwaks); hunter@example.com could never mint relay.
	cands, summary, reasons := RunSwaks(b8Scope("example.com"), b8Ports("example.com", 25), true, true, true, "hunter@external.example", out, nil)
	if len(reasons) != 0 {
		t.Fatalf("fake run must not report reasons: %v", reasons)
	}
	// Canned transcript offers STARTTLS (no no-starttls
	// candidate) and answers 250 to RCPT (one relay candidate).
	if len(cands) != 1 || !strings.Contains(cands[0].Proof, "verdict=relay") {
		t.Fatalf("want 1 relay candidate, got %+v", cands)
	}
	if cands[0].Severity != "Medium" {
		t.Fatalf("relay candidate must be Medium, got %q", cands[0].Severity)
	}
	if !strings.Contains(cands[0].Proof, "relay-to-sha256:"+b8ProofHash("hunter@external.example")) {
		t.Fatalf("relay proof must carry the recipient sha256, not the address: %s", cands[0].Proof)
	}
	if strings.Contains(cands[0].Proof, "hunter@external.example") {
		t.Fatalf("relay proof must never contain the mailbox itself: %s", cands[0].Proof)
	}
	if summary["relay_to_sha256"] != b8ProofHash("hunter@external.example") {
		t.Fatalf("summary relay_to_sha256 wrong: %+v", summary)
	}
}

// --- live-localhost (skip honestly without the binary) ---

func TestB8SwaksLiveLocalhost(t *testing.T) {
	b8SkipIfMissing(t, "swaks")
	out := t.TempDir()
	cands, _, _ := RunSwaks(b8Scope("127.0.0.1"), b8Ports("127.0.0.1", 25), true, true, false, "", out, nil)
	if len(cands) != 0 {
		t.Fatalf("localhost has no SMTP server; want 0 candidates, got %d", len(cands))
	}
}
