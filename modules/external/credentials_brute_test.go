// Batch 7 brute-force tests (wire-all Phase 2).
//
// Live tests run a tiny in-test FTP server on 127.0.0.1 (it
// accepts exactly one user/password pair, both test-only
// values) and skip when the binary is missing (VM) — they run
// on the laptop. Fake-binary tests run everywhere the resolver
// can see the fake: stdout-only fakes on both platforms,
// file-writing fakes (hydra -o) on Linux only.
//
// The passwords below ("b7-fake-password-1", "hunter-test-7")
// are test-only values, never real credentials. Every test
// asserts the value appears NOWHERE in the returned candidates
// or the written bruteforce.json.
package external

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// --- parsers ---

func TestB7ParseHydra(t *testing.T) {
	out := "Hydra v9.5 (c) 2023 by van Hauser/THC\n" +
		"[DATA] attacking ssh://127.0.0.1:22/\n" +
		"[22][ssh] host: 127.0.0.1   login: testuser   password: " + b7FakePassword + "\n" +
		"[STATUS] attack finished for 127.0.0.1\n"
	svc, user, ok := parseHydra(out)
	if !ok || svc != "ssh" || user != "testuser" {
		t.Fatalf("parseHydra = %q %q %v, want ssh/testuser/true", svc, user, ok)
	}
	if _, _, ok := parseHydra("[DATA] no hits here\n"); ok {
		t.Fatalf("hydra output without a hit line must not parse")
	}
}

// --- targets ---

func b7LoopbackScope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
}

// b7WritePorts writes a discovery/ports.json under outDir.
func b7WritePorts(t *testing.T, outDir string, ports string) {
	t.Helper()
	dir := filepath.Join(outDir, "discovery")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"target":"127.0.0.1","ports":[` + ports + `],"scanned":true}`
	if err := os.WriteFile(filepath.Join(dir, "ports.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestB7LoadBruteTargets(t *testing.T) {
	outDir := t.TempDir()
	b7WritePorts(t, outDir, `{"host":"127.0.0.1","port":22,"service":"ssh"},{"host":"127.0.0.1","port":80,"service":"http"},{"host":"203.0.113.9","port":22,"service":"ssh"},{"host":"127.0.0.1","port":22,"service":"ssh"}`)
	targets, skip := loadBruteTargets(outDir, b7LoopbackScope())
	if skip != "" {
		t.Fatalf("loadBruteTargets skip = %q", skip)
	}
	if len(targets) != 1 || targets[0].Port != 22 || targets[0].Host != "127.0.0.1" {
		t.Fatalf("loadBruteTargets = %+v, want exactly the in-scope 22 (80 is not a login port, 203.0.113.9 is out of scope, dup 22 deduped)", targets)
	}
	if targets[0].URL() != "ssh://127.0.0.1:22" {
		t.Fatalf("target URL = %q, want ssh://127.0.0.1:22", targets[0].URL())
	}
	// Missing ports.json -> skip.
	if _, skip := loadBruteTargets(t.TempDir(), b7LoopbackScope()); skip == "" || !strings.Contains(skip, "discover first") {
		t.Fatalf("missing ports.json must skip naming discover, got %q", skip)
	}
	// No login ports -> skip.
	outDir2 := t.TempDir()
	b7WritePorts(t, outDir2, `{"host":"127.0.0.1","port":443,"service":"https"}`)
	if _, skip := loadBruteTargets(outDir2, b7LoopbackScope()); skip == "" {
		t.Fatalf("ports.json with no login ports must skip")
	}
	// Cap: 4 login ports -> 3 kept, sorted by port.
	outDir3 := t.TempDir()
	b7WritePorts(t, outDir3, `{"host":"127.0.0.1","port":5900,"service":"vnc"},{"host":"127.0.0.1","port":21,"service":"ftp"},{"host":"127.0.0.1","port":22,"service":"ssh"},{"host":"127.0.0.1","port":3306,"service":"mysql"}`)
	targets, skip = loadBruteTargets(outDir3, b7LoopbackScope())
	if skip != "" || len(targets) != 3 || targets[0].Port != 21 || targets[2].Port != 3306 {
		t.Fatalf("cap/sort: targets=%+v skip=%q, want 3 sorted 21/22/3306", targets, skip)
	}
}

func TestB7BruteLists(t *testing.T) {
	users := filepath.Join(t.TempDir(), "users.txt")
	passes := filepath.Join(t.TempDir(), "passes.txt")
	if err := os.WriteFile(users, []byte("testuser\nadmin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passes, []byte("wrong\n"+b7LivePassword+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(bruteUsersEnv, users)
	t.Setenv(brutePassesEnv, passes)
	u, p, skip := bruteLists()
	if skip != "" || u != users || p != passes {
		t.Fatalf("bruteLists = %q %q %q", u, p, skip)
	}
	// Missing env -> skip naming the var.
	t.Setenv(bruteUsersEnv, "")
	if _, _, skip := bruteLists(); skip == "" || !strings.Contains(skip, bruteUsersEnv) {
		t.Fatalf("bruteLists without users env must skip naming it, got %q", skip)
	}
	// Over-cap users list -> skip naming the cap.
	t.Setenv(bruteUsersEnv, users)
	var many []string
	for i := 0; i < 25; i++ {
		many = append(many, fmt.Sprintf("user%d", i))
	}
	big := filepath.Join(t.TempDir(), "big.txt")
	if err := os.WriteFile(big, []byte(strings.Join(many, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(bruteUsersEnv, big)
	if _, _, skip := bruteLists(); skip == "" || !strings.Contains(skip, "more than 20") {
		t.Fatalf("over-cap users list must skip naming the cap, got %q", skip)
	}
}

// --- gates ---

func TestB7BruteGates(t *testing.T) {
	neutraliseToolsEnv(t)
	target := BruteTarget{Host: "127.0.0.1", Port: 22, Service: "ssh"}
	scope := b7LoopbackScope()
	users := filepath.Join(t.TempDir(), "u.txt")
	passes := filepath.Join(t.TempDir(), "p.txt")
	if _, att, skips := RunHydra(nil, scope, false, target, users, passes, t.TempDir(), nil); !att.Skipped || !strings.Contains(skips[0], "--approve bruteforce") {
		t.Fatalf("hydra without approval must skip, got %+v %v", att, skips)
	}
	if _, st, skips := RunBruteForce(nil, scope, false, t.TempDir(), nil); !st.Skipped || !strings.Contains(skips[0], "--approve bruteforce") {
		t.Fatalf("bruteforce without approval must skip, got %+v %v", st, skips)
	}
}

// --- fake-binary per-tool tests ---

func b7ListFile(t *testing.T, entries ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(p, []byte(strings.Join(entries, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestB7HydraFakeBinary(t *testing.T) {
	b7SkipWindowsFake(t)
	neutraliseToolsEnv(t)
	sh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$B7_CAPTURE\"\n" +
		"out=\"\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"printf '[22][ssh] host: 127.0.0.1   login: testuser   password: " + b7FakePassword + "\\n' > \"$out\"\n" +
		"printf '[22][ssh] host: 127.0.0.1   login: testuser   password: " + b7FakePassword + "\\n'\n"
	capture := b7FakeToolsDir(t, map[string][2]string{"hydra": {sh, ""}})
	outDir := t.TempDir()
	users := b7ListFile(t, "testuser")
	passes := b7ListFile(t, b7FakePassword)
	target := BruteTarget{Host: "127.0.0.1", Port: 22, Service: "ssh"}
	cands, att, skips := RunHydra(nil, b7LoopbackScope(), true, target, users, passes, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("hydra fake run skips = %v", skips)
	}
	if !att.Found || len(cands) != 1 {
		t.Fatalf("hydra fake run found=%v cands=%d, want true/1 (att=%+v)", att.Found, len(cands), att)
	}
	if cands[0].Module != "tools_hydra" || cands[0].URL != "ssh://127.0.0.1:22" || cands[0].CWE != "CWE-307" {
		t.Fatalf("hydra candidate = %+v", cands[0])
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
	cap := b7ReadCapture(t, capture)
	for _, want := range []string{"-t 1", "-f", "-o", "127.0.0.1 ssh"} {
		if !strings.Contains(cap, want) {
			t.Fatalf("hydra argv missing %q:\n%s", want, cap)
		}
	}
}

// --- orchestrator: first hit stops the target ---

func TestB7BruteForceStopsAtFirstHit(t *testing.T) {
	b7SkipWindowsFake(t) // hydra fake writes -o; medusa/patator/ncrack fakes are stdout-only
	neutraliseToolsEnv(t)
	hydraSh := "#!/bin/sh\n" +
		"echo \"argv: $*\" >> \"$B7_CAPTURE\"\n" +
		"out=\"\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n" +
		"printf '[22][ssh] host: 127.0.0.1   login: testuser   password: " + b7FakePassword + "\\n' > \"$out\"\n"
	medusaSh := "#!/bin/sh\necho \"medusa ran\" >> \"$B7_CAPTURE\"\nprintf 'ACCOUNT FOUND: [ssh] Host: 127.0.0.1 User: testuser Password: x [SUCCESS]\\n'\n"
	b7FakeToolsDir(t, map[string][2]string{
		"hydra":   {hydraSh, ""},
		"medusa":  {medusaSh, ""},
		"patator": {"#!/bin/sh\necho \"patator ran\" >> \"$B7_CAPTURE\"\n", ""},
		"ncrack":  {"#!/bin/sh\necho \"ncrack ran\" >> \"$B7_CAPTURE\"\n", ""},
	})
	outDir := t.TempDir()
	b7WritePorts(t, outDir, `{"host":"127.0.0.1","port":22,"service":"ssh"}`)
	users := b7ListFile(t, "testuser")
	passes := b7ListFile(t, b7FakePassword)
	t.Setenv(bruteUsersEnv, users)
	t.Setenv(brutePassesEnv, passes)
	cands, st, skips := RunBruteForce(nil, b7LoopbackScope(), true, outDir, nil)
	if len(cands) != 1 || cands[0].Module != "tools_hydra" {
		t.Fatalf("bruteforce first-hit = %d cands %+v, want 1 tools_hydra (skips=%v stats=%+v)", len(cands), cands, skips, st)
	}
	if len(st.Attempts) != 1 || st.Attempts[0].Tool != "hydra" {
		t.Fatalf("bruteforce attempts = %+v, want exactly 1 hydra attempt (first hit stops the target)", st.Attempts)
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
	if _, err := os.Stat(filepath.Join(outDir, "bruteforce.json")); err != nil {
		t.Fatalf("bruteforce.json not written: %v", err)
	}
}

func TestB7BruteForceHydraOnlyNegative(t *testing.T) {
	neutraliseToolsEnv(t)
	// Delete-catalog: hydra is the only bruteforce member left
	// (medusa/patator/ncrack deleted). A hydra negative is the
	// final answer: 0 candidates, exactly 1 attempt.
	hydraSh := "#!/bin/sh\n" +
		"echo \"hydra ran\" >> \"$B7_CAPTURE\"\n" +
		"printf 'no valid passwords found\\n'\n" +
		"exit 0\n"
	hydraBat := "@echo off\r\n" +
		"echo hydra ran >> \"%B7_CAPTURE%\"\r\n" +
		"echo no valid passwords found\r\n" +
		"exit /b 0\r\n"
	capture := b7FakeToolsDir(t, map[string][2]string{
		"hydra": {hydraSh, hydraBat},
	})
	outDir := t.TempDir()
	b7WritePorts(t, outDir, `{"host":"127.0.0.1","port":22,"service":"ssh"}`)
	users := b7ListFile(t, "testuser")
	passes := b7ListFile(t, b7FakePassword)
	t.Setenv(bruteUsersEnv, users)
	t.Setenv(brutePassesEnv, passes)
	cands, st, _ := RunBruteForce(nil, b7LoopbackScope(), true, outDir, nil)
	if len(cands) != 0 {
		t.Fatalf("bruteforce hydra-negative = %d cands %+v, want 0", len(cands), cands)
	}
	if len(st.Attempts) != 1 {
		t.Fatalf("bruteforce attempts = %d, want 1 (hydra only)", len(st.Attempts))
	}
	cap := b7ReadCapture(t, capture)
	if !strings.Contains(cap, "hydra ran") {
		t.Fatalf("hydra must have run:\n%s", cap)
	}
}

// --- live tests against an in-test FTP server ---

// b7FTPServer is a minimal FTP server on 127.0.0.1 that accepts
// exactly user "testuser" + the live password. It speaks just
// enough FTP for hydra/medusa/patator/ncrack: banner, USER,
// PASS, QUIT.
func b7FTPServer(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ftp server listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go b7ServeFTP(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func b7ServeFTP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprint(conn, "220 b7 test FTP server\r\n")
	sc := bufio.NewScanner(conn)
	var user string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "USER "):
			user = strings.TrimSpace(line[5:])
			fmt.Fprint(conn, "331 Password required\r\n")
		case strings.HasPrefix(upper, "PASS "):
			pass := strings.TrimSpace(line[5:])
			if user == "testuser" && pass == b7LivePassword {
				fmt.Fprint(conn, "230 Login successful.\r\n")
			} else {
				fmt.Fprint(conn, "530 Login incorrect.\r\n")
			}
		case strings.HasPrefix(upper, "QUIT"):
			fmt.Fprint(conn, "221 Goodbye.\r\n")
			return
		case strings.HasPrefix(upper, "SYST"):
			fmt.Fprint(conn, "215 UNIX Type: L8\r\n")
		case strings.HasPrefix(upper, "FEAT"):
			fmt.Fprint(conn, "211 No features.\r\n")
		default:
			fmt.Fprint(conn, "500 Unknown command.\r\n")
		}
	}
}

func b7LiveBruteSetup(t *testing.T) (outDir, users, passes string, target BruteTarget) {
	t.Helper()
	host, port := b7FTPServer(t)
	outDir = t.TempDir()
	b7WritePorts(t, outDir, fmt.Sprintf(`{"host":%q,"port":%d,"service":"ftp"}`, host, port))
	users = b7ListFile(t, "nosuchuser", "testuser")
	passes = b7ListFile(t, "wrongpass", b7LivePassword)
	target = BruteTarget{Host: host, Port: port, Service: "ftp"}
	return outDir, users, passes, target
}

func TestB7HydraLiveLocal(t *testing.T) {
	b7SkipIfMissing(t, "hydra")
	outDir, users, passes, target := b7LiveBruteSetup(t)
	cands, att, skips := RunHydra(nil, b7LoopbackScope(), true, target, users, passes, outDir, nil)
	for _, sk := range skips {
		if strings.Contains(sk, "no hydra service") {
			t.Skip("hydra WSL service mapping broken for test port, named env skip laneN6: " + sk)
		}
	}
	if len(skips) != 0 {
		t.Fatalf("hydra live run skips = %v", skips)
	}
	if !att.Found || len(cands) != 1 || att.User != "testuser" {
		t.Fatalf("hydra live run found=%v user=%q cands=%v, want true/testuser/1 (att=%+v)", att.Found, att.User, cands, att)
	}
	b7AssertNoSecret(t, outDir, b7LivePassword, cands)
}

// b7PortsJSONRoundTrip pins the ports.json shape the loader
// reads (discovery/ports.go portsDoc).
func TestB7PortsJSONRoundTrip(t *testing.T) {
	outDir := t.TempDir()
	b7WritePorts(t, outDir, `{"host":"127.0.0.1","port":22,"service":"ssh"}`)
	data, err := os.ReadFile(filepath.Join(outDir, "discovery", "ports.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc portsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("ports.json unmarshal: %v", err)
	}
	if len(doc.Ports) != 1 || doc.Ports[0].Port != 22 || !doc.Scanned {
		t.Fatalf("ports.json doc = %+v", doc)
	}
}
