package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// NEXT20: managed argv pins -auth=false/-duc/-json -o/-pi,
// like every other interactsh argv in the tree.
func TestNext20ManagedArgv(t *testing.T) {
	argv := managedOASTArgv("interactsh-client", "/home/x/config/oast-interactions.jsonl")
	joined := strings.Join(argv, " ")
	for _, want := range []string{"-auth=false", "-duc", "-json", "-o /home/x/config/oast-interactions.jsonl", "-pi 5", "-n 1", "-v"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q missing %q", joined, want)
		}
	}
}

// NEXT20: log token search folds DNS 0x20 case.
func TestNext20LogContainsTokenCaseFold(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oast-client.log")
	_ = os.WriteFile(p, []byte("[SHikARi-sETUP-ABC123.payload] Received DNS interaction (AAAA) from 1.2.3.4\n"), 0o600)
	if !oastLogContainsToken(p, "shikari-setup-abc123") {
		t.Fatal("case-mangled token must match")
	}
	if oastLogContainsToken(p, "shikari-setup-zzz999") {
		t.Fatal("absent token must not match")
	}
}

// NEXT20: pending dead managed spawn is named, not generic
// "not configured".
func TestNext20SignalNamesDeadPendingClient(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, &oastClientState{PID: 999999, LogPath: "x.log"}, "")
	old := oastProcessAlive
	oastProcessAlive = func(pid int) bool { return false }
	t.Cleanup(func() { oastProcessAlive = old })
	sig := oastSignal(home, false)
	if sig.Status != "FAIL" || !strings.Contains(sig.Detail, "died before registering") || !strings.Contains(sig.Detail, "degraded") {
		t.Fatalf("sig=%+v want named dead-pending FAIL", sig)
	}
}

// NEXT20 auto-retry: first spawn exits, second registers.
func TestNext20AutoRestartRetriesOnce(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	t.Setenv("SHIKARI_OAST_AUTOSTART", "")
	home := wave4Home(t, &oastClientState{PID: 1111, URL: "https://old.oast.fun"}, "https://old.oast.fun")
	var starts atomic.Int32
	oldAlive, oldStart, oldResolve := oastProcessAlive, oastStartManaged, oastResolveBinary
	oastProcessAlive = func(pid int) bool { return false }
	oastResolveBinary = func() (string, bool) { return "interactsh-client", true }
	oastStartManaged = func(home, binary string, timeout time.Duration) (oastClientState, error) {
		if starts.Add(1) == 1 {
			return oastClientState{}, errors.New("interactsh-client exited before printing a URL")
		}
		st := oastClientState{PID: 4242, URL: "https://newpayload.oast.fun",
			LogPath: filepath.Join(home, "config", "oast-client.log"), Started: time.Now().Format(time.RFC3339)}
		_ = saveOASTClientState(home, st)
		_ = writeOASTYAML(home, st.URL)
		return st, nil
	}
	t.Cleanup(func() { oastProcessAlive, oastStartManaged, oastResolveBinary = oldAlive, oldStart, oldResolve })
	sig := ensureManagedOAST(home, 5*time.Second)
	if starts.Load() != 2 || !sig.Restarted || sig.Status != "PASS" {
		t.Fatalf("starts=%d sig=%+v want retry-then-restarted PASS", starts.Load(), sig)
	}
	if !strings.Contains(sig.Detail, "auto-retry") {
		t.Fatalf("retry must be named: %+v", sig)
	}
}

// NEXT20 report section: distinct tokens, self-test separate,
// pending named, channel degraded carried.
func TestNext20ReportOASTSection(t *testing.T) {
	runDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(runDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	rows := strings.Join([]string{
		`{"token":"s1-aaa","class":"blind-oast","hunter":"detect-oast","method":"GET","endpoint":"http://127.0.0.1/api/fetch","param":"url","status":"pending"}`,
		`{"token":"s1-aaa","class":"blind-oast","hunter":"detect-oast","method":"GET","endpoint":"http://127.0.0.1/api/fetch","param":"url","status":"hit","rung":"http","protocol":"http"}`,
		`{"token":"s2-bbb","class":"blind-oast","hunter":"detect-oast","method":"GET","endpoint":"http://127.0.0.1/api/fetch","param":"url","status":"pending"}`,
		`{"token":"shikari-setup-ccc","class":"self-test","status":"hit","rung":"self-test"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "config", "oast-correlations.jsonl"), []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(runDir, "interactsh-client.json"),
		[]byte(`{"tool":"interactsh-client","channel":"managed-log","degraded":false,"reason":"managed-log harvest","callbacks":["http:abc"]}`), 0o600)
	m := &bundleModel{}
	loadReportSections(m, runDir)
	md := reportSectionsMD(m)
	for _, want := range []string{"## OAST callbacks", "2 distinct probe token(s)", "hit 1", "pending 1",
		"self-test canaries 1", "managed-log", "OAST pending:"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report section missing %q:\n%s", want, md)
		}
	}
}
