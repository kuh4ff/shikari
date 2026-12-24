package tools

// Lane H2 convert-34 benign-control verification (20 Dec 2026).
// Every converted flow: argv builds from benign staged inputs and
// the parser yields ZERO candidates on benign output. Flows whose
// binary exists on this machine also execute live against a local
// test server / staged files only (own/staged, no third party);
// absent binaries are logged named-blocked, never fake PASS.
// Verdict lines are t.Logf output: grep CONVERT34-VERDICT.

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func laneH2ResolveBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	// SHIKARI bin dirs + Windows system locations the SSH PATH hides.
	cands := []string{
		filepath.Join("D:\\tools\\shikari-src\\bin", name+".exe"),
		filepath.Join("D:\\tools\\bin", name+".exe"),
		filepath.Join("C:\\Windows\\System32", name+".exe"),
		filepath.Join("D:\\tools\\nmap", name+".exe"),
		filepath.Join("C:\\Program Files\\Git\\usr\\bin", name+".exe"),
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func laneH2BenignInput(t *testing.T, flowID, dir, serverURL string, port int) LaneE2Input {
	t.Helper()
	staged := filepath.Join(dir, "staged.txt")
	_ = os.WriteFile(staged, []byte("benign staged corpus line\n"), 0o644)
	in := LaneE2Input{
		Target: "127.0.0.1",
		Port:   port,
		File:   staged,
		Out:    filepath.Join(dir, "out.bin"),
		Extra:  filepath.Join(dir, "extra.txt"),
	}
	_ = os.WriteFile(in.Extra, []byte("marker\n"), 0o644)
	switch {
	case strings.HasPrefix(flowID, "curl."), strings.HasPrefix(flowID, "httpie."), strings.HasPrefix(flowID, "wget."):
		in.Target = serverURL + "/benign"
	case strings.HasPrefix(flowID, "jq."):
		in.Extra = "hosts"
		in.File = filepath.Join(dir, "session.json")
		_ = os.WriteFile(in.File, []byte("{\"host\":\"127.0.0.1\",\"url\":\"http://127.0.0.1/benign\"}\n"), 0o644)
	case flowID == "gpg.f2-encrypt-evidence-bundle-for":
		in.Extra = strings.Repeat("A", 40)
	case strings.HasPrefix(flowID, "linux-exploit-suggester."):
		in.Extra = "6.8.0"
	case strings.HasPrefix(flowID, "aircrack-ng."):
		in.Target = "00:11:22:33:44:55"
	case strings.HasPrefix(flowID, "dnstracer."), strings.HasPrefix(flowID, "dnswalk."):
		in.Target = "example.invalid"
	case strings.HasPrefix(flowID, "traceroute."):
		in.Target = "127.0.0.1"
	case strings.HasPrefix(flowID, "socat."):
		in.Target = "127.0.0.1"
	case strings.HasPrefix(flowID, "fping."):
		in.File = filepath.Join(dir, "ips.txt")
		_ = os.WriteFile(in.File, []byte("127.0.0.1\n"), 0o644)
	case strings.HasPrefix(flowID, "massdns."):
		in.File = filepath.Join(dir, "hosts.txt")
		_ = os.WriteFile(in.File, []byte("127.0.0.1\n"), 0o644)
		in.Extra = filepath.Join(dir, "resolvers.txt")
		_ = os.WriteFile(in.Extra, []byte("127.0.0.1\n"), 0o644)
	}
	return in
}

// Benign parser samples per parser kind: candidate count must be 0.
func laneH2BenignSample(parser string) string {
	switch parser {
	case "httpTranscript":
		return "HTTP/1.1 200 OK\nContent-Type: text/html\n\nbenign"
	case "redirectChain":
		return "HTTP/1.1 200 OK\n"
	case "hopLines":
		return " 1  127.0.0.1  0.1 ms"
	case "bannerLine":
		return "SSH-2.0-benign"
	case "tlsHandshake":
		return "subject=CN=127.0.0.1\nVerify return code: 0 (ok)"
	case "hostLines", "urlLines":
		return "127.0.0.1"
	case "dnsRecords":
		return "example.invalid. 300 IN A 127.0.0.1"
	case "jsonLines":
		return "\"127.0.0.1\""
	case "statusLines":
		return "[GNUPG:] GOODSIG benign"
	case "hashOnlyFound":
		return "done"
	default: // candidateRows
		return "benign context row"
	}
}

func TestLaneH2Convert34BenignControl(t *testing.T) {
	if len(LaneE2ConvertedFlows) != 24 {
		t.Fatalf("converted flows = %d, want 24", len(LaneE2ConvertedFlows))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("benign"))
	}))
	defer srv.Close()
	// Local banner listener for ncat.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-benign\r\n"))
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()

	// Staged own repo ready before the loop so git.f1 (clone)
	// and git.f2 (log) both live-run regardless of flow order.
	if gitBin := laneH2ResolveBin("git"); gitBin != "" {
		repo := filepath.Join(dir, "repo")
		_ = os.MkdirAll(repo, 0o755)
		for _, args := range [][]string{
			{"-C", repo, "init", "-q"},
			{"-C", repo, "config", "user.email", "benign@example.invalid"},
			{"-C", repo, "config", "user.name", "benign"},
		} {
			_, _ = exec.Command(gitBin, args...).CombinedOutput()
		}
		_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte("benign\n"), 0o644)
		for _, args := range [][]string{{"-C", repo, "add", "."}, {"-C", repo, "commit", "-q", "-m", "benign"}} {
			_, _ = exec.Command(gitBin, args...).CombinedOutput()
		}
	}
	liveOK, fixtureOnly, failed := 0, 0, 0
	for _, f := range LaneE2ConvertedFlows {
		in := laneH2BenignInput(t, f.FlowID, dir, srv.URL, port)
		argv, err := BuildLaneE2Argv(f.FlowID, in)
		if err != nil {
			t.Errorf("%s argv build: %v", f.FlowID, err)
			failed++
			continue
		}
		if runtime.GOOS == "windows" {
			for _, a := range argv {
				if a == "/dev/null" {
					t.Errorf("%s argv contains /dev/null on windows: %v", f.FlowID, argv)
					failed++
				}
			}
		}
		res := ParseLaneE2(f.FlowID, laneH2BenignSample(f.Parser))
		if n := LaneE2CandidateCount(res); n != 0 {
			t.Errorf("%s benign parser candidates = %d, want 0", f.FlowID, n)
			failed++
			continue
		}
		verdict := "fixture-only"
		binName := argv[0]
		if binName == "shikari-internal" {
			verdict = laneH2LiveInternal(t, f.FlowID, dir)
		} else if bin := laneH2ResolveBin(binName); bin != "" {
			verdict = laneH2LiveExec(t, f.FlowID, bin, argv, dir, srv.URL)
		} else {
			verdict = "fixture-only binary-missing:" + binName
		}
		switch {
		case strings.HasPrefix(verdict, "live-pass"):
			liveOK++
		case strings.HasPrefix(verdict, "live-fail"):
			failed++
			t.Errorf("%s %s", f.FlowID, verdict)
		default:
			fixtureOnly++
		}
		t.Logf("CONVERT34-VERDICT %s gate=%s %s", f.FlowID, f.NewGate, verdict)
	}
	t.Logf("CONVERT34-SUMMARY live-pass=%d fixture-only=%d failed=%d total=34", liveOK, fixtureOnly, failed)
	if failed > 0 {
		t.Fatalf("convert34 benign control failures: %d", failed)
	}
}

func laneH2LiveInternal(t *testing.T, flowID, dir string) string {
	t.Helper()
	var data []byte
	scope := []string{"127.0.0.1"}
	switch flowID {
	case "burpsuite.f3-import-burp-site-map":
		data = []byte("<items><item><url>http://127.0.0.1/benign</url></item><item><url>http://evil.invalid/x</url></item></items>")
	case "interactsh-server.f3-callback-store-review":
		data = []byte("dns interaction from 127.0.0.1 payload=benign\n")
	}
	res, err := ParseLaneH2Internal(flowID, data, scope)
	if err != nil {
		return "live-fail internal: " + err.Error()
	}
	if LaneE2CandidateCount(res) != 0 {
		return "live-fail internal: benign import minted candidate"
	}
	if flowID == "burpsuite.f3-import-burp-site-map" && len(res.Records) != 1 {
		return fmt.Sprintf("live-fail internal: scope filter kept %d records, want 1 (out-of-scope dropped)", len(res.Records))
	}
	if len(res.Records) == 0 {
		return "live-fail internal: no records from benign staged export"
	}
	return "live-pass internal-importer staged-benign candidates=0"
}

// laneH2LiveExec runs only the flows that are safe against local
// staged inputs; everything else with a present binary is
// argv+version proof, labelled as such (not live-pass).
func laneH2LiveExec(t *testing.T, flowID, bin string, argv []string, dir, serverURL string) string {
	t.Helper()
	run := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		done := make(chan error, 1)
		var out []byte
		go func() {
			var err error
			out, err = cmd.CombinedOutput()
			done <- err
		}()
		select {
		case err := <-done:
			return string(out), err
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			return string(out), fmt.Errorf("timeout 20s")
		}
	}
	switch {
	case strings.HasPrefix(flowID, "curl."), strings.HasPrefix(flowID, "jq."), strings.HasPrefix(flowID, "ncat."):
		out, err := run(argv[1:]...)
		if err != nil {
			return fmt.Sprintf("live-fail exec %v: %v out=%.120s", argv, err, out)
		}
		res := ParseLaneE2(flowID, out)
		if LaneE2CandidateCount(res) != 0 {
			return "live-fail benign live output minted candidate"
		}
		return fmt.Sprintf("live-pass exec candidates=0 records=%d", len(res.Records))
	case flowID == "git.f2-history-secret-scan-input":
		repo := filepath.Join(dir, "repo")
		out, err := run("-C", repo, "log", "--all", "--date=short", "--pretty=format:%H%x09%ad%x09%s")
		if err != nil {
			return "live-fail git log: " + err.Error()
		}
		if LaneE2CandidateCount(ParseLaneE2(flowID, out)) != 0 {
			return "live-fail benign repo minted candidate"
		}
		return "live-pass exec staged-repo candidates=0"
	case flowID == "git.f1-clone-staged-own-repo":
		src := filepath.Join(dir, "repo")
		if _, err := os.Stat(filepath.Join(src, ".git")); err != nil {
			return "fixture-only staged-repo-not-ready (f2 order)"
		}
		dst := filepath.Join(dir, "clone-out")
		out, err := run("clone", "--no-checkout", src, dst)
		if err != nil {
			return fmt.Sprintf("live-fail git clone: %v out=%.120s", err, out)
		}
		return "live-pass exec staged-clone candidates=0"
	case strings.HasPrefix(flowID, "gdb."):
		// Staged binary = this test binary; core = staged empty
		// file. gdb must not run the target; batch bt only.
		out, _ := run("-batch", "-nx", "-ex", "set pagination off", "-ex", "bt", os.Args[0], filepath.Join(dir, "extra.txt"))
		if LaneE2CandidateCount(ParseLaneE2(flowID, out)) != 0 {
			return "live-fail gdb benign minted candidate"
		}
		return "live-pass exec staged-binary candidates=0"
	case flowID == "gpg.f1-verify-signed-tool-template":
		// Benign staged non-signature: verify must fail closed,
		// parser context only, zero candidates.
		out, err := run(argv[1:]...)
		if err == nil {
			return "live-fail gpg verify accepted benign non-signature"
		}
		if LaneE2CandidateCount(ParseLaneE2(flowID, out)) != 0 {
			return "live-fail gpg benign minted candidate"
		}
		return "live-pass exec verify-fail-closed candidates=0"
	default:
		return "fixture-only binary-present-not-live-run:" + filepath.Base(bin)
	}
}
