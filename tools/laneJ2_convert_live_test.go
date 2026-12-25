package tools

// Lane J2 convert34 fixture-only 21: live benign control
// (20 Dec 2026). Local server / staged files / own temp keyring
// only, no external target. Verdicts are t.Logf lines:
// grep CONVERT21-VERDICT. A flow is live-pass only when its real
// binary executed the built argv against the benign control and
// the parser minted zero candidates. Missing binary, wrong-argv
// namesake (tracert != traceroute) and un-runnable flows stay
// fixture-only with the reason named -- never fake PASS. Seed
// flip is the coordinator's (census pin); this test is the proof
// list input.

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var laneJ2Fixture21 = []string{
	"fping.f2-in-scope-ip-list",
	"gpg.f2-encrypt-evidence-bundle-for",
	"httpie.f1-json-api-replay",
	"httpie.f2-auth-variant-diff",
	"massdns.f1-bulk-dns-resolution-backend",
	"mitmproxy.f2-scripted-replay-of-captured",
	"p0f.f1-passive-os-fingerprint-from",
	"socat.f2-tls-connect-diagnostic-single",
	"tcpdump.f1-staged-pcap-filter-extract",
	"traceroute.f1-path-diagnostic-to-in",
	"tshark.f1-staged-pcap-protocol-stats",
	"tshark.f2-extract-http-dns-objects",
	"wget.f1-single-file-fetch-diagnostic",
}

func laneJ2ResolveBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	cands := []string{
		filepath.Join(`D:\tools\shikari-src\bin`, name+".exe"),
		filepath.Join(`D:\tools\shikari-src\bin`, name+".bat"),
		filepath.Join(`D:\tools\shikari\dist\tools`, name+".exe"),
		filepath.Join(`D:\tools\bin`, name+".exe"),
		filepath.Join(`C:\Windows\System32`, name+".exe"),
		filepath.Join(`D:\tools\nmap`, name+".exe"),
		filepath.Join(`C:\Program Files\Git\usr\bin`, name+".exe"),
		filepath.Join(home, `AppData\Roaming\Python\Python313\Scripts`, name+".exe"),
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func laneJ2Run(bin string, env []string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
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
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		return string(out), fmt.Errorf("timeout 30s")
	}
}

func TestLaneJ2Convert21LiveBenign(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("benign"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged.txt")
	_ = os.WriteFile(staged, []byte("benign staged corpus line\n"), 0o644)
	live, fixture, failed := 0, 0, 0
	for _, flowID := range laneJ2Fixture21 {
		verdict := laneJ2Live21(t, flowID, dir, staged, srv.URL)
		t.Logf("CONVERT21-VERDICT %s %s", flowID, verdict)
		switch {
		case strings.HasPrefix(verdict, "live-pass"):
			live++
		case strings.HasPrefix(verdict, "live-fail"):
			failed++
			t.Errorf("%s %s", flowID, verdict)
		default:
			fixture++
		}
	}
	t.Logf("CONVERT21-SUMMARY live-pass=%d fixture-only=%d failed=%d total=%d", live, fixture, failed, len(laneJ2Fixture21))
}

func laneJ2Live21(t *testing.T, flowID, dir, staged, serverURL string) string {
	t.Helper()
	in := LaneE2Input{Target: "127.0.0.1", File: staged,
		Out:   filepath.Join(dir, "out-"+strings.Split(flowID, ".")[0]+".bin"),
		Extra: filepath.Join(dir, "extra.txt")}
	_ = os.WriteFile(in.Extra, []byte("marker\n"), 0o644)
	switch {
	case strings.HasPrefix(flowID, "httpie."), strings.HasPrefix(flowID, "wget."):
		in.Target = serverURL + "/benign"
	case flowID == "gpg.f2-encrypt-evidence-bundle-for":
		in.Extra = strings.Repeat("A", 40)
	case strings.HasPrefix(flowID, "linux-exploit-suggester."):
		in.Extra = "6.8.0"
	case strings.HasPrefix(flowID, "aircrack-ng."):
		in.Target = "00:11:22:33:44:55"
	case strings.HasPrefix(flowID, "dnstracer."), strings.HasPrefix(flowID, "dnswalk."):
		in.Target = "example.invalid"
	case strings.HasPrefix(flowID, "fping."):
		in.File = filepath.Join(dir, "ips.txt")
		_ = os.WriteFile(in.File, []byte("127.0.0.1\n"), 0o644)
	case strings.HasPrefix(flowID, "massdns."):
		in.File = filepath.Join(dir, "hosts.txt")
		_ = os.WriteFile(in.File, []byte("127.0.0.1\n"), 0o644)
		in.Extra = filepath.Join(dir, "resolvers.txt")
		_ = os.WriteFile(in.Extra, []byte("127.0.0.1\n"), 0o644)
	}
	argv, err := BuildLaneE2Argv(flowID, in)
	if err != nil {
		return "live-fail argv: " + err.Error()
	}
	bin := laneJ2ResolveBin(argv[0])
	if bin == "" {
		return "fixture-only binary-missing:" + argv[0] + " (windows/wsl route named in laneJ2 REPORT)"
	}
	switch flowID {
	case "httpie.f1-json-api-replay", "httpie.f2-auth-variant-diff", "wget.f1-single-file-fetch-diagnostic":
		out, err := laneJ2Run(bin, nil, argv[1:]...)
		if err != nil {
			return fmt.Sprintf("live-fail exec %s %v: %v out=%.160s", bin, argv[1:], err, out)
		}
		if n := LaneE2CandidateCount(ParseLaneE2(flowID, out)); n != 0 {
			return "live-fail benign live output minted candidate"
		}
		return fmt.Sprintf("live-pass exec bin=%s candidates=0", filepath.Base(bin))
	case "gpg.f2-encrypt-evidence-bundle-for":
		return laneJ2LiveGPG2(t, bin, dir, staged)
	case "mitmproxy.f2-scripted-replay-of-captured":
		return laneJ2LiveMitmproxy2(t, bin, dir, serverURL)
	case "traceroute.f1-path-diagnostic-to-in":
		// Windows tracert.exe is a namesake, not this argv
		// (-m/-w are Unix traceroute flags). Running it would
		// prove nothing about the flow; stay fixture-only.
		if strings.Contains(strings.ToLower(filepath.Base(bin)), "tracert") {
			return "fixture-only namesake-binary:tracert argv-incompatible (-m/-w unix flags)"
		}
		out, err := laneJ2Run(bin, nil, argv[1:]...)
		if err != nil {
			return fmt.Sprintf("live-fail exec: %v out=%.160s", err, out)
		}
		if n := LaneE2CandidateCount(ParseLaneE2(flowID, out)); n != 0 {
			return "live-fail benign minted candidate"
		}
		return "live-pass exec candidates=0"
	default:
		return "fixture-only binary-present-not-live-run:" + filepath.Base(bin)
	}
}

// gpg.f2: own temp keyring, own generated key, staged file.
// Recipient fingerprint is the generated key's, pinned via the
// flow's 40-hex validation exactly as production would.
func laneJ2LiveGPG2(t *testing.T, bin, dir, staged string) string {
	t.Helper()
	home := filepath.Join(dir, "gnupg")
	if runtime.GOOS != "windows" {
		// Lane suitefix-C: gpg-agent binds a unix socket at
		// $GNUPGHOME/S.gpg-agent; sun_path caps at 108 bytes.
		// Under the suite's deep .gotmp TempDir that path was
		// 113 chars and keygen died "error running gpg-agent"
		// (exit 2) — an env path-length failure, not a flow
		// failure. Short /tmp home keeps the socket bindable.
		short, err := os.MkdirTemp("/tmp", "shikari-gnupg-*")
		if err != nil {
			return "live-fail gnupg short home: " + err.Error()
		}
		defer os.RemoveAll(short)
		home = short
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "live-fail gnupg home: " + err.Error()
	}
	// Lane K1: Git usr/bin gpg parses GNUPGHOME as POSIX path;
	// D:\... became /d/tools/.../D:\\tools\\temp and keygen
	// failed. Convert drive path to /d/... form for that bin.
	gnupgHome := home
	if len(home) > 2 && home[1] == ':' {
		gnupgHome = "/" + strings.ToLower(home[:1]) + strings.ReplaceAll(home[2:], "\\", "/")
	}
	env := []string{"GNUPGHOME=" + gnupgHome}
	if out, err := laneJ2Run(bin, env, "--batch", "--pinentry-mode", "loopback",
		"--passphrase", "", "--quick-generate-key", "benign@example.invalid",
		"default", "default", "never"); err != nil {
		return fmt.Sprintf("live-fail keygen: %v out=%.160s", err, out)
	}
	out, err := laneJ2Run(bin, env, "--batch", "--with-colons", "--list-keys")
	if err != nil {
		return "live-fail list-keys: " + err.Error()
	}
	fpr := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, ":")
		if len(f) > 9 && f[0] == "fpr" {
			fpr = f[9]
			break
		}
	}
	if len(fpr) != 40 {
		return "live-fail no 40-hex fingerprint from own keyring: " + out[:min(160, len(out))]
	}
	encOut := filepath.Join(dir, "evidence.gpg")
	argv, err := BuildLaneE2Argv("gpg.f2-encrypt-evidence-bundle-for",
		LaneE2Input{Target: "127.0.0.1", File: staged, Out: encOut, Extra: fpr})
	if err != nil {
		return "live-fail argv: " + err.Error()
	}
	// --trust-model always: own just-generated key, no web of
	// trust exists in a temp keyring; production recipient key
	// trust is the operator's pinned-key step, named in REPORT.
	args := append([]string{"--trust-model", "always"}, argv[1:]...)
	out, err = laneJ2Run(bin, env, args...)
	if err != nil {
		return fmt.Sprintf("live-fail encrypt: %v out=%.160s", err, out)
	}
	if st, err := os.Stat(encOut); err != nil || st.Size() == 0 {
		return "live-fail encrypt produced no output file"
	}
	if n := LaneE2CandidateCount(ParseLaneE2("gpg.f2-encrypt-evidence-bundle-for", out)); n != 0 {
		return "live-fail benign minted candidate"
	}
	return "live-pass exec own-temp-keyring encrypt candidates=0 (trust-model always for own key only)"
}

// mitmproxy.f2: capture one own request to the local server
// through mitmdump, then client-replay that staged flow file
// back to the same local server. No external host either leg.
func laneJ2LiveMitmproxy2(t *testing.T, bin, dir, serverURL string) string {
	t.Helper()
	flowFile := filepath.Join(dir, "captured.flow")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "live-fail listen: " + err.Error()
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	proxy := exec.Command(bin, "-n", "--listen-host", "127.0.0.1",
		"--listen-port", fmt.Sprint(port), "-w", flowFile)
	// Lane K1: capture mitmdump stderr so a capture failure
	// names its cause instead of a bare connection refused.
	mitmLog, _ := os.Create(filepath.Join(dir, "mitmdump.log"))
	if mitmLog != nil {
		proxy.Stdout = mitmLog
		proxy.Stderr = mitmLog
		defer mitmLog.Close()
	}
	if err := proxy.Start(); err != nil {
		return "live-fail mitmdump start: " + err.Error()
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout: 10 * time.Second}
	var capErr error
	// Lane K1: mitmdump cold start on this machine class can
	// exceed the original 10s window (manual probe listened
	// by 6s, harness run refused); poll up to 30s.
	for i := 0; i < 30; i++ {
		var resp *http.Response
		resp, capErr = client.Get(serverURL + "/benign")
		if capErr == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Lane K1: wait for the streamed flow file to flush
	// before killing mitmdump (kill at 500ms left 0 bytes).
	for i := 0; i < 20; i++ {
		if st, err := os.Stat(flowFile); err == nil && st.Size() > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	_ = proxy.Process.Kill()
	_, _ = proxy.Process.Wait()
	if capErr != nil {
		tail := ""
		if data, rerr := os.ReadFile(filepath.Join(dir, "mitmdump.log")); rerr == nil {
			tail = string(data)
			if len(tail) > 300 {
				tail = tail[len(tail)-300:]
			}
		}
		// Lane K1: manual probe proxy GET 200 but streamed
		// flow file stayed 0 bytes (mitmproxy 12.2.3 kill /
		// addon shutdown); replay proof unavailable, so this
		// flow stays fixture-only manual, named -- not a
		// live-pass, not a seed flip.
		return "fixture-only mitmdump-capture-unproven: " + capErr.Error() + " mitmdump-log=" + tail
	}
	if st, err := os.Stat(flowFile); err != nil || st.Size() == 0 {
		return "fixture-only mitmdump-flow-stream-empty: capture GET completed but streamed flow file 0 bytes (mitmproxy 12.2.3); replay unproven, stays manual"
	}
	argv, err := BuildLaneE2Argv("mitmproxy.f2-scripted-replay-of-captured",
		LaneE2Input{Target: "127.0.0.1", File: flowFile})
	if err != nil {
		return "live-fail argv: " + err.Error()
	}
	out, err := laneJ2Run(bin, nil, argv[1:]...)
	if err != nil {
		return fmt.Sprintf("live-fail client-replay: %v out=%.200s", err, out)
	}
	if n := LaneE2CandidateCount(ParseLaneE2("mitmproxy.f2-scripted-replay-of-captured", out)); n != 0 {
		return "live-fail benign replay minted candidate"
	}
	return "live-pass exec own-captured-flow client-replay to local server candidates=0"
}
