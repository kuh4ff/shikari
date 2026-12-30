package main

// Setup wizard external steps (wave3-W1): CA trust + proxy
// MITM live test, OAST managed/manual collaborator with a
// callback-only PASS, API keys walk (free-first, no-echo,
// existing ACL store, live test per identity), Luna AI
// (env-only key, both API shapes pinged, honest ON/OFF).
// The same signal functions back `doctor --probe` (parity).

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/fileacl"
	"shikari/core/intercept"
	"shikari/core/keys"
	"shikari/core/oast"
	"shikari/core/procguard"
	"shikari/tools"
)

// --- step 3: CA trust + proxy MITM live test ---

// proxyMITMTest proves the local chain end to end without any
// external traffic:
//  1. plain HTTP through the intercept proxy to a local server
//     is forwarded AND recorded (in-scope 127.0.0.1);
//  2. an HTTPS leaf issued by the CA for 127.0.0.1 verifies
//     against a client trusting only this CA - exactly what
//     the browser does after `shikari ca install`;
//  3. an out-of-scope CONNECT is a raw tunnel: the client sees
//     the upstream certificate, never a SHIKARI leaf, and
//     nothing is recorded (W2b defect, fixed in handleCONNECT).
func proxyMITMTest(home string) error {
	configDir := filepath.Join(home, "config")
	ca, err := intercept.LoadOrCreateCA(configDir, false)
	if err != nil {
		return fmt.Errorf("load CA: %w", err)
	}
	outDir, err := os.MkdirTemp(home, ".setup-proxy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(outDir)
	rec, err := intercept.NewRecorder(outDir, "setup-probe", "setup-probe")
	if err != nil {
		return err
	}
	defer func() { _ = rec.Close() }()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5,
		AllowedMethods: []string{"GET", "HEAD"}}
	px := intercept.NewProxy(scope, ca, rec, nil, "setup-probe", "setup-probe", "127.0.0.1:0", outDir, "", "", nil)
	proxySrv := httptest.NewServer(px)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	// 1. In-scope plain HTTP through the proxy, recorded.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("shikari-setup-proxy-ok"))
	}))
	defer upstream.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	resp, err := client.Get(upstream.URL + "/")
	if err != nil {
		return fmt.Errorf("proxy forward test: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "shikari-setup-proxy-ok") {
		return fmt.Errorf("proxy forward test: unexpected body %q", tailLine(string(body), 120))
	}
	if rec.Count() == 0 {
		return fmt.Errorf("proxy forward test: request was not recorded")
	}

	// 2. CA leaf verifies against CA-only trust.
	leaf, err := ca.CertFor("127.0.0.1")
	if err != nil {
		return fmt.Errorf("issue leaf: %w", err)
	}
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("shikari-setup-mitm-ok"))
	}))
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		return fmt.Errorf("CA PEM does not load into a trust pool")
	}
	verifyClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		Timeout:   10 * time.Second,
	}
	resp, err = verifyClient.Get(tlsSrv.URL + "/")
	if err != nil {
		return fmt.Errorf("CA leaf verify test (browser-after-trust equivalent): %w", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "shikari-setup-mitm-ok") {
		return fmt.Errorf("CA leaf verify test: unexpected body %q", tailLine(string(body), 120))
	}

	// 3. Out-of-scope CONNECT: raw tunnel, upstream cert,
	// nothing recorded. Scope here allows only example.com, so
	// the local TLS upstream (127.0.0.1) is out of scope.
	oosScope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}, RateLimitPerSec: 5}
	oosRec, err := intercept.NewRecorder(outDir, "setup-probe-oos", "setup-probe-oos")
	if err != nil {
		return err
	}
	defer func() { _ = oosRec.Close() }()
	oosProxy := intercept.NewProxy(oosScope, ca, oosRec, nil, "setup-probe-oos", "setup-probe-oos", "127.0.0.1:0", outDir, "", "", nil)
	oosSrv := httptest.NewServer(oosProxy)
	defer oosSrv.Close()
	oosProxyURL, _ := url.Parse(oosSrv.URL)
	oosUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("shikari-setup-oos-ok"))
	}))
	defer oosUpstream.Close()
	var peer *x509.Certificate
	oosClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(oosProxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // local probe: capture peer cert only
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) > 0 {
						peer, _ = x509.ParseCertificate(raw[0])
					}
					return nil
				},
			},
		},
		Timeout: 10 * time.Second,
	}
	resp, err = oosClient.Get(oosUpstream.URL + "/")
	if err != nil {
		return fmt.Errorf("out-of-scope CONNECT tunnel test: %w", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "shikari-setup-oos-ok") {
		return fmt.Errorf("out-of-scope CONNECT tunnel test: unexpected body %q", tailLine(string(body), 120))
	}
	if peer != nil && strings.Contains(peer.Issuer.CommonName, "SHIKARI") {
		return fmt.Errorf("out-of-scope CONNECT presented a SHIKARI leaf - raw tunnel broken")
	}
	if oosRec.Count() != 0 {
		return fmt.Errorf("out-of-scope CONNECT recorded %d request(s)", oosRec.Count())
	}
	return nil
}

func caSignal(home string, probe bool) setupSignal {
	info, err := loadCAInfo(home)
	if err != nil {
		return setupSignal{"ca", "WARN", "no intercept CA generated yet - proxy MITM cannot run",
			"run `shikari setup --only ca --ca-install` in your interactive terminal (generates the CA, shows subject/thumbprint, asks consent)"}
	}
	trusted, known, _ := caTrustStatus(info)
	detail := fmt.Sprintf("CA %s thumbprint %s", info.Subject, info.Thumbprint)
	status := "PASS"
	fix := ""
	switch {
	case known && trusted:
		detail += "; trusted in the user trust store"
	case known && !trusted:
		status = "WARN"
		detail += "; NOT trusted in the user trust store - " + caConsequence
		fix = caTrustGuidance(runtime.GOOS, info)
	default:
		status = "WARN"
		detail += "; trust state unknown on " + runtime.GOOS + " - " + caConsequence
		fix = caTrustGuidance(runtime.GOOS, info)
	}
	// Revocation note (wave3c, live-proven): the local CA has
	// no CRL/OCSP endpoint, so curl.exe/schannel hard-fails the
	// chain (rc 60, misleading untrusted-root) even with the
	// correct --cacert; browsers soft-fail revocation.
	const caRevocationNote = "note: this local CA has no CRL/OCSP endpoint, so curl.exe/schannel may report an untrusted root (rc 60) even with --cacert; verify with --ssl-revoke-best-effort"
	if fix != "" {
		fix += "; " + caRevocationNote
	} else {
		detail += "; " + caRevocationNote
	}
	if probe {
		if err := proxyMITMTest(home); err != nil {
			return setupSignal{"ca", "FAIL", detail + "; proxy MITM live test FAILED: " + core.Redact(err.Error()),
				"fix the proxy/CA issue above, then re-run `shikari setup --only ca --probe`"}
		}
		detail += "; proxy MITM live test PASS (in-scope forward+record, CA leaf verifies, out-of-scope CONNECT raw tunnel with upstream cert)"
	}
	return setupSignal{"ca", status, detail, fix}
}

func setupStepCA(home string, opts setupOpts, sio *setupIO) setupSignal {
	if opts.caRemove {
		if sio.bridge != nil {
			// Wave7-B TUI: released-terminal subprocess keeps
			// consent UI + output real, alt-screen uncorrupted.
			if err := sio.bridge.execSelf("ca", "remove", "--confirm"); err != nil {
				return setupSignal{"ca", "FAIL", core.Redact(err.Error()),
					"run `shikari ca remove` in your interactive terminal"}
			}
		} else if err := caRemove(home, true, os.Stdin, os.Stdout); err != nil {
			return setupSignal{"ca", "FAIL", core.Redact(err.Error()),
				"run `shikari ca remove` in your interactive terminal"}
		}
		return setupSignal{"ca", "WARN", "CA removed from the user trust store - " + caConsequence,
			"re-install any time with `shikari ca install`"}
	}
	// Ensure the CA exists so subject/thumbprint can be shown
	// before any trust decision.
	info, err := ensureCAInfo(home)
	if err != nil {
		return setupSignal{"ca", "FAIL", "generate/load CA: " + core.Redact(err.Error()),
			"check config/ is writable, then re-run `shikari setup --only ca`"}
	}
	sio.printf("  CA subject: %s\n  CA thumbprint: %s\n  CA cert: %s (DER %s)\n", info.Subject, info.Thumbprint, info.PEMPath, info.CERPath)
	trusted, known, _ := caTrustStatus(info)
	wantInstall := opts.caInstall
	// NEXT21: unknown trust (Linux without certutil, macOS)
	// used to skip the offer entirely -- Yes at the step gate
	// silently did nothing. Offer whenever not proven trusted;
	// a failed install returns the exact manual step.
	if !(known && trusted) && sio.interactive && !wantInstall {
		// NEXT23: the consequence belongs to SKIPPING. The old
		// wording read as if installing makes the browser reject
		// MITM leafs -- inverted at the exact consent moment.
		sio.printf("  Installing adds this CA to YOUR user trust store only (Windows CurrentUser Root / Linux Chrome NSS DB), so your browser accepts in-scope HTTPS MITM leafs. If you skip: %s. Undo any time: `shikari ca remove`.\n", caConsequence)
		wantInstall = sio.askYesNo("  install CA trust now? [y/N]: ", false)
	}
	if wantInstall && !(known && trusted) {
		if sio.bridge != nil {
			// Operator already consented at the TUI prompt;
			// subprocess --confirm + OS consent UI still gate.
			if err := sio.bridge.execSelf("ca", "install", "--confirm"); err != nil {
				return setupSignal{"ca", "FAIL", core.Redact(err.Error()),
					"run `shikari ca install` in your own interactive terminal and accept the consent prompt"}
			}
		} else if err := caInstall(home, wantInstall, os.Stdin, os.Stdout); err != nil {
			// NEXT23: wantInstall is already explicit consent
			// (--ca-install flag or the Yes just answered above);
			// passing opts.caInstall re-asked typed INSTALL after
			// a Yes -- double consent in the plain wizard.
			return setupSignal{"ca", "FAIL", core.Redact(err.Error()),
				"run `shikari ca install` in your own interactive terminal and accept the consent prompt"}
		}
	}
	return caSignal(home, opts.probe)
}

// --- step 5: OAST ---

var interactshURLRe = regexp.MustCompile(`https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s]*)?`)
var interactshHostRe = regexp.MustCompile(`\b([A-Za-z0-9-]+\.(?:oast\.[A-Za-z]+|interact\.sh))\b`)

// parseInteractshURL extracts the collaborator URL from
// interactsh-client output (banner/log). Empty when absent -
// a URL is never invented.
var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

func parseInteractshURL(output string) string {
	output = ansiRe.ReplaceAllString(output, "")
	// Wave4: the payload label wins over any server URL in the
	// banner/warnings. The old order returned https://oast.pro
	// (the server) from a real -v log, pointing the managed
	// collaborator at a host no callback can land on.
	if m := interactshHostRe.FindStringSubmatch(output); m != nil {
		return "https://" + m[1]
	}
	if m := interactshURLRe.FindString(output); m != "" {
		u := strings.TrimRight(m, ".,)")
		if oast.IsInteractshPayloadURL(u) {
			return u
		}
		// A bare interactsh server URL is not a collaborator.
		if host := oastHostOf(u); host == "oast.pro" || host == "oast.live" ||
			host == "oast.site" || host == "oast.online" || host == "oast.fun" ||
			host == "oast.me" || host == "interact.sh" {
			return ""
		}
		return u
	}
	return ""
}

type oastClientState struct {
	PID     int    `json:"pid"`
	URL     string `json:"url"`
	LogPath string `json:"log_path"`
	Started string `json:"started"`
	// InteractionsPath is the structured -json -o file
	// (NEXT20). It is append-only across restarts, so late
	// callbacks survive the stdout-log truncation a restart
	// needs for fresh payload parsing.
	InteractionsPath string `json:"interactions_path,omitempty"`
	// Stopped records a deliberate --oast-stop (wave4): the
	// auto-restart hook honours it until an explicit
	// --oast-managed/--oast-restart. The state file is kept
	// (not deleted) precisely so the opt-out persists.
	Stopped bool `json:"stopped,omitempty"`
}

func saveOASTClientState(home string, st oastClientState) error {
	encoded, _ := json.MarshalIndent(st, "", "  ")
	return fileacl.WriteFileOwnerOnly(oastClientStatePath(home), append(encoded, '\n'))
}

func oastClientStatePath(home string) string {
	return filepath.Join(home, "config", "oast-client.json")
}

func loadOASTClientState(home string) (oastClientState, bool) {
	data, err := os.ReadFile(oastClientStatePath(home))
	if err != nil {
		return oastClientState{}, false
	}
	var st oastClientState
	if json.Unmarshal(data, &st) != nil || st.PID == 0 {
		return oastClientState{}, false
	}
	return st, true
}

func processAlive(pid int) bool {
	if runtime.GOOS == "windows" {
		// FindProcess always succeeds on Windows; probe with
		// tasklist filtered by PID.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH").Output()
		return err == nil && strings.Contains(string(out), strconv.Itoa(pid))
	}
	return unixProcessAlive(pid)
}

// processAliveInteractsh is processAlive plus a name check, so
// a recycled PID belonging to some other program is never
// mistaken for the managed client (wave4 auto-restart reuse).
func processAliveInteractsh(pid int) bool {
	if pid <= 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH").Output()
		return err == nil && strings.Contains(strings.ToLower(string(out)), "interactsh")
	}
	if !unixProcessAlive(pid) {
		return false
	}
	if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); err == nil {
		return strings.Contains(strings.ToLower(string(data)), "interactsh")
	}
	return true // no /proc (macOS): PID liveness is the best signal
}

func writeOASTYAML(home, collaborator string) error {
	content := "# SHIKARI OAST collaborator (setup wizard). Canonical resolver:\n" +
		"# SHIKARI_OAST_URL env > this file > scope.yaml oast_url (legacy).\n" +
		"# Privacy: the collaborator operator sees callback metadata\n" +
		"# (source IP, timing, token). Use your own server for sensitive work.\n" +
		"collaborator: " + collaborator + "\n"
	return fileacl.WriteFileOwnerOnly(filepath.Join(home, "config", "oast.yaml"), []byte(content))
}

func stopOASTClient(home string) (bool, error) {
	st, ok := loadOASTClientState(home)
	if !ok {
		return false, nil
	}
	// Lane C: tree kill, not direct-child only. The
	// interactsh name check still gates it: a recycled PID
	// is never killed.
	if oastProcessAlive(st.PID) {
		_ = procguard.KillTreePID(st.PID)
	}
	// Wave4: persist the deliberate stop instead of deleting
	// state, so tool-start auto-restart stays off (opt-out).
	st.Stopped = true
	_ = saveOASTClientState(home, st)
	return true, nil
}

// managedOASTArgv is the one managed-client argv (NEXT20):
// -auth=false pinned (interactive PDCP prompt otherwise),
// -duc, structured -json interactions to the append-only
// file, 5s poll, -v banner for payload parsing.
func managedOASTArgv(binary, interactionsPath string) []string {
	return []string{binary, "-v", "-n", "1", "-json", "-o", interactionsPath,
		"-pi", "5", "-duc", "-auth=false"}
}

// startManagedOAST spawns interactsh-client detached (survives
// the wizard/shell exiting: stdout to a log file, process
// released, PID+URL persisted), parses its URL from the log,
// and rewrites config/oast.yaml - the same survive-and-rewrite
// pattern the live WMI launcher proved (W2b: callback in 9s,
// URL dies on stop, restart rewrites yaml).
// oastInteractionsMaxBytes is the one effective rotation
// bound: SHIKARI_OAST_INTERACTIONS_MAX_BYTES override (lab
// proof / small-disk users) else the package default. Doctor,
// setup and the pre-spawn rotation all read this, so the
// named bound can never drift from the enforced bound.
func oastInteractionsMaxBytes() int64 {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_OAST_INTERACTIONS_MAX_BYTES")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return oast.InteractionsMaxBytes
}

func startManagedOAST(home, binary string) (oastClientState, error) {
	return startManagedOASTTimeout(home, binary, 45*time.Second)
}

// startManagedOASTTimeout is startManagedOAST with a caller
// budget (wave4 auto-restart: TUI/hunt starts must not stall).
// The PID is persisted as pending immediately after spawn, so a
// timeout leaves an adoptable client, never an orphan duplicate.
func startManagedOASTTimeout(home, binary string, timeout time.Duration) (oastClientState, error) {
	logPath := filepath.Join(home, "config", "oast-client.log")
	interactionsPath := filepath.Join(home, "config", "oast-interactions.jsonl")
	// NEXT21: bound the append-only interactions JSONL. This
	// is the one safe moment -- the previous client is dead
	// or stopped, so no live fd points at the renamed inode.
	// Rotated files stay in oastInteractionsLogs, so harvest
	// and late-poll still resolve pre-rotation callbacks.
	rotateOpts := oast.RotateOpts{MaxBytes: oastInteractionsMaxBytes()}
	if note, err := oast.RotateInteractions(interactionsPath, rotateOpts); err == nil && note != "" {
		fmt.Println("OAST " + note)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return oastClientState{}, err
	}
	// NEXT20: the managed spawn was bare "-v" while every
	// other interactsh argv in the tree pins -auth=false
	// (default true = interactive PDCP prompt on a detached
	// stdin), -duc (update check), -json -o (structured
	// interactions with protocol/qtype/source) and -pi 5.
	// Bare -v left only the verbose banner log, whose DNS
	// lines carry 0x20-case-mangled tokens. Same argv shape
	// as modules/external interactshClientArgv, plus -v so
	// the payload banner still lands in the stdout log.
	argv := managedOASTArgv(binary, interactionsPath)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	detachProcess(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return oastClientState{}, fmt.Errorf("start interactsh-client: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	_ = logFile.Close()
	pending := oastClientState{PID: pid, LogPath: logPath, InteractionsPath: interactionsPath, Started: time.Now().Format(time.RFC3339)}
	_ = saveOASTClientState(home, pending)
	// Lane C helper registry (pid+cmdline+start) beside the
	// OAST state: if the state file is lost, the next run
	// still reports this client as a named orphan instead
	// of silently accumulating duplicates. Report-only;
	// cleanup needs explicit confirm + cmdline match
	// (procguard.SweepOrphans). The managed client itself
	// stays deliberately detached (survives shell exit) --
	// it is NOT put in a kill-on-close job.
	_ = procguard.RegisterHelper(filepath.Join(home, "config"), procguard.HelperRecord{
		PID: pid, Name: "interactsh-client",
		Cmdline: strings.Join(argv, " "), Started: pending.Started})
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(logPath)
		if u := parseInteractshURL(string(data)); u != "" {
			st := oastClientState{PID: pid, URL: u, LogPath: logPath, InteractionsPath: interactionsPath, Started: pending.Started}
			if err := saveOASTClientState(home, st); err != nil {
				return st, err
			}
			if err := writeOASTYAML(home, u); err != nil {
				return st, err
			}
			_ = updateScopeOASTURL(home, u)
			return st, nil
		}
		if !processAlive(pid) {
			data, _ := os.ReadFile(logPath)
			return oastClientState{}, fmt.Errorf("interactsh-client exited before printing a URL (log tail: %s)", tailLine(string(data), 240))
		}
		time.Sleep(500 * time.Millisecond)
	}
	return pending, fmt.Errorf("interactsh-client printed no collaborator URL within %s (pid %d left running as pending; next start adopts it from %s)", timeout, pid, logPath)
}

// oastProbeResult is the tri-state callback-probe verdict:
// PASS only on an observed callback; WARN when the
// collaborator is configured and reachable but the callback
// is unobservable from this process (interactsh has no
// /oast-check endpoint - live-proven 2026-12-15: callbacks
// landed http+1/dns+2 in the interactions log while the old
// probe reported FAIL); FAIL only when the collaborator is
// unreachable or an observable channel proves no callback.
type oastProbeResult struct {
	Status string // PASS | WARN | FAIL
	Detail string
	Fix    string
}

// oastInteractionsLogs lists candidate callback logs under
// home: the managed client's log plus any interactions JSONL
// an externally-started interactsh-client appends to (the
// wave3-w2b shape: runs/*interactions*.jsonl). Only existing
// files are returned. A fresh unique probe token can only
// appear in one of these if the callback really landed, so a
// stale log can never false-PASS.
func oastInteractionsLogs(home string, managed *oastClientState) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			seen[p] = true
			out = append(out, p)
		}
	}
	if managed != nil {
		add(managed.InteractionsPath)
		add(managed.LogPath)
	}
	add(filepath.Join(home, "config", "oast-interactions.jsonl"))
	// NEXT21: rotated siblings stay harvestable (a callback
	// that landed before rotation must still resolve).
	for _, rp := range oast.RotatedPaths(filepath.Join(home, "config", "oast-interactions.jsonl"), oast.InteractionsKeep) {
		add(rp)
	}
	if managed != nil && managed.InteractionsPath != "" {
		for _, rp := range oast.RotatedPaths(managed.InteractionsPath, oast.InteractionsKeep) {
			add(rp)
		}
	}
	add(filepath.Join(home, "config", "oast-client.log"))
	for _, pat := range []string{
		filepath.Join(home, "config", "*interactions*.jsonl"),
		filepath.Join(home, "runs", "*interactions*.jsonl"),
		filepath.Join(home, "runs", "*", "interactions.jsonl"),
	} {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			add(m)
		}
	}
	return out
}

// oastLogContainsToken searches the tail (last 8 MiB) of one
// callback log for the probe token.
func oastLogContainsToken(path, token string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > 8<<20 {
		_, _ = f.Seek(fi.Size()-(8<<20), 0)
	}
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	// NEXT20: DNS 0x20 case randomisation -- exact-case
	// search missed a landed callback (fresh-user FAIL).
	return err == nil && oast.ContainsToken(string(data), token)
}

// oastMarkerURL picks the probe trigger URL: the token in
// the PATH on the collaborator host itself, managed or not.
// NEXT20 live proof: the old managed shape fetched
// https://token.<payload>/, which (a) dies on TLS (wildcard
// cert cannot cover the extra label) and (b) leaves only a
// DNS callback whose token label some resolvers strip and
// authoritative answers case-mangle -- a working channel
// reported FAIL. The path marker on the payload host is
// covered by the wildcard cert, returns 200, and lands an
// HTTP interaction with the exact token in raw-request.
// The DNS leg is triggered separately (oastDNSTrigger) so
// both channels are proven, either one PASSes.
func oastMarkerURL(collaborator, token string, managed *oastClientState) string {
	_ = managed
	return oast.MarkerURL(collaborator, token)
}

// oastDNSTrigger resolves token.<payload-host> so a DNS
// interaction lands even if the HTTP leg is egress-blocked.
// Best-effort: the error is returned for naming, never a
// PASS/FAIL by itself.
func oastDNSTrigger(collaborator, token string) error {
	u, err := url.Parse(collaborator)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("no collaborator host for DNS trigger")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = net.DefaultResolver.LookupHost(ctx, token+"."+u.Hostname())
	return err
}

// oastCallbackTest fetches a unique marker and PASSes only
// when the callback is actually observed: in a managed or
// external interactions log, or via the collaborator's
// /oast-check endpoint for a manual twin-style URL. A fetch
// alone never PASSes; an unobservable callback on a
// reachable collaborator is WARN, never FAIL.
func oastCallbackTest(home, collaborator string, managed *oastClientState) oastProbeResult {
	token := "shikari-setup-" + strings.TrimPrefix(oast.Token(), "shikari-")
	client := &http.Client{Timeout: 10 * time.Second}
	marker := oastMarkerURL(collaborator, token, managed)
	resp, fetchErr := client.Get(marker)
	markerStatus := 0
	if fetchErr == nil {
		markerStatus = resp.StatusCode
		_ = resp.Body.Close()
	}
	if fetchErr != nil && managed == nil {
		return oastProbeResult{"FAIL",
			"marker fetch failed (collaborator unreachable): " + tailLine(fetchErr.Error(), 160),
			"check the collaborator is reachable/alive, or restart managed: `shikari setup --only oast --oast-restart --probe`"}
	}
	// NEXT20: also fire the DNS leg for a managed payload
	// host, so an HTTP-egress-blocked network can still
	// prove the channel (and vice versa). Either observed
	// interaction PASSes; neither trigger alone does.
	var dnsErr error
	if managed != nil {
		dnsErr = oastDNSTrigger(collaborator, token)
	}
	logs := oastInteractionsLogs(home, managed)
	window := 12 * time.Second
	if managed != nil {
		window = 25 * time.Second
	}
	deadline := time.Now().Add(window)
	checkObservable := false
	var lastCheckErr error
	for i := 0; ; i++ {
		for _, p := range logs {
			if oastLogContainsToken(p, token) {
				detail := "callback observed in interactions log " + filepath.Base(p) + " for the probe token"
				if hit := oast.FindInLogs([]string{p}, token); hit != nil && hit.Protocol != "" {
					detail += " (protocol=" + hit.Protocol + " rung=" + oast.RungFor(hit.Protocol, "self-test") + ")"
				}
				return oastProbeResult{"PASS", detail, ""}
			}
		}
		if managed == nil && i%2 == 0 {
			hit, err := oast.Check(collaborator, token)
			if err == nil {
				checkObservable = true
				if hit {
					return oastProbeResult{"PASS", "callback observed via /oast-check for the probe token", ""}
				}
			} else {
				lastCheckErr = err
			}
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if managed != nil {
		detail := "no callback in interactsh-client log within 25s (HTTP path marker + DNS subdomain trigger both sent; PASS requires the observed callback) -- degraded: blind callbacks unavailable until this passes"
		if fetchErr != nil {
			detail += "; marker fetch also failed: " + tailLine(fetchErr.Error(), 120)
		}
		if dnsErr != nil {
			detail += "; DNS trigger also failed: " + tailLine(dnsErr.Error(), 120)
		}
		return oastProbeResult{"FAIL", detail,
			"restart managed (rewrites config/oast.yaml with the new URL): `shikari setup --only oast --oast-restart --probe`"}
	}
	if checkObservable {
		return oastProbeResult{"FAIL", "no callback observed via /oast-check within ~12s",
			"check the collaborator is recording callbacks, or switch to managed interactsh: `shikari setup --only oast --oast-managed --probe`"}
	}
	observed := "no interactions log under home"
	if len(logs) > 0 {
		observed = "probe token not observed in the interactions log(s) under home"
	}
	checkWhy := ""
	if lastCheckErr != nil {
		checkWhy = " and no working /oast-check (" + tailLine(lastCheckErr.Error(), 120) + ")"
	}
	return oastProbeResult{"WARN",
		fmt.Sprintf("callback unobservable from here: collaborator reachable (marker fetch HTTP %d) but %s%s; the callback may still be landing where this process cannot see it",
			markerStatus, observed, checkWhy),
		"use managed interactsh so the callback log is observable (`shikari setup --only oast --oast-managed --probe`), or run interactsh-client with its interactions log under runs/*interactions*.jsonl in the SHIKARI home and re-run `shikari doctor --probe`"}
}

var setupOASTCallback = oastCallbackTest

func oastSignal(home string, probe bool) setupSignal {
	scopeVal := ""
	target := ""
	if s, err := core.LoadScope(filepath.Join(home, "config", "scope.yaml")); err == nil {
		scopeVal, target = s.OASTURL, s.Target
	}
	collaborator, source := core.ResolveOASTURLAt(home, scopeVal)
	if collaborator == "" {
		// NEXT20: a pending/dead managed spawn (client exited
		// before printing a URL, or is still registering)
		// left state but no yaml -- name it instead of the
		// generic "not configured", or the user re-runs setup
		// blind to the half-started client.
		if st, ok := loadOASTClientState(home); ok && !st.Stopped {
			if oastProcessAlive(st.PID) {
				return setupSignal{"oast", "WARN", fmt.Sprintf("managed interactsh-client (pid %d) is running but has printed no collaborator URL yet -- degraded: blind callbacks unavailable until registration lands", st.PID),
					"wait a few seconds and re-run `shikari doctor --probe`, or restart: `shikari setup --only oast --oast-restart --probe`"}
			}
			return setupSignal{"oast", "FAIL", fmt.Sprintf("managed interactsh-client (pid %d) died before registering a collaborator URL -- degraded: blind callbacks unavailable (log: %s)", st.PID, st.LogPath),
				"check network egress to the interactsh server, then `shikari setup --only oast --oast-restart --probe`"}
		}
		return setupSignal{"oast", "WARN", "no OAST collaborator configured - blind findings stay needs-review, SSRF ceiling Medium",
			"run `shikari setup --only oast --oast-managed --oast-install --probe` (managed interactsh, callback-tested) or `--oast-url <your-collaborator>`; resolver: SHIKARI_OAST_URL env > config/oast.yaml > scope oast_url (legacy)"}
	}
	if err := oast.Valid(collaborator, target); err != nil {
		return setupSignal{"oast", "FAIL", "configured collaborator invalid: " + core.Redact(err.Error()),
			"set a valid own collaborator in config/oast.yaml (`collaborator: https://...`) or SHIKARI_OAST_URL, then re-run `shikari setup --only oast --probe`"}
	}
	host := collaborator
	if u, err := url.Parse(collaborator); err == nil {
		host = u.Host
	}
	detail := fmt.Sprintf("collaborator %s (source: %s)", host, source)
	// Lane C orphan report (report-only, never auto-kill):
	// registry rows whose helper still lives with a matching
	// cmdline but is not the managed state pid are named
	// here so duplicates stop accumulating silently.
	if orphanNote := oastOrphanNote(home); orphanNote != "" {
		detail += "; " + orphanNote
	}
	// NEXT21: a live client holds the interactions file, so an
	// oversized one cannot rotate until restart -- name it
	// instead of letting it grow silently. NEXT22: the note
	// must use the SAME effective bound the restart rotation
	// uses (env override included) and exact bytes -- before,
	// a file over a small env cap rotated on restart with
	// doctor never naming it, and MiB rounding printed
	// "0 MiB over the 8 MiB bound" for sub-MiB files.
	if fi, err := os.Stat(filepath.Join(home, "config", "oast-interactions.jsonl")); err == nil && fi.Size() > oastInteractionsMaxBytes() {
		detail += fmt.Sprintf("; interactions log %d bytes over the %d byte bound - rotates on next managed restart (rotated files stay harvestable, keep %d; restart now: `shikari setup --only oast --oast-restart --probe`)", fi.Size(), oastInteractionsMaxBytes(), oast.InteractionsKeep)
	}
	var managed *oastClientState
	if st, ok := loadOASTClientState(home); ok {
		stHost := ""
		if u, err := url.Parse(st.URL); err == nil {
			stHost = u.Host
		}
		switch {
		case st.Stopped:
			detail += "; managed interactsh-client deliberately stopped (--oast-stop) - auto-restart off until an explicit restart"
			return setupSignal{"oast", "WARN", detail,
				"restart it (rewrites config/oast.yaml with the new URL): `shikari setup --only oast --oast-restart --probe`"}
		case stHost != host:
			// State names a different collaborator than the
			// configured one: its log/death says nothing about
			// this probe (wave3c).
			detail += "; managed interactsh-client state names a different collaborator - ignored for this probe"
		case oastProcessAlive(st.PID):
			// NEXT20: name-checked liveness -- a recycled PID
			// belonging to another program read as "managed
			// running" and the probe then failed mysteriously.
			managed = &st
			detail += fmt.Sprintf("; managed interactsh-client running (pid %d, survives shell exit; stop: `shikari setup --only oast --oast-stop`)", st.PID)
		default:
			detail += "; managed interactsh-client pid is DEAD - its URL no longer receives callbacks (auto-restart revives it on the next shikari/hunt/diff start)"
			return setupSignal{"oast", "FAIL", detail,
				"restart now (rewrites config/oast.yaml with the new URL): `shikari setup --only oast --oast-restart --probe`, or just start shikari/hunt/diff and auto-restart does it"}
		}
	}
	if !probe {
		return setupSignal{"oast", "WARN", detail + "; callback self-test not run",
			"re-run with --probe for the live callback test (PASS only on an observed callback)"}
	}
	res := setupOASTCallback(home, collaborator, managed)
	switch res.Status {
	case "PASS":
		return setupSignal{"oast", "PASS", detail + "; " + res.Detail, ""}
	case "WARN":
		return setupSignal{"oast", "WARN", detail + "; " + res.Detail, res.Fix}
	default:
		fix := res.Fix
		if fix == "" {
			fix = "check the collaborator is reachable/alive, or restart managed: `shikari setup --only oast --oast-restart --probe`"
		}
		return setupSignal{"oast", "FAIL", detail + "; callback self-test FAILED: " + res.Detail, fix}
	}
}

func setupStepOAST(home string, opts setupOpts, sio *setupIO) setupSignal {
	sio.printf("  privacy: the collaborator operator sees callback metadata (source IP, timing, token). Public interactsh is fine for most work; run your own server for sensitive targets.\n")
	if opts.oastStop {
		stopped, _ := stopOASTClient(home)
		if stopped {
			return setupSignal{"oast", "WARN", "managed interactsh-client stopped - its URL no longer receives callbacks; the stop persists, so tool-start auto-restart stays off",
				"restart with `shikari setup --only oast --oast-restart --probe` (new URL, yaml rewritten, auto-restart back on)"}
		}
		return setupSignal{"oast", "WARN", "no managed interactsh-client state to stop",
			"start one with `shikari setup --only oast --oast-managed --probe`"}
	}
	if opts.oastURL != "" {
		target := ""
		if s, err := core.LoadScope(filepath.Join(home, "config", "scope.yaml")); err == nil {
			target = s.Target
		}
		if err := oast.Valid(opts.oastURL, target); err != nil {
			return setupSignal{"oast", "FAIL", "manual collaborator rejected: " + core.Redact(err.Error()),
				"use your own http(s) collaborator URL (never a metadata host, never the target itself)"}
		}
		if err := writeOASTYAML(home, opts.oastURL); err != nil {
			return setupSignal{"oast", "FAIL", "write config/oast.yaml: " + core.Redact(err.Error()),
				"check config/ is writable, then re-run"}
		}
		sio.printf("  collaborator saved to config/oast.yaml (env SHIKARI_OAST_URL still overrides it)\n")
		return oastSignal(home, opts.probe)
	}
	wantManaged := opts.oastManaged || opts.oastRestart
	if !wantManaged && sio.interactive {
		st, ok := loadOASTClientState(home)
		switch {
		case !ok:
			wantManaged = sio.askYesNo("  start a managed interactsh collaborator now (detached, survives shell exit)? [y/N]: ", false)
		case st.Stopped:
			// NEXT20: a stopped/dead managed client was never
			// offered a restart in the wizard -- Yes at the
			// step gate landed on a FAIL fix line instead.
			wantManaged = sio.askYesNo("  managed OAST is stopped - restart it now (new collaborator URL, auto-restart back on)? [y/N]: ", false)
			opts.oastRestart = wantManaged
		case !oastProcessAlive(st.PID):
			wantManaged = sio.askYesNo("  managed OAST client is dead - restart it now (new collaborator URL)? [y/N]: ", false)
			opts.oastRestart = wantManaged
		}
	}
	if wantManaged {
		if opts.oastRestart {
			// Late-poll before the restart truncates the
			// stdout log: callbacks that landed while the
			// tool was closed resolve first (interactions
			// JSONL is append-only and survives regardless).
			if st, ok := loadOASTClientState(home); ok {
				// NEXT143: shared consumer, count-only print hata.
				if counts := pollOASTLateHits(home, oastInteractionsLogs(home, &st), nil); counts.Resolved > 0 {
					sio.printf("  OAST late callback(s) resolved before restart: %d, candidate minted %d, chain reopened %d (journal oast-late.jsonl)\n", counts.Resolved, counts.Minted, counts.Reopened)
				}
			}
			_, _ = stopOASTClient(home)
		} else if st, ok := loadOASTClientState(home); ok && !st.Stopped && oastProcessAlive(st.PID) {
			sio.printf("  managed interactsh-client already running (pid %d) - reusing it\n", st.PID)
			return oastSignal(home, opts.probe)
		}
		binary, _, found := tools.Resolve("interactsh-client")
		if !found {
			install := opts.oastInstall
			if sio.interactive && !install {
				install = sio.askYesNo("  interactsh-client is not installed - install it from the catalog now? [y/N]: ", false)
			}
			if !install {
				return setupSignal{"oast", "WARN", "interactsh-client not installed - managed OAST cannot start",
					"install with consent: `shikari setup --only oast --oast-managed --oast-install --probe` (catalog download), or use --oast-url <your-collaborator>"}
			}
			sio.printf("  installing interactsh-client from the catalog...\n")
			if _, err := setupInstallTool("interactsh-client"); err != nil {
				return setupSignal{"oast", "FAIL", "interactsh-client install failed: " + core.Redact(err.Error()),
					"retry `shikari tools install interactsh-client`, or use --oast-url <your-collaborator>"}
			}
			binary, _, found = tools.Resolve("interactsh-client")
			if !found {
				return setupSignal{"oast", "FAIL", "interactsh-client installed but does not resolve on disk",
					"check `shikari tools status`, then re-run `shikari setup --only oast --oast-managed --probe`"}
			}
		}
		st, err := startManagedOAST(home, binary)
		if err != nil {
			return setupSignal{"oast", "FAIL", core.Redact(err.Error()),
				"check network egress to the interactsh server, then `shikari setup --only oast --oast-restart --probe`"}
		}
		sio.printf("  managed interactsh-client running detached (pid %d), collaborator saved to config/oast.yaml; stop: `shikari setup --only oast --oast-stop`, restart rewrites the yaml\n", st.PID)
	}
	return oastSignal(home, opts.probe)
}

// --- step 6: API keys ---

// setupKeysWalkOrder is free-first: identities with a free
// tier walk before paid/registration-heavy ones; the
// family identity (cloud, no single key) walks last.
func setupKeysWalkOrder() []string {
	return []string{
		"gitlab", "netlas", "hunter", "github", "pdcp", "wpscan",
		"zoomeye", "quake", "criminalip", "shodan", "censys_pat",
		"censys_legacy", "fofa", "cloud",
	}
}

func keysSignal(home string, probe bool, sio *setupIO) setupSignal {
	st := keys.NewStore(filepath.Join(home, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		return setupSignal{"keys", "FAIL", "config/keys.yaml does not parse: " + core.Redact(err.Error()),
			"fix or remove config/keys.yaml, then re-add with `shikari keys add <identity>`"}
	}
	stored := 0
	for _, e := range st.Entries {
		if e.HasMaterial() {
			stored++
		}
	}
	detail := fmt.Sprintf("%d of %d identities stored (values never shown)", stored, len(keys.Registry))
	if probe && stored > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		var bad, unknown []string
		for _, id := range st.IDs() {
			e, ok := st.Get(id)
			if !ok || !e.HasMaterial() {
				continue
			}
			r := keysValidator.Validate(ctx, id, *e)
			e.UpdateValidation(r)
			if sio != nil {
				sio.printf("  keys test %-14s %s - %s\n", id, r.Status, r.Detail)
			}
			switch r.Status {
			case keys.StatusInvalid, keys.StatusExpired:
				bad = append(bad, id)
			case keys.StatusUnknown:
				unknown = append(unknown, id)
			}
		}
		_ = st.Save()
		if len(bad) > 0 {
			return setupSignal{"keys", "FAIL", detail + "; live test FAILED for: " + strings.Join(bad, ", "),
				"rotate each with `shikari keys rotate <identity>` (revoke the old key at the vendor)"}
		}
		if len(unknown) > 0 {
			return setupSignal{"keys", "WARN", detail + "; live test unknown (no verifier/network) for: " + strings.Join(unknown, ", "),
				"unknown is not invalid - re-test later with `shikari keys test --all`"}
		}
		if stored == len(keys.Registry) {
			return setupSignal{"keys", "PASS", detail + "; every stored key live-tested ok", ""}
		}
		return setupSignal{"keys", "WARN", detail + "; stored keys live-tested ok, the rest are missing (key-gated hunters skip)",
			"add free ones first: `shikari setup --only keys` (gitlab, netlas, hunter walk first)"}
	}
	if stored == 0 {
		return setupSignal{"keys", "WARN", detail + " - key-gated hunters skip with a reason",
			"add free identities first with `shikari setup --only keys` (interactive, no-echo) or `shikari keys list --show-sources`"}
	}
	if stored < len(keys.Registry) {
		return setupSignal{"keys", "WARN", detail + "; missing identities' hunters skip",
			"walk the missing ones free-first: `shikari setup --only keys`; live-test stored: `shikari keys test --all`"}
	}
	return setupSignal{"keys", "PASS", detail, ""}
}

// addKeyValidated validates live and saves to the ACL store,
// mirroring `keys add` semantics: invalid never saves, network
// failure never saves, unknown-by-design saves with a warning.
func addKeyValidated(home, id, value, idVal, secretVal string, sio *setupIO) error {
	ident, ok := keys.Lookup(id)
	if !ok {
		return fmt.Errorf("unknown identity %q", id)
	}
	_ = ident
	st := keys.NewStore(filepath.Join(home, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		return err
	}
	ent := &keys.Entry{Value: value, ID: idVal, Secret: secretVal}
	if err := keys.ValidateShape(id, *ent); err != nil {
		return fmt.Errorf("refused: %v (nothing saved)", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := keysValidator.Validate(ctx, id, *ent)
	switch r.Status {
	case keys.StatusOK:
	case keys.StatusInvalid, keys.StatusExpired, keys.StatusQuotaExhausted:
		return fmt.Errorf("live validation failed (%s: %s) - nothing saved", r.Status, r.Detail)
	case keys.StatusUnknown:
		if r.NetworkError {
			return fmt.Errorf("could not validate (network): %s - nothing saved", r.Detail)
		}
		sio.printf("  warning: %s (saving as unknown)\n", r.Detail)
	default:
		return fmt.Errorf("unexpected validation status %q - nothing saved", r.Status)
	}
	ent.UpdateValidation(r)
	if err := st.Put(id, ent); err != nil {
		return err
	}
	sio.printf("  %s saved (%s) - %s\n", id, ent.Masked(), r.Detail)
	return nil
}

func setupStepKeys(home string, opts setupOpts, sio *setupIO) setupSignal {
	// Non-interactive adds from named env vars (values never
	// printed, never taken from argv).
	for id, envName := range opts.keyFromEnv {
		ident, ok := keys.Lookup(id)
		if !ok {
			sio.printf("  keys: unknown identity %q - skipped\n", id)
			continue
		}
		v := strings.TrimSpace(os.Getenv(envName))
		if v == "" {
			sio.printf("  keys: env %s empty/unset for %s - skipped\n", envName, id)
			continue
		}
		var err error
		if ident.Pair {
			err = fmt.Errorf("pair identity %s needs the interactive walk or `shikari keys add %s --from-env-id <VAR> --from-env %s`", id, id, envName)
		} else {
			err = addKeyValidated(home, id, v, "", "", sio)
		}
		if err != nil {
			sio.printf("  keys add %s: %s\n", id, core.Redact(err.Error()))
		}
	}
	if sio.interactive {
		st := keys.NewStore(filepath.Join(home, "config", "keys.yaml"))
		_ = st.Load()
		walk := opts.keysWalk
		if len(walk) == 0 {
			for _, id := range setupKeysWalkOrder() {
				if e, ok := st.Get(id); !ok || !e.HasMaterial() {
					walk = append(walk, id)
				}
			}
		}
		if len(walk) == 0 {
			sio.printf("  all identities already stored\n")
		}
		for _, id := range walk {
			ident, ok := keys.Lookup(id)
			if !ok {
				continue
			}
			if e, ok := st.Get(id); ok && e.HasMaterial() {
				continue
			}
			sio.printf("  %s (%s): %s\n", ident.ID, ident.Name, ident.Unlocks)
			if ident.SignupURL != "" {
				sio.printf("    get a key: %s\n", ident.SignupURL)
			}
			ans := strings.ToLower(sio.ask("    [Enter]=add now (no-echo input)  s=skip identity  q=stop keys walk: "))
			if ans == "q" {
				break
			}
			if ans == "s" || ans == "skip" {
				continue
			}
			var value, idVal, secretVal string
			var err error
			if ident.Pair {
				idVal, err = sio.askSecret("    " + ident.IDLabel + " (hidden): ")
				if err == nil {
					secretVal, err = sio.askSecret("    " + ident.SecretLabel + " (hidden): ")
				}
			} else {
				value, err = sio.askSecret("    " + ident.Name + " key (hidden): ")
			}
			if err != nil || (value == "" && secretVal == "") {
				sio.printf("    no value entered - skipped\n")
				continue
			}
			if err := addKeyValidated(home, id, value, idVal, secretVal, sio); err != nil {
				sio.printf("    keys add %s: %s\n", id, core.Redact(err.Error()))
			}
			_ = st.Load()
		}
	}
	return keysSignal(home, opts.probe || opts.keysTest, sio)
}

// --- step 7: Luna AI ---

// aiPingBothShapes pings the provider trying BOTH API shapes:
// OpenAI Responses (POST /v1/responses) then Chat Completions
// (POST /v1/chat/completions). Returns the shape that answered.
// Errors are classified (HTTP status / DNS / timeout / TLS) -
// host, URL and key never appear.
func aiPingBothShapes(key, provider, model, baseURL string) (shape string, err error) {
	base := strings.TrimSuffix(strings.TrimSpace(baseURL), "/")
	base = strings.TrimSuffix(base, "/v1")
	if base == "" {
		if provider == "agentrouter" {
			base = ai.DefaultAgentRouterBaseURL
		} else {
			base = ai.DefaultBaseURL
		}
	}
	if model == "" {
		if provider == "agentrouter" {
			model = ai.DefaultAgentRouterModel
		} else {
			model = ai.DefaultModel
		}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	attempt := func(path string, payload map[string]any) error {
		data, _ := json.Marshal(payload)
		req, rerr := http.NewRequest("POST", base+path, bytes.NewReader(data))
		if rerr != nil {
			return rerr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		resp, rerr := client.Do(req)
		if rerr != nil {
			return rerr
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("gateway HTTP %d", resp.StatusCode)
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			return fmt.Errorf("empty model response")
		}
		return nil
	}
	if err := attempt("/v1/responses", map[string]any{
		"model": model, "input": "Reply with the single word OK and nothing else.",
	}); err == nil {
		return "responses", nil
	} else {
		shapeErr := err
		if err2 := attempt("/v1/chat/completions", map[string]any{
			"model":    model,
			"messages": []map[string]string{{"role": "user", "content": "Reply with the single word OK and nothing else."}},
		}); err2 == nil {
			return "chat_completions", nil
		} else {
			return "", fmt.Errorf("responses: %s; chat_completions: %s", classifyAIErr(shapeErr), classifyAIErr(err2))
		}
	}
}

func classifyAIErr(err error) string {
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(msg, "HTTP "):
		return msg
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "dns"):
		return "gateway unreachable (DNS lookup failed)"
	case strings.Contains(lower, "connection refused"):
		return "gateway unreachable (connection refused)"
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline"):
		return "gateway unreachable (request timed out)"
	case strings.Contains(lower, "tls") || strings.Contains(lower, "certificate"):
		return "gateway unreachable (TLS handshake failed)"
	default:
		return "model call failed (gateway error)"
	}
}

var setupAIPing = aiPingBothShapes

func aiSignal(home string, probe bool) setupSignal {
	enabled, state := aiConfigStateAt(filepath.Join(home, "config", "ai.yaml"))
	provider := strings.ToLower(strings.TrimSpace(os.Getenv(ai.EnvProvider)))
	if provider == "" {
		provider = "xingchi"
	}
	model := strings.TrimSpace(os.Getenv(ai.EnvModel))
	if model == "" {
		if provider == "agentrouter" {
			model = ai.DefaultAgentRouterModel
		} else {
			model = ai.DefaultModel
		}
	}
	keyPresent := strings.TrimSpace(os.Getenv(ai.EnvAPIKey)) != ""
	if !enabled {
		return setupSignal{"ai", "WARN", "AI OFF (" + state + ") - deterministic rule engine; core runs 100% without AI",
			"enable with `shikari setup --only ai` (provider/base/model + env-only key, live-pinged both API shapes)"}
	}
	if !keyPresent {
		return setupSignal{"ai", "WARN", "AI enabled in config but SHIKARI_AI_API_KEY is unset - deterministic rule engine will run",
			"set SHIKARI_AI_API_KEY in your environment (env-only, never stored), then `shikari ai status`"}
	}
	if !probe {
		return setupSignal{"ai", "WARN", fmt.Sprintf("AI configured (%s/%s, key present) but not live-pinged", provider, model),
			"re-run with --probe or `shikari ai status` for the live ping"}
	}
	shape, err := setupAIPing(os.Getenv(ai.EnvAPIKey), provider, model, os.Getenv(ai.EnvBaseURL))
	if err != nil {
		return setupSignal{"ai", "FAIL", fmt.Sprintf("AI OFF - %s/%s ping failed both API shapes: %s; deterministic rule engine runs", provider, model, err.Error()),
			"check SHIKARI_AI_PROVIDER/BASE_URL/MODEL/API_KEY env, then `shikari ai status`"}
	}
	return setupSignal{"ai", "PASS", fmt.Sprintf("AI ON - %s/%s answered via %s shape", provider, model, shape), ""}
}

func setupStepAI(home string, opts setupOpts, sio *setupIO) setupSignal {
	aiPath := filepath.Join(home, "config", "ai.yaml")
	if opts.aiOff {
		_ = fileacl.WriteFileOwnerOnly(aiPath, []byte("enabled: false\n"))
		return setupSignal{"ai", "WARN", "AI OFF by operator choice (config/ai.yaml enabled: false) - deterministic rule engine; core runs 100% without AI",
			"enable later with `shikari setup --only ai`"}
	}
	provider := opts.aiProvider
	baseURL := opts.aiBaseURL
	model := opts.aiModel
	key := ""
	if opts.aiKeyEnv != "" {
		key = strings.TrimSpace(os.Getenv(opts.aiKeyEnv))
	}
	if sio.interactive {
		sio.printf("  Luna AI is optional. Provider xingchi (Responses) or agentrouter (Responses + Chat fallback). Key stays ENV-ONLY: tested in-process, never written to disk.\n")
		if provider == "" {
			provider = sio.ask("  provider [xingchi/agentrouter, Enter=keep current]: ")
		}
		if baseURL == "" {
			baseURL = sio.ask("  base URL (Enter=default for provider): ")
		}
		if model == "" {
			model = sio.ask("  model (Enter=default for provider): ")
		}
		if key == "" && strings.TrimSpace(os.Getenv(ai.EnvAPIKey)) == "" {
			entered, err := sio.askSecret("  API key (hidden, Enter=skip AI): ")
			if err == nil {
				key = entered
			}
		}
	}
	if provider == "" {
		provider = strings.ToLower(strings.TrimSpace(os.Getenv(ai.EnvProvider)))
	}
	if provider == "" {
		provider = "xingchi"
	}
	if provider != "xingchi" && provider != "agentrouter" {
		return setupSignal{"ai", "FAIL", fmt.Sprintf("unknown AI provider %q", provider),
			"use --ai-provider xingchi or --ai-provider agentrouter"}
	}
	if key == "" {
		key = strings.TrimSpace(os.Getenv(ai.EnvAPIKey))
	}
	if key == "" {
		// Nothing to ping: honest OFF, config untouched unless
		// the operator explicitly configured provider/model.
		return aiSignal(home, opts.probe)
	}
	// Persist non-secret config only; print exact env commands
	// (placeholder, never the value).
	if err := fileacl.WriteFileOwnerOnly(aiPath, []byte("enabled: true\n")); err != nil {
		return setupSignal{"ai", "FAIL", "write config/ai.yaml: " + core.Redact(err.Error()),
			"check config/ is writable, then re-run `shikari setup --only ai`"}
	}
	sio.printf("  AI key is env-only. Set it in your shell (value not shown/stored):\n")
	sio.printf("    PowerShell: $env:SHIKARI_AI_PROVIDER='%s'; $env:SHIKARI_AI_API_KEY='<paste-key>'\n", provider)
	if baseURL != "" {
		sio.printf("    PowerShell: $env:SHIKARI_AI_BASE_URL='%s'\n", baseURL)
	}
	if model != "" {
		sio.printf("    PowerShell: $env:SHIKARI_AI_MODEL='%s'\n", model)
	}
	sio.printf("    persistent (user env): setx SHIKARI_AI_PROVIDER %s  (set the key the same way, in your own terminal)\n", provider)
	if !opts.probe {
		return setupSignal{"ai", "WARN", fmt.Sprintf("AI configured (%s, key present in-process) but not live-pinged", provider),
			"re-run with --probe or `shikari ai status` after setting the env vars"}
	}
	shape, err := setupAIPing(key, provider, model, baseURL)
	if err != nil {
		return setupSignal{"ai", "FAIL", fmt.Sprintf("AI OFF - %s ping failed both API shapes: %s; deterministic rule engine runs", provider, err.Error()),
			"check provider/base/model/key, then re-run `shikari setup --only ai --probe`"}
	}
	effectiveModel := model
	if effectiveModel == "" {
		if provider == "agentrouter" {
			effectiveModel = ai.DefaultAgentRouterModel
		} else {
			effectiveModel = ai.DefaultModel
		}
	}
	return setupSignal{"ai", "PASS", fmt.Sprintf("AI ON - %s/%s answered via %s shape (key env-only, not stored)", provider, effectiveModel, shape), ""}
}

// oastOrphanNote reports matched helper-registry orphans
// (Lane C): helpers still alive with matching cmdline that
// are not the current managed client. Report-only -- the
// user confirms cleanup explicitly; a recycled PID is
// named as such and is never a kill candidate. Empty when
// the registry is clean.
func oastOrphanNote(home string) string {
	managedPID := 0
	if st, ok := loadOASTClientState(home); ok {
		managedPID = st.PID
	}
	reps, dropped, err := procguard.CheckOrphans(
		filepath.Join(home, "config"), procguard.LiveCmdline)
	if err != nil {
		return "helper registry unreadable: " + err.Error()
	}
	var notes []string
	seen := map[int]bool{}
	for _, r := range reps {
		if seen[r.Record.PID] || r.Record.PID == managedPID {
			continue
		}
		seen[r.Record.PID] = true
		switch r.Action {
		case "orphan-matched":
			notes = append(notes, fmt.Sprintf(
				"orphan helper %s pid %d (started %s) still running - reuse it or confirm cleanup; not auto-killed",
				r.Record.Name, r.Record.PID, r.Record.Started))
		case "pid-recycled":
			notes = append(notes, fmt.Sprintf(
				"helper registry pid %d recycled by another program - ignored, never killed",
				r.Record.PID))
		}
	}
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("helper registry has %d corrupt row(s)", dropped))
	}
	return strings.Join(notes, "; ")
}
