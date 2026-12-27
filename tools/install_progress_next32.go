package tools

// Install progress + named failures (NEXT32 human lane).
//
// Lane A: `tools install uro` sat blank ~70s (pip output went
// to a temp file nobody streamed), then failed with a bare
// `exit status 120` and the real pip stderr hidden. Long
// installs now emit a stage line before they start and a
// heartbeat while the child runs, and every child failure
// carries a named reason + bounded redacted stderr tail (or an
// explicit "no output captured" line) + the resume next step.

import (
	"fmt"
	"strings"
	"time"
)

// installHeartbeatInterval is how often a running install
// child reports it is still alive. Tests shrink it.
var installHeartbeatInterval = 5 * time.Second

// startInstallHeartbeat emits "<label>: still running (Ns
// elapsed)" until the returned stop func is called.
func startInstallHeartbeat(label string) func() {
	if label == "" {
		return func() {}
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		t := time.NewTicker(installHeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				downloadProgressf("%s: still running (%ds elapsed, output shown on failure)", label, int(time.Since(start).Seconds()))
			}
		}
	}()
	return func() { close(done) }
}

// namedInstallFailure classifies a child failure into a named
// reason the user can act on. "" when nothing specific is
// known (the stderr tail then carries the wajah).
func namedInstallFailure(out string, err error) string {
	low := strings.ToLower(out + " " + errString(err))
	switch {
	case strings.Contains(low, "proxy authentication required"), strings.Contains(low, "407"):
		return "proxy-auth: the proxy named by HTTP(S)_PROXY/ALL_PROXY rejected its credentials (withheld); fix the proxy env user:pass or unset it, then retry"
	case classifySpaceErr(fmt.Errorf("%s", low)) == "quota":
		return "disk-quota: destination quota exceeded; free quota/space or point SHIKARI_TOOLS_BUNDLED_DIR at a roomier disk, then retry (partial downloads resume)"
	case classifySpaceErr(fmt.Errorf("%s", low)) == "disk-full":
		return "disk-full: no space left on the destination; free space or point SHIKARI_TOOLS_BUNDLED_DIR at a roomier disk, then retry (partial downloads resume)"
	case strings.Contains(low, "certificate"), strings.Contains(low, "tls"), strings.Contains(low, "ssl"):
		return "tls/ca: certificate verification failed; behind a corporate proxy set SSL_CERT_FILE (or CURL_CA_BUNDLE) to its CA bundle, then retry"
	case strings.Contains(low, "no matching distribution"), strings.Contains(low, "could not find a version"):
		return "package-not-found: the package index has no matching distribution (wrong name/version, or the index is unreachable through the proxy)"
	case strings.Contains(low, "connection"), strings.Contains(low, "timed out"), strings.Contains(low, "temporary failure in name resolution"):
		return "network: connection/DNS failure during download; check proxy env (HTTP(S)_PROXY/ALL_PROXY) and retry - partial downloads resume"
	}
	return ""
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// childFailureText renders one install-child failure: named
// reason first, then the bounded redacted stderr tail, then
// the resume next step. A child that printed nothing says so
// explicitly instead of leaving a bare exit status.
func childFailureText(label string, out []byte, err error) string {
	var b strings.Builder
	if reason := namedInstallFailure(string(out), err); reason != "" {
		b.WriteString(reason + "\n")
	}
	tail := strings.TrimSpace(tailString(RedactProxySecrets(string(out)), 2048))
	if tail == "" {
		b.WriteString("(child produced no stdout/stderr before failing - exit status above is all it reported)\n")
	} else {
		b.WriteString("child output tail:\n" + tail + "\n")
	}
	b.WriteString("next: fix the named cause above, then re-run the same `shikari tools install <name>` (downloads resume from .part where one exists)")
	_ = label
	return b.String()
}
