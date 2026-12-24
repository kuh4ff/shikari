package discovery

// Generic multiflow variant executor (Lane C, batch-1): runs
// ONE recon/scan variant argv through the same lease choke
// point as the legacy runners and RunPortVariant
// (runToolStrat / runToolStdinStrat -> runToolCmd: per-host
// aggregate lease with fair rate rewrite, toolwatch
// progress/stall/hard-cap verdicts, journal skip records,
// drift note, raw stream). This file deliberately does NOT
// parse output: the caller owns parsing, because each tool
// family (host list, URL list, JSONL candidates) parses
// differently and a parse failure must surface as a named
// degraded record in the caller's ledger, not as fabricated
// rows here.
//
// Scope is fail-closed exactly like RunPortVariant: the
// target host (a bare host or a URL whose hostname is
// extracted) must be in scope before any launch, argv[0]
// must equal the tool name, and a missing binary is a named
// skip in ToolStatus. Lease denial keeps Ran=false /
// Status="skipped" from runToolCmd -- it is never upgraded
// to a fake "ran".

import (
	"net"
	"net/url"
	"strings"

	"shikari/core"
)

// variantTargetHost extracts the hostname a variant target
// names: a bare host, host:port, or an http(s) URL. Anything
// unparseable yields "" and the caller fails closed.
func variantTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	// Bare host, possibly host:port or host/path (builders
	// pass URLs for paths, but strip defensively).
	if i := strings.Index(target, "/"); i >= 0 {
		target = target[:i]
	}
	if h, _, err := net.SplitHostPort(target); err == nil {
		target = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
}

// RunToolVariant executes one multiflow variant argv for a
// recon/scan tool and returns the raw combined stdout the
// choke point captured plus its ToolStatus. stdin is fed to
// the tool when non-empty (host/URL list tools); the lease
// accounting in runToolCmd sees the same stdin, so a list
// input cannot burst past the per-host rate budget.
func RunToolVariant(s *core.Scope, outDir, host, tool string, argv []string, stdin string, timeoutSec int) ([]byte, ToolStatus) {
	hostname := variantTargetHost(host)
	if s == nil || hostname == "" || !s.HostAllowed(hostname) {
		return nil, ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " multiflow variant: host " + hostname + " not in scope (fail-closed, not launched)"}
	}
	if tool == "" || len(argv) == 0 || argv[0] != tool {
		return nil, ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " multiflow variant: argv/tool mismatch (not launched)"}
	}
	if timeoutSec <= 0 {
		timeoutSec = 300
	}
	if stdin != "" {
		return runToolStdinStrat(outDir, tool, timeoutSec, stdin, nil, argv[1:]...)
	}
	return runToolStrat(outDir, tool, timeoutSec, nil, argv[1:]...)
}
