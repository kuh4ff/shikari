// Route-path tracing (wire-all Phase 2, Batch 2, 2026-11-28):
// traceroute. Recon context only — path info, no payload, no
// candidates, no findings. It traces the route to the target
// (and up to 4 live in-scope subdomains) so the hunter can see
// which hops / networks sit between the laptop and the target
// (CDN edges, cloud regions, anycast).
//
// traceroute is a Linux-only catalog tool (apt method,
// platforms linux/amd64 only, non_web_excluded class network
// in pipelines.json — it has NO pipelines argv), so it runs
// through the Batch 4 WSL layer in this same package
// (resolveLinuxTool / runResolvedTool / linuxTool in
// webscan.go) — the same placement reason as Batch 7's
// whois/dig/openssl: external already imports discovery, so
// discovery importing the WSL layer back would be an import
// cycle. The runner lives in package external; host selection
// reuses discovery.DigHosts (target first, then live
// in-scope names, capped).
//
// Invocation: `traceroute -n -m 15 -w 2 -q 1 <host>` —
// numeric output only (-n: no reverse DNS on hops, so no
// extra lookups), 15 hops max, 2s per-hop wait, 1 probe per
// hop (fast: at most ~30s per host, 60s context timeout).
// Default UDP probes (no -I): unprivileged, works inside
// WSL without root. Scope: hosts come from DigHosts (or the
// target IP itself for IP targets) — a host outside scope is
// never traced. Every run uses a context timeout (read BEFORE
// cancel() — runResolvedTool owns that trap);
// ToolStart/ToolDone come from runResolvedTool.
//
// WSL-missing warns "install WSL or Linux", never fails the
// run. A host that fails (timeout, exit error, unparseable
// output) is recorded with its Error in traceroute.json and
// the run continues with the next host — one dead route never
// fails the whole summary.
package external

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

// tracerouteTimeout bounds one host's trace: 15 hops x 2s
// wait is 30s worst-case per host, so 60s absorbs a slow hop
// set with headroom. maxTracerouteHosts bounds the whole run
// (target + 4 live subdomains); a larger enum's tail shares
// the target's path and adds no recon signal.
const (
	tracerouteTimeout  = 60 * time.Second
	maxTracerouteHosts = 5
)

// TracerouteHop is one hop of one trace: the hop number and
// the responding IP (empty when the hop stayed silent —
// "* * *"). Hops are kept in trace order.
type TracerouteHop struct {
	Hop int    `json:"hop"`
	IP  string `json:"ip,omitempty"`
}

// TracerouteHostResult is one host's trace in traceroute.json.
type TracerouteHostResult struct {
	Host    string          `json:"host"`
	Hops    []TracerouteHop `json:"hops,omitempty"`
	LastHop string          `json:"last_hop,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// TracerouteSummary is discovery/traceroute.json.
type TracerouteSummary struct {
	Tool      string                 `json:"tool"`
	Found     bool                   `json:"found"`
	Ran       bool                   `json:"ran"`
	Note      string                 `json:"note"`
	Generated string                 `json:"generated"`
	Hosts     []TracerouteHostResult `json:"hosts,omitempty"`
}

// tracerouteHosts returns the hosts traceroute may trace: the
// target IP itself for IP targets (DigHosts drops IPs —
// traceroute traces addresses, so the IP check has to live
// here), else discovery.DigHosts (target first, then live
// in-scope names, capped at maxTracerouteHosts).
func tracerouteHosts(s *core.Scope, results []discovery.SubdomainResult) []string {
	if s == nil {
		return nil
	}
	if ip := net.ParseIP(strings.TrimSpace(s.Target)); ip != nil {
		return []string{ip.String()}
	}
	var live []discovery.SubdomainResult
	for _, r := range results {
		if r.Live {
			live = append(live, r)
		}
	}
	return discovery.DigHosts(s, live, maxTracerouteHosts)
}

// ParseTracerouteLines parses `traceroute -n` output: one hop
// per line, ` N  <ip>  <ms> ...` or ` N  * * *` for a silent
// hop. Banner lines ("traceroute to ...") carry no leading hop
// number and are dropped. A `hostname (ip)` token is accepted
// defensively (a build without -n), but -n output is plain
// IPs. Lines are kept in trace order; a malformed line is
// skipped, never fatal — the caller reports the hop count it
// actually parsed.
func ParseTracerouteLines(data []byte) ([]TracerouteHop, error) {
	var hops []TracerouteHop
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.Atoi(fields[0])
		if err != nil || n < 1 {
			continue
		}
		hop := TracerouteHop{Hop: n}
		for _, f := range fields[1:] {
			if f == "*" {
				break
			}
			if ip := net.ParseIP(strings.Trim(f, "()")); ip != nil {
				hop.IP = ip.String()
				break
			}
			// Anything else (a hostname token, "ms",
			// timings) is skipped — the scan continues
			// for a "(ip)" token further along the line.
		}
		hops = append(hops, hop)
	}
	return hops, nil
}

// RunTraceroute traces the route to the in-scope hosts (see
// tracerouteHosts) and writes discovery/traceroute.json.
// Recon context only: no candidates, no findings, no merge
// into the inventory. The summary is written in every case;
// a WSL/binary miss skips with a reason, never fails the run.
func RunTraceroute(s *core.Scope, results []discovery.SubdomainResult, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	// resolveLinuxTool's skip string is only computed when
	// needed below; Found is the binary-presence answer
	// (Batch 7 RunWhois shape).
	_, trSkip := resolveLinuxTool("traceroute")
	found := trSkip == ""
	sum := TracerouteSummary{Tool: "traceroute", Found: found, Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) discovery.ToolStatus {
		sum.Note = note
		_ = writeReconSummary(outDir, "traceroute.json", sum)
		return discovery.ToolStatus{Tool: "traceroute", Found: found, Ran: false, Note: note}
	}
	hosts := tracerouteHosts(s, results)
	if len(hosts) == 0 {
		return fail("traceroute: no in-scope host to trace (IP or single-label target — nothing to trace)")
	}
	lt, skip := resolveLinuxTool("traceroute")
	if skip != "" {
		return fail("traceroute: " + skip)
	}
	failures := 0
	for _, h := range hosts {
		rec := TracerouteHostResult{Host: h}
		out, exit, timedOut, err := runResolvedToolStrat(lt, tracerouteTimeout, -1, strat, "-n", "-m", "15", "-w", "2", "-q", "1", h)
		switch {
		case timedOut:
			rec.Error = "traceroute timed out after " + tracerouteTimeout.String()
			failures++
		case err != nil:
			rec.Error = fmt.Sprintf("traceroute failed (exit %d): %s", exit, tailString(string(out), 200))
			failures++
		default:
			hops, _ := ParseTracerouteLines(out)
			rec.Hops = hops
			for _, hp := range hops {
				if hp.IP != "" {
					rec.LastHop = hp.IP
				}
			}
			if len(hops) == 0 {
				rec.Error = "traceroute ran but produced no parsable hop lines — raw output is in the event stream, not a route"
				failures++
			}
		}
		sum.Hosts = append(sum.Hosts, rec)
	}
	sum.Ran = true
	totalHops := 0
	for _, rec := range sum.Hosts {
		totalHops += len(rec.Hops)
	}
	sum.Note = fmt.Sprintf("traceroute: %d host(s) traced, %d hop(s) recorded", len(sum.Hosts), totalHops)
	if failures > 0 {
		sum.Note += fmt.Sprintf(" (%d host(s) failed — see traceroute.json)", failures)
	}
	if err := writeReconSummary(outDir, "traceroute.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "traceroute", Found: true, Ran: true,
			Note: "traceroute: cannot write traceroute.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "traceroute", Found: true, Ran: true, Note: sum.Note}
}
