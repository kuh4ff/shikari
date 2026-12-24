// Direct shodan runner (cred-lane Phase 2, Batch 9;
// DESIGN.md §1 A3a/C4, PLAN.md Batch 9 item 1).
//
// The shodan CLI (shodan-python, catalog `shodan`, pip) takes
// its key from SHODAN_API_KEY env or from its own config file
// (`shodan init` writes ~/.config/shodan/api_key). SHIKARI
// injects the STORED key via the child env (B3 chain:
// store → env → uncover provider-config.yaml — the same
// identity that feeds the uncover shodan engine), never asks
// the user twice, and never writes the tool's own config.
//
// What it runs: `shodan host <ip>` — a host lookup, which
// spends NO query credits (free tier: 100 query + 100 scan
// credits/month; search/count/download spend them, host does
// not). The target is resolved to one IP first (a domain
// target resolves via the system resolver; an IP target is
// used as-is). Only in-scope hosts are ever queried: the
// target itself is in scope by definition, and the runner
// never follows a returned hostname to a new query.
//
// Output: `shodan host` prints a pretty table (no --json;
// --format is pretty|tsv). parseShodanHost reads the pretty
// table tolerantly — port rows (`443/tcp  https  ...`),
// the `hostnames` line, and CVE tokens — and records ports,
// hostnames, org (best-effort) and CVE ids. If the shape is
// unrecognised the summary says so (0 ports, raw byte count)
// instead of inventing ports. Results are recon hints only:
// nothing is merged into the inventory and nothing returned
// is ever probed.
package external

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const shodanTimeout = 120 * time.Second

// shodanNoKeyNote is the one missing-key skip wording, shared
// by RunShodan (gate before DNS) and RunShodanHost.
const shodanNoKeyNote = "shodan: no Shodan API key configured — run `shikari keys add shodan` (sign up: https://www.shodan.io)"

// ShodanSummary is shodan.json: the host lookup for one IP.
type ShodanSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	Target    string   `json:"target"`
	IP        string   `json:"ip"`
	Org       string   `json:"org,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	Vulns     []string `json:"vulns,omitempty"`
	RawBytes  int      `json:"raw_bytes"`
}

// hasShodanKey reports whether a Shodan key is configured,
// through the §3.1 chain (stored value, then
// SHODAN_API_KEY, then the uncover provider-config.yaml
// shodan section). The key reaches the CLI via the child env
// only (shodanChildEnv).
func hasShodanKey() bool {
	return resolvePresent("shodan")
}

// shodanArgv builds the shodan argv: `shodan host <ip>`.
// No credential anywhere on it — the key travels as
// SHODAN_API_KEY on the child env (see shodanChildEnv).
func shodanArgv(path, ip string) []string {
	return []string{path, "host", ip}
}

var (
	// shodanPortRow matches a pretty-table port row:
	// "443/tcp  https  CloudFlare  403 Forbidden".
	shodanPortRow = regexp.MustCompile(`^(\d+)/(tcp|udp)\b`)
	// shodanCVE matches a CVE token anywhere in the output.
	shodanCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// parseShodanHost parses `shodan host` pretty output. Ports
// come from port rows; hostnames from a `hostnames` line
// ("hostnames  one.one.one.one" or "Hostnames: a, b");
// org is the first non-empty, non-IP line that is not a
// header/ports line (best-effort — the pretty format puts the
// org on the line under the IP); CVE ids are collected
// wherever they appear. Everything is deduped and sorted;
// a shape that yields nothing is reported as 0 ports, never
// padded with a guess.
func parseShodanHost(out []byte) (org string, hostnames []string, ports []int, vulns []string) {
	seenHost := map[string]bool{}
	seenPort := map[int]bool{}
	seenVuln := map[string]bool{}
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		for _, v := range shodanCVE.FindAllString(line, -1) {
			if !seenVuln[v] {
				seenVuln[v] = true
				vulns = append(vulns, v)
			}
		}
		if m := shodanPortRow.FindStringSubmatch(line); m != nil {
			if p, err := strconv.Atoi(m[1]); err == nil && p > 0 && p <= 65535 && !seenPort[p] {
				seenPort[p] = true
				ports = append(ports, p)
			}
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "hostnames") {
			rest := strings.TrimSpace(line[len("hostnames"):])
			rest = strings.TrimPrefix(rest, ":")
			for _, h := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
				if h != "" && !seenHost[h] {
					seenHost[h] = true
					hostnames = append(hostnames, h)
				}
			}
			continue
		}
		if org == "" && !strings.HasPrefix(lower, "ports") && !strings.HasPrefix(lower, "os") &&
			!strings.HasPrefix(lower, "country") && !strings.HasPrefix(lower, "city") &&
			net.ParseIP(line) == nil && !strings.Contains(line, "-----") {
			// Best-effort org: the pretty format prints the
			// org on its own line under the IP. A line that
			// looks like a banner or a key: value pair is
			// not an org.
			if !strings.Contains(line, ":") {
				org = line
			}
		}
	}
	sort.Ints(ports)
	sort.Strings(hostnames)
	sort.Strings(vulns)
	return org, hostnames, ports, vulns
}

// resolveScopeIP resolves a scope target to one IP: an IP
// target is used as-is; a domain target resolves via the
// system resolver (IPv4 preferred, first answer wins). The
// lookup is DNS only — no packet is sent to the target.
func resolveScopeIP(target string) (string, error) {
	if ip := net.ParseIP(strings.TrimSpace(target)); ip != nil {
		return ip.String(), nil
	}
	ips, err := net.LookupIP(strings.TrimSpace(target))
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot resolve %q to an IP: %v", target, err)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return ips[0].String(), nil
}

// RunShodanHost runs `shodan host <ip>` for one already-known
// IP and writes shodan.json under outDir. Gated on a
// configured Shodan key (hasShodanKey): without one the CLI
// cannot authenticate, so the run skips with that reason
// instead of burning a failed call. The resolved key reaches
// the CLI as SHODAN_API_KEY on the child env only.
func RunShodanHost(ip, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if strings.TrimSpace(ip) == "" || net.ParseIP(strings.TrimSpace(ip)) == nil {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: "shodan: no IP to look up"}
	}
	if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil &&
		(parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified()) {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: "shodan: resolved IP is private/reserved - not sent to Shodan"}
	}
	if !hasShodanKey() {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: shodanNoKeyNote}
	}
	path, _, ok := tools.Resolve("shodan")
	if !ok {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: "shodan not installed - run `shikari tools install shodan`"}
	}
	ip = strings.TrimSpace(ip)
	argv := shodanArgv(path, ip)
	// Lane E root cause (19 Dec 2026, live-proven): the shodan
	// CLI does NOT read SHODAN_API_KEY -- get_api_key() reads
	// only ~/.config/shodan/api_key, so the child-env injection
	// always failed with "run shodan init" (exit 1) while
	// `keys test shodan` and uncover both passed. The resolved
	// key now reaches the CLI through a private temp home
	// (0600 api_key, deleted after the run); the user's own
	// shodan config is never written.
	childEnv, cleanup := shodanChildEnvWithConfig()
	defer cleanup()
	out, _, timedOut, runErr := runReconEnvWithStrategy("", shodanTimeout, -1, childEnv, strat, argv...)
	if timedOut {
		return discovery.ToolStatus{Tool: "shodan", Found: true, Ran: true,
			Note: "shodan timed out after " + shodanTimeout.String() + " on " + ip}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "shodan", Found: true, Ran: true,
			Note: fmt.Sprintf("shodan failed on %s: %v (check the Shodan key is valid)", ip, runErr)}
	}
	org, hostnames, ports, vulns := parseShodanHost(out)
	sum := ShodanSummary{Tool: "shodan", Found: true, Ran: true, IP: ip,
		Org: org, Hostnames: hostnames, Ports: ports, Vulns: vulns, RawBytes: len(out)}
	if len(ports) == 0 {
		sum.Note = fmt.Sprintf("shodan: host %s returned %d byte(s) but no port rows parsed — output shape unrecognised, no ports invented", ip, len(out))
	} else {
		sum.Note = fmt.Sprintf("shodan: %s (%s) exposes %d port(s), %d hostname(s), %d CVE(s) — recon hints only, never probed",
			ip, org, len(ports), len(hostnames), len(vulns))
	}
	if err := writeReconSummary(outDir, "shodan.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "shodan", Found: true, Ran: true,
			Note: "shodan: cannot write shodan.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "shodan", Found: true, Ran: true, Note: sum.Note}
}

// RunShodan resolves the scope target to one IP and runs the
// direct shodan host lookup for it (RunShodanHost). The key
// gate fires BEFORE DNS resolution: without a key the skip
// names the missing key (the actionable reason) even when
// the machine is offline and resolution would fail first -
// the ordering defect the 15 Dec 2026 full suite exposed.
// A domain that does not resolve (key present) skips with
// that reason — the runner never queries Shodan for a name
// it cannot turn into an IP.
func RunShodan(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: "shodan: no scope target"}
	}
	if !hasShodanKey() {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: shodanNoKeyNote}
	}
	ip, err := resolveScopeIP(s.Target)
	if err != nil {
		return discovery.ToolStatus{Tool: "shodan", Found: false, Ran: false,
			Note: "shodan: " + err.Error()}
	}
	st := RunShodanHost(ip, outDir, strat)
	if sum, err := readShodanSummary(outDir); err == nil {
		sum.Target = s.Target
		_ = writeReconSummary(outDir, "shodan.json", sum)
	}
	return st
}

// readShodanSummary re-reads shodan.json so RunShodan can
// stamp the scope target onto it. A missing/unreadable file
// is not an error here — the status already carries the note.
func readShodanSummary(outDir string) (ShodanSummary, error) {
	data, err := os.ReadFile(filepath.Join(outDir, "shodan.json"))
	if err != nil {
		return ShodanSummary{}, err
	}
	var sum ShodanSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return ShodanSummary{}, err
	}
	return sum, nil
}

// shodanChildEnvWithConfig builds the shodan CLI child env: a
// temp home holding .config/shodan/api_key (0600) with the
// resolved key, HOME/USERPROFILE pointed at it, plus the
// SHODAN_API_KEY assignment for any build that honours it.
// Cleanup removes the temp home (and the key copy with it).
// With no resolved key it degrades to the plain child env.
func shodanChildEnvWithConfig() ([]string, func()) {
	env := shodanChildEnv()
	res, err := resolveCredential("shodan")
	if err != nil || res.Source == "missing" || res.Entry.Value == "" {
		return env, func() {}
	}
	home, err := os.MkdirTemp("", "shikari-shodan-home-")
	if err != nil {
		return env, func() {}
	}
	cleanup := func() { _ = os.RemoveAll(home) }
	dir := filepath.Join(home, ".config", "shodan")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		cleanup()
		return env, func() {}
	}
	if err := os.WriteFile(filepath.Join(dir, "api_key"), []byte(res.Entry.Value), 0o600); err != nil {
		cleanup()
		return env, func() {}
	}
	env = append(env, "HOME="+home, "USERPROFILE="+home)
	return env, cleanup
}
