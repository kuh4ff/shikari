// Batch 8 service enumeration (wire-all Phase 2): enum4linux-ng,
// enum4linux-ng, smbmap, smbclient, onesixtyone, snmpcheck,
// snmpwalk, braa, smtp-user-enum, swaks, responder.
//
// Safety shape (INVENTORY.md "Exploitation shape" + Phase 2
// conventions):
//   - Every runner is scope-guarded (scope.HostAllowed) and writes
//     a <tool>.json summary via writeReconSummary. A missing binary
//     is a skip with an install hint, never a hunt failure.
//   - All 11 tools are Linux-only apt tools: they resolve through
//     resolveLinuxTool (WSL on the Windows laptop, native on
//     Linux), the same as joomscan.
//   - Port-gated: SMB tools run only when TCP 445 or 139 is open,
//     SNMP tools only when UDP 161 is open, SMTP tools only when
//     TCP 25 or 587 is open — read from discovery/ports.json
//     (naabu/nmap, LoadOpenPorts below). No ports.json, or no open
//     port in the family, is a skip with a reason, never a probe
//     at a closed port. On a web target (hostinger.com) these
//     ports are essentially never open, so these runners will
//     normally skip — that is the honest outcome, not a failure.
//   - --approve gates (never on by default): --approve enum for
//     the four SMB tools, --approve snmp for the four SNMP tools,
//     --approve smtp for smtp-user-enum/swaks, --approve poison
//     for responder. No gate, no run.
//   - Read-only enumeration only: enum4linux-ng/-ng list shares,
//     users and groups via a null session; smbmap/smbclient list
//     shares (smbclient -L only — no -c get/put, no writes);
//     onesixtyone/snmpcheck/snmpwalk/braa only READ SNMP data
//     with the default community (public/private where the tool
//     needs a list); smtp-user-enum only asks VRFY whether a name
//     exists; swaks only probes capabilities and, behind a second
//     confirmation-gate check, tests relay with MAIL FROM/RCPT TO
//     and quits before DATA — no mail is ever delivered.
//   - responder runs ONLY in analyze mode (-A): it listens and
//     reports LLMNR/NBT-NS/mDNS queries without responding.
//     Poisoning (answering queries, rogue servers, WPAD) is NOT
//     wired — it needs a LAN position, actively answers other
//     hosts' queries, and can disrupt a production LAN. Analyze
//     mode captures no hashes (nothing answers, so nothing
//     authenticates); the runner never reads Responder's log
//     directory, and any Responder-Session.log the tool drops in
//     the run dir is removed after the run.
//   - No secrets anywhere: community strings are the well-known
//     defaults (public/private), never credentials; swaks --to is
//     the hunter's own mailbox, stored only as its sha256 in
//     summaries; responder requester IPs/hostnames are local-LAN
//     observations, not credentials.
//
// pipelines.json drift (left UNCHANGED per convention; none of
// the 15 Batch 8 tools has a pipelines.json entry at all, so the
// argv below is the real argv, verified against upstream docs):
//   - enum4linux-ng: `enum4linux-ng -a <host>` (null session, all
//     enumeration). enum4linux-ng: `enum4linux-ng -A <host>`.
//   - smbmap: `smbmap -H <host> -P <port> --no-write-check
//     --no-banner --no-color --no-update` (batch05: the default
//     write check CREATES directories/files on shares, so the
//     read-only claim was false; WRITE is now unproven and a
//     READ,WRITE row from another build still escalates).
//     smbclient: `smbclient -L <host> -N -p <port> -t 10`
//     (batch05: default port is 139, so a 445-only host failed).
//   - onesixtyone: `onesixtyone -w 200 -c <communities-file>
//     <host>` (batch05: -w default 10ms = 100 pps).
//   - snmpcheck: `snmp-check <host> -c public -v 2c -t 2 -r 0
//     -d` (batch05: -t is TIMEOUT, host is positional -- the old
//     `-t <host>` argv could never run; -w write-detect never
//     used, -d skips the TCP-connection table).
//   - snmpwalk: `snmpwalk -v2c -c public -t 2 -r 1 -On <host>
//     .1.3.6.1.2.1.1` (batch05: -On numeric OIDs, no MIB files)
//     (system subtree only — a full-tree walk is unbounded
//     output; the system subtree is the fingerprinted signal).
//   - braa: `braa public@<host>:.1.3.6.1.2.1.1` (record-only: its
//     signal duplicates snmpwalk's, so it writes braa.json and
//     emits no candidates).
//   - smtp-user-enum (Kali 1.2, pentestmonkey Perl):
//     `smtp-user-enum -m 1 -M VRFY -U <users-file> -t <host> -p
//     <port>` (batch05: -m is worker processes, default 5; a
//     hit is VRFY-positive 250 OR ambiguous 252 -- never
//     "confirmed"); a hit prints `<host>: <user> exists` (the Python
//     rewrite prints `[SUCC] <user> 250 ...` — both are parsed).
//   - swaks: `--server <host> --port <port> --to <addr> --from
//     <addr> --quit-after <stage>`; EHLO probe quits after EHLO
//     (capabilities only), the relay probe quits after RCPT (no
//     DATA, no mail delivered).
//   - responder: `responder -I <iface> -A` (analyze only).
package external

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

const (
	// Batch 8 caps (same order of magnitude as the Batch 5
	// runners they sit beside).
	maxSvcHosts = 2 // hosts per family per hunt

	swaksTimeout = 60 * time.Second
)

// b8ProofHash is the sha256 hex of s, for candidate Proof fields
// and signal comparisons. (Named b8* because Batch 5 already
// defines proofHash in webhunt.go; the two must not collide when
// both batches are applied.)
func b8ProofHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------
// discovery/ports.json loader + family host selection
// ---------------------------------------------------------------------

// svcPortsDoc is the discovery/ports.json payload (see
// discovery/ports.go portsDoc): the open-port rows plus whether a
// real scan happened. When no scanner ran, scanned is false and
// ports is empty — the forwarded web ports are ASSUMED, not
// scanned, and must never gate an enum run.
type svcPortsDoc struct {
	Target  string                 `json:"target"`
	Ports   []discovery.PortResult `json:"ports"`
	Scanned bool                   `json:"scanned"`
	Note    string                 `json:"note"`
}

// LoadOpenPorts reads <runDir>/discovery/ports.json (written by
// discovery RunPorts). A missing file is an error naming
// `shikari discover`; an unscanned file is NOT an error — the
// caller gets scanned=false and an empty port list, and skips
// with a reason that names the missing scanner.
func LoadOpenPorts(runDir string) ([]discovery.PortResult, bool, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "ports.json"))
	if err != nil {
		return nil, false, fmt.Errorf("svc-enum: no discovery/ports.json (%v) — run `shikari discover` first (naabu/nmap port data gates every service-enum runner)", err)
	}
	var doc svcPortsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false, fmt.Errorf("svc-enum: discovery/ports.json is not valid JSON: %v", err)
	}
	return doc.Ports, doc.Scanned, nil
}

// svcFamilyPorts selects the in-scope hosts with an open port in
// want (one row per host, first-seen order, capped at
// maxSvcHosts). Hosts are scope-checked here AND re-checked by
// each runner before the tool runs (defense in depth: a port row
// must never hand an out-of-scope host to a tool).
func svcFamilyPorts(ports []discovery.PortResult, scope *core.Scope, want map[int]bool) []discovery.PortResult {
	seen := map[string]bool{}
	var out []discovery.PortResult
	for _, p := range ports {
		if !want[p.Port] || p.Host == "" {
			continue
		}
		if !scope.HostAllowed(p.Host) {
			continue
		}
		if seen[p.Host] {
			continue
		}
		seen[p.Host] = true
		out = append(out, p)
		if len(out) >= maxSvcHosts {
			break
		}
	}
	return out
}

var (
	svcSMTPPorts = map[int]bool{25: true, 587: true}
)

// svcHostsOrSkip is the shared port-gate preamble for one family:
// it selects the family's hosts and, when there are none, returns
// the skip reason (empty hosts + non-empty reason). scanned=false
// gets its own reason so an unscanned ports.json is never
// misread as "ports closed".
func svcHostsOrSkip(ports []discovery.PortResult, scanned bool, scope *core.Scope, want map[int]bool, family, portsDesc string) ([]discovery.PortResult, string) {
	if !scanned {
		return nil, fmt.Sprintf("no verified open ports (discovery/ports.json says scanned=false — naabu/nmap missing, so no %s port was ever verified open)", family)
	}
	hosts := svcFamilyPorts(ports, scope, want)
	if len(hosts) == 0 {
		return nil, fmt.Sprintf("no open %s ports (%s) on any in-scope host in discovery/ports.json", family, portsDesc)
	}
	return hosts, ""
}

// svcWriteSummary writes a <tool>.json summary and returns the
// skip line when the write fails (same shape as the Batch 5
// runners: a failed summary write is reported, never silent).
func svcWriteSummary(outDir, file string, summary map[string]any) string {
	if werr := writeReconSummary(outDir, file, summary); werr != nil {
		return fmt.Sprintf("could not write %s: %v", file, werr)
	}
	return ""
}

// ---------------------------------------------------------------------
// SMB share-table parsing (enum4linux-ng, enum4linux-ng, smbclient)
// ---------------------------------------------------------------------

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// SNMP (onesixtyone, snmpcheck, snmpwalk, braa)
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// SMTP (smtp-user-enum, swaks)
// ---------------------------------------------------------------------

// swaksTranscript analyses one swaks --quit-after transcript:
// whether STARTTLS was offered (250-STARTTLS in the EHLO
// reply), which AUTH mechanisms were offered, and whether a
// RCPT TO for the probe address got a 250 (relay accepted).
type swaksTranscript struct {
	ehloOK          bool
	startTLSOffered bool
	authMechs       []string
	rcptAccepted    bool
	rcptCode        string
}

// parseSwaksTranscript scans a swaks transcript for the EHLO
// extensions and the RCPT verdict. It is deliberately tolerant:
// swaks prints the server's numeric replies verbatim (prefixed
// with "<-  "), so the markers are the reply codes after
// stripping swaks's arrow prefixes — not swaks's own wording.
func parseSwaksTranscript(out string) swaksTranscript {
	var t swaksTranscript
	// Normalize: strip swaks's "<-  " / "->  " direction
	// prefixes (and the "<<<"/">>>" variants) so reply codes
	// sit at the start of the line.
	var lines []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		for _, p := range []string{"<-", "->", "<<<", ">>>"} {
			if strings.HasPrefix(line, p) {
				line = strings.TrimSpace(strings.TrimPrefix(line, p))
				break
			}
		}
		lines = append(lines, line)
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "250") {
			t.ehloOK = true
		}
		if strings.Contains(strings.ToUpper(line), "STARTTLS") && strings.HasPrefix(line, "250") {
			t.startTLSOffered = true
		}
		if strings.HasPrefix(line, "250-AUTH") || strings.HasPrefix(line, "250 AUTH") {
			rest := strings.TrimPrefix(strings.TrimPrefix(line, "250-AUTH"), "250 AUTH")
			for _, m := range strings.Fields(rest) {
				t.authMechs = append(t.authMechs, strings.ToUpper(m))
			}
		}
	}
	// RCPT verdict: the first numeric reply after a
	// "RCPT TO:" command echo.
	for i, line := range lines {
		if strings.Contains(strings.ToUpper(line), "RCPT TO:") {
			for _, next := range lines[i+1:] {
				next = strings.TrimSpace(next)
				if next == "" || strings.Contains(strings.ToUpper(next), "RCPT TO:") {
					continue
				}
				if len(next) >= 3 && next[0] >= '2' && next[0] <= '5' && next[1] >= '0' && next[1] <= '9' && next[2] >= '0' && next[2] <= '9' {
					t.rcptCode = next[:3]
					t.rcptAccepted = strings.HasPrefix(next, "250") || strings.HasPrefix(next, "251")
				}
				break
			}
			break
		}
	}
	sort.Strings(t.authMechs)
	return t
}

// RunSwaks probes SMTP capabilities per SMTP host. Two probes,
// both read-only in effect:
//   - EHLO probe (always, when --approve smtp is on): swaks
//     quits after EHLO. A server that does not offer STARTTLS
//     becomes one Low CWE-319 candidate per host. AUTH
//     mechanisms land in swaks.json only.
//   - Relay probe (only when relayApproved AND toAddr is set):
//     MAIL FROM a probe sender, RCPT TO the hunter's own
//     mailbox, quit before DATA — no mail is ever delivered. A
//     250 to RCPT is an open relay: one Medium candidate per
//     host. The hunter's address is stored only as its sha256.
//
// toAddr must be a plausible mailbox (user@domain.tld); anything
// else skips the relay probe with a reason.
func RunSwaks(scope *core.Scope, ports []discovery.PortResult, scanned bool, approved bool, relayApproved bool, toAddr, outDir string, strat *strategy.Strategy) ([]core.Candidate, map[string]any, []string) {
	summary := map[string]any{"tool": "swaks"}
	if !approved {
		summary["skipped"] = true
		summary["reason"] = "swaks: gated — needs --approve smtp"
		return nil, summary, []string{summary["reason"].(string)}
	}
	hosts, reason := svcHostsOrSkip(ports, scanned, scope, svcSMTPPorts, "SMTP", "25/587")
	if reason != "" {
		summary["skipped"] = true
		summary["reason"] = "swaks: " + reason
		return nil, summary, []string{summary["reason"].(string)}
	}
	lt, skip := resolveLinuxTool("swaks")
	if skip != "" {
		summary["skipped"] = true
		summary["reason"] = "swaks: " + skip
		return nil, summary, []string{summary["reason"].(string)}
	}
	toOK := false
	if toAddr != "" {
		if u, err := url.Parse("mailto:" + toAddr); err == nil && strings.Contains(u.Opaque, "@") && strings.Contains(u.Opaque, ".") {
			toOK = true
		}
	}
	var cands []core.Candidate
	var hostsOut []string
	var authOut []string
	n := 0
	for _, p := range hosts {
		host := p.Host
		hostsOut = append(hostsOut, host)
		port := strconv.Itoa(p.Port)
		// EHLO probe: capabilities only, no RCPT, no mail.
		out, _, timedOut, runErr := runResolvedToolStrat(lt, swaksTimeout, -1, strat,
			"--server", host, "--port", port,
			"--to", "probe@example.invalid", "--from", "probe@example.invalid",
			"--quit-after", "EHLO")
		if timedOut {
			summary["reason"] = fmt.Sprintf("swaks: timed out after %s on %s", swaksTimeout, host)
			continue
		}
		if runErr != nil && len(string(out)) == 0 {
			summary["reason"] = fmt.Sprintf("swaks: %s failed on %s: %v", lt.name, host, runErr)
			continue
		}
		tr := parseSwaksTranscript(string(out))
		authOut = append(authOut, host+":auth="+strings.Join(tr.authMechs, ","))
		if tr.ehloOK && !tr.startTLSOffered { // batch05: dead conn != no-STARTTLS
			n++
			signal := "starttls=absent host=" + host
			cands = append(cands, core.Candidate{
				ID:         fmt.Sprintf("EV-SWAKS-%03d", n),
				Module:     "tools_swaks",
				Title:      "Swaks: SMTP without STARTTLS on " + host,
				URL:        "smtp://" + host + ":" + port + "/",
				Severity:   "Low",
				Confidence: "Medium",
				OWASP:      "A02",
				CWE:        "CWE-319",
				Proof: fmt.Sprintf("tool=swaks host=%s port=%s verdict=no-starttls signal-sha256:%s | swaks EHLO probe: %s:%s offers no STARTTLS (plaintext SMTP) — capability probe only, no mail sent",
					host, port, b8ProofHash(signal), host, port),
			})
		}
		// Relay probe: MAIL FROM probe sender, RCPT TO the
		// hunter's own mailbox, quit before DATA. No mail is
		// delivered, ever — the quit happens before the body.
		// Batch05: RCPT acceptance for the target's OWN domain
		// is normal mail acceptance, not open relay.
		relayExternal := false
		if toOK && scope != nil {
			dom := strings.ToLower(toAddr[strings.LastIndex(toAddr, "@")+1:])
			tgt := strings.ToLower(strings.TrimSpace(scope.Target))
			relayExternal = dom != tgt && !strings.HasSuffix(dom, "."+tgt)
		}
		if relayApproved && toOK && relayExternal {
			rout, _, rtimedOut, rrunErr := runResolvedToolStrat(lt, swaksTimeout, -1, strat,
				"--server", host, "--port", port,
				"--to", toAddr, "--from", "shikari-probe@example.invalid",
				"--quit-after", "RCPT")
			if rtimedOut {
				summary["reason"] = fmt.Sprintf("swaks: relay probe timed out after %s on %s", swaksTimeout, host)
				continue
			}
			if rrunErr != nil && len(string(rout)) == 0 {
				summary["reason"] = fmt.Sprintf("swaks: relay probe failed on %s: %v", host, rrunErr)
				continue
			}
			rtr := parseSwaksTranscript(string(rout))
			if rtr.rcptAccepted {
				n++
				signal := "relay=accepted host=" + host + " to-sha256=" + b8ProofHash(toAddr)
				cands = append(cands, core.Candidate{
					ID:         fmt.Sprintf("EV-SWAKS-%03d", n),
					Module:     "tools_swaks",
					Title:      "Swaks: SMTP open relay on " + host,
					URL:        "smtp://" + host + ":" + port + "/",
					Severity:   "Medium",
					Confidence: "Medium",
					OWASP:      "A05",
					CWE:        "",
					Proof: fmt.Sprintf("tool=swaks host=%s port=%s verdict=relay relay-to-sha256:%s signal-sha256:%s | swaks relay probe: %s:%s returned %s to RCPT TO for an external sender (quit before DATA — no mail was delivered)",
						host, port, b8ProofHash(toAddr), b8ProofHash(signal), host, port, rtr.rcptCode),
				})
			}
		}
	}
	summary["hosts"] = hostsOut
	summary["auth"] = authOut
	summary["relay_to_sha256"] = ""
	if toOK {
		summary["relay_to_sha256"] = b8ProofHash(toAddr)
	}
	summary["candidates"] = len(cands)
	summary["skipped"] = false
	if w := svcWriteSummary(outDir, "swaks.json", summary); w != "" {
		return cands, summary, []string{"swaks: " + w}
	}
	if len(cands) == 0 {
		if r, ok := summary["reason"].(string); ok && r != "" {
			summary["skipped"] = true
			return cands, summary, []string{r}
		}
	}
	return cands, summary, nil
}
