// Batch 9 Metasploit framework (wire-all Phase 2): msfconsole via
// resource scripts, through the existing WSL layer.
//
// Safety shape (INVENTORY.md "Metasploit design assessment" +
// Phase 2 conventions):
//   - Drive it ONLY via `msfconsole -q -r <resource-script>`.
//     The runner writes one .rc file per invocation into the OS
//     temp dir (never the run dir — an auth .rc holds a
//     password) and removes it after the run. No interactive
//     session, no msfrpcd daemon in v1.
//   - Caps (hard): max 5 modules per run, 120s per module
//     (budgeted), 600s total run cap. One target host per
//     module invocation; RHOSTS is a single in-scope host —
//     never a range that could escape scope.
//   - Three-tier gates (each its own --approve value, never
//     default-on, always scope-guarded, never destructive):
//     (1) read-only auxiliary/scanner/* version modules —
//     --approve msf-scan. (Was default-on until 22 Dec 2026;
//     catalog/flow/contract always said never auto-run, so
//     the runner now matches them: no token, named skip.)
//     Input: in-scope hosts + open ports from
//     discovery/ports.json (inventory web ports as
//     fallback). No ports.json / no open port in a
//     module's set = skip with a reason, never a blind
//     probe.
//     (2) auth / credential-checking scanner modules
//     (smb_login, ssh_login, ftp_login, http_login) —
//     --approve msf-auth. These attempt logins with the
//     hunter-supplied test credentials (--msf-user +
//     SHIKARI_MSF_PASSWORD env; --msf-pass argv is refused
//     in main). The password travels ONLY inside the
//     .rc file (temp dir, removed after); it never
//     reaches argv, the event log, a gate card, a
//     summary, or a candidate proof. Candidates carry
//     the username + sha256 only.
//     (3) exploit modules — --approve msf-exploit, and only
//     in this order per target: `check` first, then
//     `exploit -z` only after a Vulnerable/Appears
//     check. A session that opens is recorded as a
//     candidate and killed immediately (`sessions -K`).
//     NO post/* modules are ever run. No Meterpreter
//     commands are run in v1 — the session opening IS
//     the proof. Exploit runners strengthen, never
//     veto: a check result annotates the existing
//     candidate in place; a session appends a new
//     candidate.
//   - Module allowlist, not blocklist: scanner/auth modules
//     come from the fixed tables below (never "all modules").
//     Exploit modules are hunter-named (--msf-module) and
//     shape-validated (must match ^exploit/[a-z0-9_/]+$,
//     no "..", no post/*); an unknown module name is a skip,
//     never a guess. A `check` that does not return
//     Vulnerable/Appears is fail-closed: no exploit run.
//   - Honest limit (do not promise past this): a reverse-shell
//     callback from an internet target will not route (no
//     public listener; the Tailnet IP is not
//     internet-reachable), so `check` is the primary wireable
//     capability on internet targets; full exploit runs are
//     lab / local-target only in practice. Same callback
//     problem as blind XSS — same honesty.
//   - No secrets anywhere: sha256 only, never values, nothing
//     logged. The .rc file is never logged and never kept.
//   - Output parsing is tolerant (msfconsole output is
//     unstructured text): a parse failure is a skip with a
//     reason, never 0 findings claimed from unparsed output.
//   - pipelines.json UNCHANGED: it has NO metasploit entry
//     (grep: 2 mentions, both in comments/placeholders), so
//     the argv below comes from the msfconsole docs; that
//     drift is recorded here, not fixed.
//
// Caps: max 5 modules per run, 120s per module (budgeted —
// enforced in aggregate by the 600s total run timeout; one
// .rc, one msfconsole process), 600s total. Check-only
// invocations get 120s; exploit invocations get 300s; at most
// 3 exploit targets per hunt.
package external

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

const (
	// Batch 9 caps (same order of magnitude as the Batch 5/8
	// runners they sit beside).
	maxMSFModulesPerRun = 5 // modules per msfconsole invocation
	maxMSFHosts         = 5 // hosts per hunt (scanner/auth)

	msfRunTimeout     = 600 * time.Second // one .rc, all modules
	msfCheckTimeout   = 120 * time.Second // check-only invocation
	msfExploitTimeout = 300 * time.Second // exploit -z invocation
	// Exploit cap: 1 target per invocation; the hunter runs
	// at most 3 exploit invocations per hunt (documented in
	// the REPORT — the cap is per-invocation by design, since
	// a stateless runner cannot count prior invocations).
)

// msfProofHash is the sha256 hex of s, for candidate Proof
// fields and signal comparisons. (Named msf* so it cannot
// collide with Batch 5's proofHash / Batch 8's b8ProofHash
// when all batches are applied.)
func msfProofHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// msfProofToken reads a `key=value` or `key:value` token out
// of a candidate Proof (same shape as Batch 8's b8ProofToken /
// b8ProofColonToken, combined here). The proof format mixes
// both separators by convention: `sha256:` and `msf:` use a
// colon (Batch 8's `signal-sha256:` shape), while `host=`,
// `port=`, `user=`, `check=` and `session=` use `=`.
// Returns "" when the token is absent.
func msfProofToken(proof, key string) string {
	for _, f := range strings.Fields(proof) {
		if strings.HasPrefix(f, key+"=") {
			return strings.TrimPrefix(f, key+"=")
		}
		if strings.HasPrefix(f, key+":") {
			return strings.TrimPrefix(f, key+":")
		}
	}
	return ""
}

// msfRedactSecret replaces every occurrence of secret in s
// with "[REDACTED]". Used for auth signals: msfconsole prints
// the accepted credential (`Login Successful: user:pass`) in
// its [+] line, and that line must never reach a summary, a
// proof, or a log. The hash is taken over the REDACTED signal
// too — a sha256 of a short password-bearing string is
// brute-forceable, so the raw signal is never hashed either.
func msfRedactSecret(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}

// ---------------------------------------------------------------------
// Module allowlists
// ---------------------------------------------------------------------

// msfScannerModules is the FIXED tier-1 allowlist: read-only
// auxiliary/scanner/* version modules, with the ports each one
// needs. Only these modules ever run without an --approve
// gate. Port values are the ports.json port numbers.
// (Source: INVENTORY.md "Metasploit design assessment" tier 1;
// ftp_version is the same read-only banner shape as the other
// four — first-run CLI confirmation owed on the laptop.)
var msfScannerModules = map[string][]int{
	"auxiliary/scanner/http/http_version": {80, 443, 8080, 8443, 3000},
	"auxiliary/scanner/ssl/ssl_version":   {443, 8443},
	"auxiliary/scanner/smb/smb_version":   {445, 139},
	"auxiliary/scanner/ssh/ssh_version":   {22},
	"auxiliary/scanner/ftp/ftp_version":   {21},
}

// msfAuthModules is the FIXED tier-2 allowlist: credential-
// checking scanner modules, each with the ports it needs and
// the .rc option names for the user/password. --approve
// msf-auth only, never default-on.
var msfAuthModules = map[string]struct {
	ports   []int
	userOpt string
	passOpt string
}{
	"auxiliary/scanner/smb/smb_login":   {ports: []int{445, 139}, userOpt: "SMBUser", passOpt: "SMBPass"},
	"auxiliary/scanner/ssh/ssh_login":   {ports: []int{22}, userOpt: "USERNAME", passOpt: "PASSWORD"},
	"auxiliary/scanner/ftp/ftp_login":   {ports: []int{21}, userOpt: "USERNAME", passOpt: "PASSWORD"},
	"auxiliary/scanner/http/http_login": {ports: []int{80, 443, 8080, 8443, 3000}, userOpt: "USERNAME", passOpt: "PASSWORD"},
}

// msfExploitModuleRe validates a hunter-named exploit module:
// ^exploit/<segments>$ — lowercase alphanumerics, underscore,
// slash only. No "..", no spaces, no shell metacharacters, no
// post/* (the ^exploit/ prefix already excludes it).
var msfExploitModuleRe = regexp.MustCompile(`^exploit/[a-z0-9_]+(/[a-z0-9_]+)+$`)

// msfPayloadRe validates a hunter-named payload
// (linux/x64/meterpreter/reverse_tcp,
// windows/x64/meterpreter/reverse_tcp,
// generic/shell_reverse_tcp, ...): segments of lowercase
// alphanumerics/underscore, slash-separated.
var msfPayloadRe = regexp.MustCompile(`^[a-z0-9_]+(/[a-z0-9_]+)+$`)

// msfValidExploitModule reports whether name is a safe
// hunter-named exploit module for tier 3.
func msfValidExploitModule(name string) bool {
	if !msfExploitModuleRe.MatchString(name) {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}

// msfValidHost reports whether h is a safe RHOSTS value: an IP
// literal or a plain hostname (no spaces, no shell
// metacharacters, no URL). Hosts reaching the runner already
// passed scope.HostAllowed; this is the injection guard for
// the .rc file itself.
func msfValidHost(h string) bool {
	if h == "" || strings.ContainsAny(h, " \t\r\n;|&$`\\\"'<>") {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	// Plain hostname: labels of alphanumerics/hyphens, dots.
	for _, label := range strings.Split(h, ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// msfValidRCValue reports whether v is safe to embed in a
// resource-script `set` line: no newline (a newline would end
// the line and start a new msf command — command injection
// through the .rc file). Spaces are fine (msf `set` takes the
// rest of the line as the value).
func msfValidRCValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n")
}

// ---------------------------------------------------------------------
// Ports input (self-contained loader)
// ---------------------------------------------------------------------

// msfPortsDoc is the discovery/ports.json payload shape (same
// JSON as Batch 8's svcPortsDoc). Batch 9 defines its own
// loader rather than depending on Batch 8's LoadOpenPorts, so
// this batch applies on any tree: the two loaders read the
// same file and must stay in sync — a consolidation
// follow-up, not a blocker.
type msfPortsDoc struct {
	Target  string                 `json:"target"`
	Ports   []discovery.PortResult `json:"ports"`
	Scanned bool                   `json:"scanned"`
}

// msfLoadPorts reads discovery/ports.json under runDir. It
// returns (ports, scanned, error). A missing file is an error
// the caller turns into a skip with a reason — never a probe
// at an unscanned port.
func msfLoadPorts(runDir string) ([]discovery.PortResult, bool, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "ports.json"))
	if err != nil {
		return nil, false, fmt.Errorf("msf: no discovery/ports.json (%v) — run `shikari discover` first (naabu/nmap port data gates the scanner/auth runners)", err)
	}
	var doc msfPortsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false, fmt.Errorf("msf: discovery/ports.json is not valid JSON: %v", err)
	}
	return doc.Ports, doc.Scanned, nil
}

// msfTargetHosts returns the in-scope hosts with an open port
// in want (one row per host, first-seen order, capped at
// maxMSFHosts). Ports come from discovery/ports.json when it
// exists; when it does not, the inventory's endpoints supply
// the web ports (80/443/8080/8443/3000) as a fallback — the
// fallback is labelled in the summary so an assumed port is
// never presented as a scanned one. The fallback returns no
// warns: it is a note, not a skip reason (M7, 2026-12-04 — the
// runners seed their skips list from warns, so a completed run
// with 0 candidates was recorded "skipped" although it ran).
// Hosts are scope-checked here AND re-checked by each runner
// before the tool runs.
func msfTargetHosts(scope *core.Scope, inv discovery.Inventory, runDir string, want map[int]bool) ([]discovery.PortResult, string, []string) {
	ports, scanned, err := msfLoadPorts(runDir)
	if err == nil {
		var out []discovery.PortResult
		seen := map[string]bool{}
		for _, p := range ports {
			if !want[p.Port] || p.Host == "" || seen[p.Host] {
				continue
			}
			if !scope.HostAllowed(p.Host) {
				continue
			}
			seen[p.Host] = true
			out = append(out, p)
			if len(out) >= maxMSFHosts {
				break
			}
		}
		note := "ports.json"
		if !scanned {
			note = "ports.json (unscanned — web ports ASSUMED, not verified)"
		}
		return out, note, nil
	}
	// Fallback: inventory endpoints (web ports only). A
	// non-web wanted port can never come from the inventory,
	// so SMB/SSH/FTP modules get an empty host list here —
	// the caller reports that as a skip, not a failure.
	var out []discovery.PortResult
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		u, perr := url.Parse(ep.URL)
		if perr != nil || u.Hostname() == "" {
			continue
		}
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if hp := u.Port(); hp != "" {
			if n, nerr := strconv.Atoi(hp); nerr == nil {
				port = n
			}
		}
		if !want[port] || seen[u.Hostname()] {
			continue
		}
		if !scope.HostAllowed(u.Hostname()) {
			continue
		}
		seen[u.Hostname()] = true
		out = append(out, discovery.PortResult{Host: u.Hostname(), Port: port})
		if len(out) >= maxMSFHosts {
			break
		}
	}
	// M7: the fallback detail rides in the note, not in warns.
	// A warning is not a skip: both callers seed skips from
	// warns, so returning it here made a completed msfconsole
	// run (Ran:true, 0 candidates) record strategy outcome
	// "skipped" instead of "empty".
	return out, "inventory fallback (no ports.json — web ports only, ASSUMED): " + err.Error(),
		nil
}

// msfWantPorts unions the port sets of the given modules.
func msfWantPorts(modules map[string][]int) map[int]bool {
	want := map[int]bool{}
	for _, ps := range modules {
		for _, p := range ps {
			want[p] = true
		}
	}
	return want
}

// ---------------------------------------------------------------------
// Resource scripts (.rc)
// ---------------------------------------------------------------------

// msfModuleRun is one module invocation inside a resource
// script: the module, its target, and the mode (scan / check /
// exploit). For exploit runs, payload/lhost are empty unless
// the hunter passed --msf-payload / --msf-lhost.
type msfModuleRun struct {
	Module    string
	Host      string
	Port      int
	Mode      string // "scan", "check", "exploit"
	TargetURI string // HTTP path for http_login / HTTP exploits ("" = "/")
	User      string // auth modules only
	Pass      string // auth modules only (never logged, never kept)
	Payload   string // exploit only, "" = module default
	LHost     string // exploit only, "" = msf default
}

// msfResourceScript builds the .rc content for runs (one
// msfconsole invocation, at most maxMSFModulesPerRun modules).
// Every value is validated before it is embedded: an unsafe
// value makes the builder return an error, never a malformed
// .rc file. The script always ends with `exit` so msfconsole
// quits when the modules finish.
func msfResourceScript(runs []msfModuleRun) (string, error) {
	if len(runs) == 0 {
		return "", fmt.Errorf("msf: no module runs to script")
	}
	if len(runs) > maxMSFModulesPerRun {
		return "", fmt.Errorf("msf: %d modules exceeds the cap of %d per run", len(runs), maxMSFModulesPerRun)
	}
	var b strings.Builder
	for _, r := range runs {
		if !msfValidHost(r.Host) {
			return "", fmt.Errorf("msf: unsafe RHOSTS %q", r.Host)
		}
		if r.Port < 1 || r.Port > 65535 {
			return "", fmt.Errorf("msf: bad RPORT %d", r.Port)
		}
		switch r.Mode {
		case "scan":
			// Scan mode covers BOTH the tier-1 version
			// scanners and the tier-2 auth scanners
			// (both are `run` invocations; the auth ones
			// carry credentials, set below).
			if _, ok := msfScannerModules[r.Module]; !ok {
				if !msfAuthModule(r.Module) {
					return "", fmt.Errorf("msf: %q is not in the scanner/auth allowlist", r.Module)
				}
			}
		case "check", "exploit":
			if !msfValidExploitModule(r.Module) {
				return "", fmt.Errorf("msf: %q is not a valid exploit module", r.Module)
			}
		default:
			return "", fmt.Errorf("msf: unknown run mode %q", r.Mode)
		}
		if r.User != "" && !msfValidRCValue(r.User) {
			return "", fmt.Errorf("msf: username contains a newline")
		}
		if r.Pass != "" && !msfValidRCValue(r.Pass) {
			return "", fmt.Errorf("msf: password contains a newline")
		}
		if r.Payload != "" && !msfPayloadRe.MatchString(r.Payload) {
			return "", fmt.Errorf("msf: unsafe payload %q", r.Payload)
		}
		if r.LHost != "" && !msfValidHost(r.LHost) {
			return "", fmt.Errorf("msf: unsafe LHOST %q", r.LHost)
		}
		b.WriteString("echo MSF-MODULE " + r.Module + "\n")
		b.WriteString("use " + r.Module + "\n")
		b.WriteString("set RHOSTS " + r.Host + "\n")
		b.WriteString(fmt.Sprintf("set RPORT %d\n", r.Port))
		b.WriteString("set THREADS 1\n")
		if r.Mode == "scan" {
			// Auth modules are driven through the check/exploit
			// path with credentials; plain scanners just run.
			if auth, ok := msfAuthModules[r.Module]; ok {
				if r.User == "" || r.Pass == "" {
					return "", fmt.Errorf("msf: auth module %q needs a username and password", r.Module)
				}
				b.WriteString("set " + auth.userOpt + " " + r.User + "\n")
				b.WriteString("set " + auth.passOpt + " " + r.Pass + "\n")
				if r.Module == "auxiliary/scanner/http/http_login" {
					uri := r.TargetURI
					if uri == "" {
						uri = "/"
					}
					b.WriteString("set TARGETURI " + uri + "\n")
				}
			}
			b.WriteString("run\n")
		} else if r.Mode == "check" {
			if r.TargetURI != "" {
				b.WriteString("set TARGETURI " + r.TargetURI + "\n")
			}
			b.WriteString("check\n")
		} else { // exploit
			if r.TargetURI != "" {
				b.WriteString("set TARGETURI " + r.TargetURI + "\n")
			}
			if r.Payload != "" {
				b.WriteString("set PAYLOAD " + r.Payload + "\n")
			}
			if r.LHost != "" {
				b.WriteString("set LHOST " + r.LHost + "\n")
			}
			b.WriteString("exploit -z\n")
			b.WriteString("sessions -l\n")
			b.WriteString("sessions -K\n")
		}
	}
	b.WriteString("exit\n")
	return b.String(), nil
}

// msfAuthModule reports whether name is in the tier-2 auth
// allowlist.
func msfAuthModule(name string) bool {
	_, ok := msfAuthModules[name]
	return ok
}

// msfWriteRC writes rc to the OS temp dir (never the run dir —
// an auth .rc holds a password) and returns the path the tool
// must be given (WSL-translated when the tool runs through
// WSL). The caller removes the file after the run.
func msfWriteRC(lt linuxTool, rc string) (string, func(), error) {
	f, err := os.CreateTemp("", "msf-*.rc")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	_ = f.Chmod(0o600) // auth .rc holds a password: owner-only
	if _, err := f.WriteString(rc); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", nil, err
	}
	cleanup := func() { _ = os.Remove(name) }
	abs, err := filepath.Abs(name)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return lt.path(abs), cleanup, nil
}

// msfRunRC runs one msfconsole invocation over the given
// (already WSL-translated) .rc path with the given timeout.
// It returns the combined stdout. A non-zero exit is NOT
// fatal by itself — msfconsole exits 0 when the .rc
// completes, but a module error can flip it; the parsers are
// the signal, so the output is returned with the error for
// the caller to decide.
func msfRunRC(lt linuxTool, rcPath string, timeout time.Duration, strat *strategy.Strategy) (string, int, bool, error) {
	out, exit, timedOut, err := runResolvedToolStrat(lt, timeout, -1, strat, "-q", "-r", rcPath)
	return string(out), exit, timedOut, err
}

// msfResolve resolves msfconsole for this OS (WSL on the
// Windows laptop, native on Linux). Returns a skip string
// when it cannot run here.
func msfResolve() (linuxTool, string) {
	return resolveLinuxTool("msfconsole")
}

// ---------------------------------------------------------------------
// Output parsers (tolerant — msfconsole output is unstructured)
// ---------------------------------------------------------------------

// msfCheckCode is the result of a `check` run.
type msfCheckCode string

const (
	msfCheckVulnerable msfCheckCode = "Vulnerable"
	msfCheckAppears    msfCheckCode = "Appears"
	msfCheckSafe       msfCheckCode = "Safe"
	msfCheckUnknown    msfCheckCode = "Unknown"
)

// msfCheckLineRe matches the CheckCode line msfconsole prints
// for a check (`[+] host:port - CheckCode: Vulnerable`).
var msfCheckLineRe = regexp.MustCompile(`(?im)CheckCode:\s*(Vulnerable|Appears|Safe|Detected|Unknown)`)

// msfCheckWordRe matches the prose check verdicts modules
// print (`The target appears to be vulnerable.`,
// `The target is not exploitable.`, ...).
var msfCheckWordRe = regexp.MustCompile(`(?i)(appears to be vulnerable|is vulnerable|not exploitable|not vulnerable|is not exploitable)`)

// parseMSFCheck parses `check` output into (code, signal
// line). The signal is the matched line, trimmed, for the
// candidate proof. Unparseable output is Unknown with an
// empty signal — the caller turns that into a skip, never a
// finding.
func parseMSFCheck(out string) (msfCheckCode, string) {
	if m := msfCheckLineRe.FindStringSubmatch(out); m != nil {
		switch strings.ToLower(m[1]) {
		case "vulnerable":
			return msfCheckVulnerable, strings.TrimSpace(m[0])
		case "appears", "detected":
			return msfCheckAppears, strings.TrimSpace(m[0])
		case "safe":
			return msfCheckSafe, strings.TrimSpace(m[0])
		default:
			return msfCheckUnknown, strings.TrimSpace(m[0])
		}
	}
	if m := msfCheckWordRe.FindString(out); m != "" {
		lower := strings.ToLower(m)
		if strings.Contains(lower, "not exploitable") || strings.Contains(lower, "not vulnerable") || strings.Contains(lower, "is not exploitable") {
			return msfCheckSafe, strings.TrimSpace(m)
		}
		if strings.Contains(lower, "appears to be vulnerable") {
			return msfCheckAppears, strings.TrimSpace(m)
		}
		return msfCheckVulnerable, strings.TrimSpace(m)
	}
	return msfCheckUnknown, ""
}

// msfPlusLineRe matches a scanner result line:
// `[+] 192.0.2.1:80 - Server: Apache/2.4.41 (Ubuntu)`.
var msfPlusLineRe = regexp.MustCompile(`(?m)^\[\+\]\s+(\S+)\s+-\s+(.+?)\s*$`)

// msfSignal is one parsed scanner result line.
type msfSignal struct {
	Module   string // from the MSF-MODULE echo marker ("")
	HostPort string // "192.0.2.1:80"
	Text     string // the signal after "- "
}

// msfModuleMarkerRe matches the attribution marker the .rc
// builder echoes before each module (`echo MSF-MODULE
// <module>`). Two modules can target the same host:port
// (http_version + ssl_version on 443), so [+] lines are
// attributed to the most recent marker, not to host:port.
var msfModuleMarkerRe = regexp.MustCompile(`(?m)^MSF-MODULE\s+(\S+)\s*$`)

// parseMSFScanner extracts [+] result lines, deduped in
// first-seen order. Lines without a signal are not results.
// The Module of a signal is the most recent MSF-MODULE
// marker ("" when the output has no markers — e.g. a
// single-module run — in which case the caller falls back
// to host:port attribution).
func parseMSFScanner(out string) []msfSignal {
	var out2 []msfSignal
	seen := map[string]bool{}
	current := ""
	for _, line := range strings.Split(out, "\n") {
		if m := msfModuleMarkerRe.FindStringSubmatch(line); m != nil {
			current = m[1]
			continue
		}
		m := msfPlusLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := current + "|" + m[1] + "|" + m[2]
		if seen[key] {
			continue
		}
		seen[key] = true
		out2 = append(out2, msfSignal{Module: current, HostPort: m[1], Text: m[2]})
	}
	return out2
}

// msfSessionRowRe matches one row of the `sessions -l`
// table: `  1  meterpreter x64/linux  ...`. The session id
// is group 1, the type group 2.
var msfSessionRowRe = regexp.MustCompile(`(?m)^\s*(\d+)\s+(meterpreter|shell|powershell)\b`)

// msfSession is one open session from `sessions -l`.
type msfSession struct {
	ID   string
	Type string
}

// parseMSFSessions extracts open sessions from `sessions -l`
// output. An empty result means no session opened.
func parseMSFSessions(out string) []msfSession {
	var out2 []msfSession
	seen := map[string]bool{}
	for _, m := range msfSessionRowRe.FindAllStringSubmatch(out, -1) {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out2 = append(out2, msfSession{ID: m[1], Type: m[2]})
	}
	return out2
}

// msfAuxDoneRe matches the "module execution completed" line
// msfconsole prints when a scanner/check finishes. Its
// absence (with otherwise empty output) means the module
// never ran — a skip, not a finding.
var msfAuxDoneRe = regexp.MustCompile(`(?im)auxiliary module execution completed|exploit completed`)

// msfModuleLoadFailRe matches the line msfconsole prints when
// `use <module>` cannot load the module ("Failed to load
// module: <name>"). Its presence means the module never ran,
// so a missing CheckCode line is a skip, not an Unknown.
var msfModuleLoadFailRe = regexp.MustCompile(`(?im)failed to load module`)

// msfCheckRan reports whether the check for module actually
// ran, from the msfconsole output. The .rc echoes
// "MSF-MODULE <module>" before `use` (msfResourceScript), so
// the marker proves the script reached this module's block;
// the absence of a load failure proves `use` succeeded. A
// module that ran but has no check (e.g. exploit/multi/handler)
// prints no CheckCode line - that is Unknown, not a skip.
// Only when the marker is missing (msfconsole never reached
// the module - empty or truncated output) or the load failed
// does the caller report a skip.
//
// The marker is the evidence, not any guessed msfconsole
// prose: the exact line a no-check module prints ("does not
// support check" or similar) is not relied on here - it is
// still to be confirmed against a live capture (see
// TestMSFCheckLiveLocalhost), but the fix does not need it.
// Runs are single-module, so any load failure in the output
// is this module's failure.
func msfCheckRan(out, module string) bool {
	for _, m := range msfModuleMarkerRe.FindAllStringSubmatch(out, -1) {
		if m[1] == module {
			return !msfModuleLoadFailRe.MatchString(out)
		}
	}
	return false
}

// ---------------------------------------------------------------------
// Summaries (written as <tool>.json in the hunt run dir)
// ---------------------------------------------------------------------

// MSFScanResult is one scanner result row in msf.json.
type MSFScanResult struct {
	Module string `json:"module"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Signal string `json:"signal"`
	SHA256 string `json:"sha256"`
}

// MSFScanSummary is msf.json: the tier-1 scanner run.
type MSFScanSummary struct {
	Tool    string          `json:"tool"`
	Found   bool            `json:"found"`
	Ran     bool            `json:"ran"`
	Note    string          `json:"note,omitempty"`
	Modules []string        `json:"modules"`
	Hosts   []string        `json:"hosts"`
	Results []MSFScanResult `json:"results"`
	Skipped []string        `json:"skipped,omitempty"`
}

// MSFAuthResult is one auth attempt row in msf-auth.json.
type MSFAuthResult struct {
	Module  string `json:"module"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Success bool   `json:"success"`
	Signal  string `json:"signal"`
	SHA256  string `json:"sha256"`
}

// MSFAuthSummary is msf-auth.json: the tier-2 auth run.
type MSFAuthSummary struct {
	Tool     string          `json:"tool"`
	Found    bool            `json:"found"`
	Ran      bool            `json:"ran"`
	Note     string          `json:"note,omitempty"`
	Attempts int             `json:"attempts"`
	Results  []MSFAuthResult `json:"results"`
	Skipped  []string        `json:"skipped,omitempty"`
}

// MSFExploitSummary is msf-exploit.json: one tier-3 run.
type MSFExploitSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	Module    string   `json:"module"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Check     string   `json:"check"`
	Session   string   `json:"session,omitempty"`
	SessionID string   `json:"session_id,omitempty"`
	Skipped   []string `json:"skipped,omitempty"`
}

// ---------------------------------------------------------------------
// Tier 1 — read-only scanners (--approve msf-scan)
// ---------------------------------------------------------------------

// msfScanSkip / msfAuthSkip / msfExploitSkip write the tier
// summary for a run that never started and return the skip
// triple. Every early return in the three runners goes
// through one of these: a skipped run is evidence with a
// reason in msf.json / msf-auth.json / msf-exploit.json,
// never a missing file. (15 Dec 2026: with WSL present but
// msfconsole absent in the distro, the scanner returned its
// skip before writing msf.json and the no-ports test failed
// on the missing summary.)
func msfScanSkip(outDir string, modules, skips []string) ([]core.Candidate, map[string]any, []string) {
	summary := MSFScanSummary{Tool: "msf-scanner", Ran: false, Note: strings.Join(skips, "; "), Modules: modules, Skipped: skips}
	_ = writeReconSummary(outDir, "msf.json", summary)
	return nil, map[string]any{"tool": "msf-scanner", "ran": false, "candidates": 0}, skips
}

func msfAuthSkip(outDir string, skips []string) ([]core.Candidate, map[string]any, []string) {
	summary := MSFAuthSummary{Tool: "msf-auth", Ran: false, Note: strings.Join(skips, "; "), Skipped: skips}
	_ = writeReconSummary(outDir, "msf-auth.json", summary)
	return nil, map[string]any{"tool": "msf-auth", "ran": false, "candidates": 0}, skips
}

func msfExploitSkip(outDir, module string, skips []string) ([]core.Candidate, map[string]any, []string) {
	summary := MSFExploitSummary{Tool: "msf-exploit", Ran: false, Note: strings.Join(skips, "; "), Module: module, Skipped: skips}
	_ = writeReconSummary(outDir, "msf-exploit.json", summary)
	return nil, map[string]any{"tool": "msf-exploit", "ran": false, "candidates": 0}, skips
}

// RunMSFScanners runs the tier-1 read-only version scanners
// (msfScannerModules) against the in-scope hosts with an open
// port in a module's set. Approve-gated like tiers 2/3:
// approved=false (no --approve msf-scan) is a named skip
// before msfconsole is even resolved — never default-on.
// Returns (candidates, summary, skips). One Low CWE-200
// candidate per (module, host) with a version signal; a
// module/host with no signal is recorded in msf.json only.
// A missing msfconsole is a skip with an install hint, never
// a hunt failure.
func RunMSFScanners(scope *core.Scope, inv discovery.Inventory, outDir string, approved bool, strat *strategy.Strategy) ([]core.Candidate, map[string]any, []string) {
	if !approved {
		return msfScanSkip(outDir, nil, []string{"msf-scanner: --approve msf-scan required (tier-1 version scanners are approve-gated, never default-on)"})
	}
	lt, skip := msfResolve()
	if skip != "" {
		return msfScanSkip(outDir, nil, []string{"msf-scanner: " + skip})
	}
	want := msfWantPorts(msfScannerModules)
	hosts, note, warns := msfTargetHosts(scope, inv, outDir, want)
	skips := append([]string{}, warns...)
	if len(hosts) == 0 {
		skips = append(skips, "msf-scanner: no in-scope host with an open scanner port (http 80/443/8080/8443/3000, ssl 443/8443, smb 445/139, ssh 22, ftp 21) — nothing to scan")
		summary := MSFScanSummary{Tool: "msf-scanner", Ran: false, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf.json", summary)
		return nil, map[string]any{"tool": "msf-scanner", "ran": false, "candidates": 0}, skips
	}
	// One .rc, one msfconsole invocation, at most 5 modules.
	// A module runs only for hosts with an open port in its
	// set; the first such host wins per module (the version
	// signal is per-host, and the cap keeps the run bounded).
	var runs []msfModuleRun
	var modules []string
	// Deterministic module order (map iteration is random).
	ordered := []string{
		"auxiliary/scanner/http/http_version",
		"auxiliary/scanner/ssl/ssl_version",
		"auxiliary/scanner/smb/smb_version",
		"auxiliary/scanner/ssh/ssh_version",
		"auxiliary/scanner/ftp/ftp_version",
	}
	for _, mod := range ordered {
		ports := msfScannerModules[mod]
		var host string
		var port int
		for _, h := range hosts {
			for _, p := range ports {
				if h.Port == p {
					host, port = h.Host, h.Port
					break
				}
			}
			if host != "" {
				break
			}
		}
		if host == "" {
			continue
		}
		runs = append(runs, msfModuleRun{Module: mod, Host: host, Port: port, Mode: "scan"})
		modules = append(modules, mod)
		if len(runs) >= maxMSFModulesPerRun {
			break
		}
	}
	if len(runs) == 0 {
		skips = append(skips, "msf-scanner: no scanner module matches the open ports")
		summary := MSFScanSummary{Tool: "msf-scanner", Ran: false, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf.json", summary)
		return nil, map[string]any{"tool": "msf-scanner", "ran": false, "candidates": 0}, skips
	}
	rc, err := msfResourceScript(runs)
	if err != nil {
		return msfScanSkip(outDir, modules, []string{"msf-scanner: " + err.Error()})
	}
	rcPath, cleanup, err := msfWriteRC(lt, rc)
	if err != nil {
		return msfScanSkip(outDir, modules, []string{"msf-scanner: cannot write resource script: " + err.Error()})
	}
	defer cleanup()
	out, exit, timedOut, runErr := msfRunRC(lt, rcPath, msfRunTimeout, strat)
	if timedOut {
		skips = append(skips, fmt.Sprintf("msf-scanner: msfconsole timed out after %s (one module hung — the 600s cap killed the run)", msfRunTimeout))
		summary := MSFScanSummary{Tool: "msf-scanner", Ran: true, Note: note, Modules: modules, Skipped: skips}
		_ = writeReconSummary(outDir, "msf.json", summary)
		return nil, map[string]any{"tool": "msf-scanner", "ran": true, "candidates": 0}, skips
	}
	if runErr != nil && exit != 0 && len(out) == 0 {
		skips = append(skips, fmt.Sprintf("msf-scanner: msfconsole failed (exit %d): %s", exit, runErr))
		summary := MSFScanSummary{Tool: "msf-scanner", Ran: false, Note: note, Modules: modules, Skipped: skips}
		_ = writeReconSummary(outDir, "msf.json", summary)
		return nil, map[string]any{"tool": "msf-scanner", "ran": false, "candidates": 0}, skips
	}
	signals := parseMSFScanner(out)
	var results []MSFScanResult
	var cands []core.Candidate
	n := 0
	for _, sig := range signals {
		host, port := msfSplitHostPort(sig.HostPort)
		if host == "" || (!scope.HostAllowed(host)) {
			continue
		}
		// Attribute the signal to the module that produced
		// it: the MSF-MODULE echo marker names it. When
		// the output has no markers, fall back to the run
		// whose host:port it names.
		mod := sig.Module
		if mod == "" {
			mod = msfModuleForHostPort(runs, host, port)
		}
		if mod == "" {
			continue
		}
		n++
		hash := msfProofHash(sig.Text)
		results = append(results, MSFScanResult{Module: mod, Host: host, Port: port, Signal: sig.Text, SHA256: hash})
		proof := fmt.Sprintf("msf:%s sha256:%s host=%s port=%d signal=%s", mod, hash, host, port, msfTrunc(sig.Text, 120))
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-MSF-%03d", n),
			Module:     "tools_msf",
			Title:      "Metasploit " + mod + ": service version disclosed on " + host,
			URL:        msfCandidateURL(host, port),
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A05",
			CWE:        "CWE-200",
			Proof:      proof,
		})
	}
	summary := MSFScanSummary{Tool: "msf-scanner", Found: len(cands) > 0, Ran: true, Note: note, Modules: modules, Hosts: msfHostList(hosts), Results: results, Skipped: skips}
	_ = writeReconSummary(outDir, "msf.json", summary)
	return cands, map[string]any{"tool": "msf-scanner", "ran": true, "candidates": len(cands)}, skips
}

// msfModuleForHostPort returns the module whose run targeted
// host:port (one module per host:port in a scanner run).
func msfModuleForHostPort(runs []msfModuleRun, host string, port int) string {
	for _, r := range runs {
		if r.Host == host && r.Port == port {
			return r.Module
		}
	}
	return ""
}

// msfHostList returns the distinct hosts, first-seen order.
func msfHostList(hosts []discovery.PortResult) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range hosts {
		if !seen[h.Host] {
			seen[h.Host] = true
			out = append(out, h.Host)
		}
	}
	return out
}

// msfSplitHostPort splits "host:port" into (host, port). A
// bare host yields (host, 0).
func msfSplitHostPort(hp string) (string, int) {
	host, portStr, ok := strings.Cut(hp, ":")
	if !ok {
		return hp, 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return host, 0
	}
	return host, port
}

// msfCandidateURL builds the candidate URL for a host:port
// (https for 443/8443, http otherwise).
func msfCandidateURL(host string, port int) string {
	if port == 443 || port == 8443 {
		return "https://" + host
	}
	if port == 80 {
		return "http://" + host
	}
	return fmt.Sprintf("http://%s:%d", host, port)
}

// msfTrunc truncates s to n runes (no ellipsis — the proof
// hash carries the full signal).
func msfTrunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// ---------------------------------------------------------------------
// Tier 2 — auth scanners (--approve msf-auth)
// ---------------------------------------------------------------------

// RunMSFAuth runs the tier-2 credential-checking scanners
// (msfAuthModules) with the hunter-supplied test credentials
// (user/pass). approved must be true (--approve msf-auth);
// otherwise it skips without prompting. The password travels
// ONLY inside the temp .rc file (removed after the run) — it
// never reaches argv, logs, summaries, or candidate proofs.
// Returns (candidates, summary, skips). One Info context
// candidate per successful login with the hunter's OWN test
// credentials: that proves the service accepts logins, not
// weak/default password (no CWE-521 claim without provenance).
func RunMSFAuth(scope *core.Scope, inv discovery.Inventory, outDir string, approved bool, user, pass string, strat *strategy.Strategy) ([]core.Candidate, map[string]any, []string) {
	if !approved {
		return msfAuthSkip(outDir, []string{"msf-auth: --approve msf-auth required (login attempts are never default-on)"})
	}
	if user == "" || pass == "" {
		return msfAuthSkip(outDir, []string{"msf-auth: --msf-user and SHIKARI_MSF_PASSWORD env are required (the hunter's own test credentials; never --msf-pass argv)"})
	}
	if !msfValidRCValue(user) || !msfValidRCValue(pass) {
		return msfAuthSkip(outDir, []string{"msf-auth: username/password must not contain a newline"})
	}
	lt, skip := msfResolve()
	if skip != "" {
		return msfAuthSkip(outDir, []string{"msf-auth: " + skip})
	}
	want := map[int]bool{}
	for _, m := range msfAuthModules {
		for _, p := range m.ports {
			want[p] = true
		}
	}
	hosts, note, warns := msfTargetHosts(scope, inv, outDir, want)
	skips := append([]string{}, warns...)
	if len(hosts) == 0 {
		skips = append(skips, "msf-auth: no in-scope host with an open auth port (smb 445/139, ssh 22, ftp 21, http 80/443/8080/8443/3000) — nothing to try")
		summary := MSFAuthSummary{Tool: "msf-auth", Ran: false, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf-auth.json", summary)
		return nil, map[string]any{"tool": "msf-auth", "ran": false, "candidates": 0}, skips
	}
	ordered := []string{
		"auxiliary/scanner/smb/smb_login",
		"auxiliary/scanner/ssh/ssh_login",
		"auxiliary/scanner/ftp/ftp_login",
		"auxiliary/scanner/http/http_login",
	}
	var runs []msfModuleRun
	for _, mod := range ordered {
		m := msfAuthModules[mod]
		var host string
		var port int
		for _, h := range hosts {
			for _, p := range m.ports {
				if h.Port == p {
					host, port = h.Host, h.Port
					break
				}
			}
			if host != "" {
				break
			}
		}
		if host == "" {
			continue
		}
		runs = append(runs, msfModuleRun{Module: mod, Host: host, Port: port, Mode: "scan", User: user, Pass: pass})
		if len(runs) >= maxMSFModulesPerRun {
			break
		}
	}
	if len(runs) == 0 {
		skips = append(skips, "msf-auth: no auth module matches the open ports")
		summary := MSFAuthSummary{Tool: "msf-auth", Ran: false, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf-auth.json", summary)
		return nil, map[string]any{"tool": "msf-auth", "ran": false, "candidates": 0}, skips
	}
	rc, err := msfResourceScript(runs)
	if err != nil {
		return msfAuthSkip(outDir, []string{"msf-auth: " + err.Error()})
	}
	rcPath, cleanup, err := msfWriteRC(lt, rc)
	if err != nil {
		return msfAuthSkip(outDir, []string{"msf-auth: cannot write resource script: " + err.Error()})
	}
	defer cleanup()
	out, exit, timedOut, runErr := msfRunRC(lt, rcPath, msfRunTimeout, strat)
	if timedOut {
		skips = append(skips, fmt.Sprintf("msf-auth: msfconsole timed out after %s", msfRunTimeout))
		summary := MSFAuthSummary{Tool: "msf-auth", Ran: true, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf-auth.json", summary)
		return nil, map[string]any{"tool": "msf-auth", "ran": true, "candidates": 0}, skips
	}
	if runErr != nil && exit != 0 && len(out) == 0 {
		skips = append(skips, fmt.Sprintf("msf-auth: msfconsole failed (exit %d): %s", exit, runErr))
		summary := MSFAuthSummary{Tool: "msf-auth", Ran: false, Note: note, Skipped: skips}
		_ = writeReconSummary(outDir, "msf-auth.json", summary)
		return nil, map[string]any{"tool": "msf-auth", "ran": false, "candidates": 0}, skips
	}
	// A successful login prints a [+] line naming the
	// host and the accepted credential (e.g. `[+] host:22 -
	// 192.0.2.1:22 - Login Successful: user:pass`). The
	// password is NEVER copied into a proof: the proof
	// carries the username + sha256 of the signal only.
	signals := parseMSFScanner(out)
	var results []MSFAuthResult
	var cands []core.Candidate
	n := 0
	for _, sig := range signals {
		lower := strings.ToLower(sig.Text)
		if !strings.Contains(lower, "login successful") && !strings.Contains(lower, "success") {
			continue
		}
		host, port := msfSplitHostPort(sig.HostPort)
		if host == "" || (!scope.HostAllowed(host)) {
			continue
		}
		mod := sig.Module
		if mod == "" {
			mod = msfModuleForHostPort(runs, host, port)
		}
		if mod == "" {
			continue
		}
		n++
		// The signal may contain the accepted credential
		// (msfconsole prints `Login Successful: user:pass`).
		// Redact the password BEFORE it reaches the summary
		// or the proof hash — a hash of a short
		// password-bearing string is brute-forceable, so the
		// hash is over the redacted signal.
		redacted := msfRedactSecret(sig.Text, pass)
		hash := msfProofHash(redacted)
		results = append(results, MSFAuthResult{Module: mod, Host: host, Port: port, User: user, Success: true, Signal: msfTrunc(redacted, 120), SHA256: hash})
		proof := fmt.Sprintf("msf:%s sha256:%s host=%s port=%d user=%s", mod, hash, host, port, user)
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-MSF-AUTH-%03d", n),
			Module:     "tools_msf",
			Title:      "Metasploit " + mod + ": login succeeded on " + host + " with the hunter's own test credentials (context only, not weak-password proof)",
			URL:        msfCandidateURL(host, port),
			Severity:   "Info",
			Confidence: "High",
			OWASP:      "A07",
			CWE:        "",
			Proof:      proof,
		})
	}
	summary := MSFAuthSummary{Tool: "msf-auth", Found: len(cands) > 0, Ran: true, Note: note, Attempts: len(runs), Results: results, Skipped: skips}
	_ = writeReconSummary(outDir, "msf-auth.json", summary)
	return cands, map[string]any{"tool": "msf-auth", "ran": true, "candidates": len(cands)}, skips
}

// ---------------------------------------------------------------------
// Tier 3 — check + exploit (--approve msf-exploit)
// ---------------------------------------------------------------------

// RunMSFCheck runs `check` for one hunter-named exploit
// module against host:port (no payload, no session). It
// returns (code, signal, skips). The check is the ONLY
// exploit-adjacent capability that runs on internet targets.
func RunMSFCheck(scope *core.Scope, module, host string, port int, targetURI, outDir string) (msfCheckCode, string, []string) {
	if !msfValidExploitModule(module) {
		return msfCheckUnknown, "", []string{fmt.Sprintf("msf-check: %q is not a valid exploit module", module)}
	}
	if !msfValidHost(host) {
		return msfCheckUnknown, "", []string{fmt.Sprintf("msf-check: unsafe host %q", host)}
	}
	if !scope.HostAllowed(host) {
		return msfCheckUnknown, "", []string{fmt.Sprintf("msf-check: host %s is out of scope", host)}
	}
	lt, skip := msfResolve()
	if skip != "" {
		return msfCheckUnknown, "", []string{"msf-check: " + skip}
	}
	rc, err := msfResourceScript([]msfModuleRun{{Module: module, Host: host, Port: port, Mode: "check", TargetURI: targetURI}})
	if err != nil {
		return msfCheckUnknown, "", []string{"msf-check: " + err.Error()}
	}
	rcPath, cleanup, err := msfWriteRC(lt, rc)
	if err != nil {
		return msfCheckUnknown, "", []string{"msf-check: cannot write resource script: " + err.Error()}
	}
	defer cleanup()
	out, _, timedOut, _ := msfRunRC(lt, rcPath, msfCheckTimeout, nil)
	if timedOut {
		return msfCheckUnknown, "", []string{fmt.Sprintf("msf-check: msfconsole timed out after %s", msfCheckTimeout)}
	}
	code, signal := parseMSFCheck(out)
	if code == msfCheckUnknown && !msfAuxDoneRe.MatchString(out) && !msfCheckRan(out, module) {
		return msfCheckUnknown, "", []string{"msf-check: msfconsole output could not be parsed (module may not exist or check is unimplemented) — no finding claimed"}
	}
	return code, signal, nil
}

// msfHostPortFromURL parses host + port out of a candidate
// URL (default 80 http / 443 https). Returns ("", 0) when
// the URL does not parse.
func msfHostPortFromURL(rawURL string) (string, int, string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", 0, ""
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if hp := u.Port(); hp != "" {
		if n, nerr := strconv.Atoi(hp); nerr == nil {
			port = n
		}
	}
	return u.Hostname(), port, u.Path
}

// RunMSFExploit runs tier 3 for one resumed candidate:
// `check` first, then `exploit -z` only after a
// Vulnerable/Appears check. approved must be true
// (--approve msf-exploit). cands is mutated in place: the
// target candidate's Proof gains the check result
// (strengthen, never veto). A session that opens appends ONE
// new High candidate to the returned slice (the caller
// appends it to the run's cands) and is killed immediately
// (`sessions -K`). Returns (newCandidates, summary, skips).
// At most maxMSFExploitTargets exploit runs per hunt is
// enforced by the caller (main.go passes one target at a
// time); this function enforces the per-target caps.
func RunMSFExploit(scope *core.Scope, cands []core.Candidate, targetID, module, payload, lhost, outDir string, strat *strategy.Strategy, approved bool) ([]core.Candidate, map[string]any, []string) {
	// Defence in depth (P0 2026-12-22): the function itself
	// refuses without approval, like every other exploit
	// runner - the caller gate is not the only lock.
	if !approved {
		return msfExploitSkip(outDir, module, []string{"msf-exploit: not approved - needs --approve msf-exploit"})
	}
	var target *core.Candidate
	for i := range cands {
		if cands[i].ID == targetID {
			target = &cands[i]
			break
		}
	}
	if target == nil {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: no candidate %s — pass --msf-for <candidate-id> naming the finding the exploit demonstrates", targetID)})
	}
	if !msfValidExploitModule(module) {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: %q is not a valid exploit module (want ^exploit/<segments>$)", module)})
	}
	host, port, targetURI := msfHostPortFromURL(target.URL)
	if host == "" || !msfValidHost(host) {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: cannot derive a safe target host from %q", target.URL)})
	}
	if !scope.HostAllowed(host) {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: host %s is out of scope", host)})
	}
	if payload != "" && !msfPayloadRe.MatchString(payload) {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: unsafe payload %q", payload)})
	}
	if lhost != "" && !msfValidHost(lhost) {
		return msfExploitSkip(outDir, module, []string{fmt.Sprintf("msf-exploit: unsafe LHOST %q", lhost)})
	}
	// Step 1: check (no payload, no session).
	code, signal, checkSkips := RunMSFCheck(scope, module, host, port, targetURI, outDir)
	summary := MSFExploitSummary{Tool: "msf-exploit", Ran: true, Module: module, Host: host, Port: port, Check: string(code)}
	if len(checkSkips) > 0 {
		summary.Note = strings.Join(checkSkips, "; ")
		summary.Skipped = checkSkips
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, checkSkips
	}
	// Annotate the target candidate in place: the check
	// result strengthens it, never vetoes it.
	checkHash := msfProofHash(signal)
	target.Proof += fmt.Sprintf(" | msf:%s sha256:%s host=%s port=%d check=%s", module, checkHash, host, port, code)
	if code != msfCheckVulnerable && code != msfCheckAppears {
		// Fail-closed: check did not say vulnerable, so no
		// exploit run. The annotation above is the whole
		// result — the candidate stands on its own evidence.
		summary.Note = "check did not return Vulnerable/Appears — no exploit run (fail-closed)"
		summary.Skipped = []string{summary.Note}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	// Step 2: exploit -z, then sessions -l, then sessions -K.
	// The session opening IS the proof; no Meterpreter
	// commands are run in v1.
	lt, skip := msfResolve()
	if skip != "" {
		summary.Skipped = []string{"msf-exploit: " + skip}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	rc, err := msfResourceScript([]msfModuleRun{{Module: module, Host: host, Port: port, Mode: "exploit", TargetURI: targetURI, Payload: payload, LHost: lhost}})
	if err != nil {
		summary.Skipped = []string{"msf-exploit: " + err.Error()}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	rcPath, cleanup, err := msfWriteRC(lt, rc)
	if err != nil {
		summary.Skipped = []string{"msf-exploit: cannot write resource script: " + err.Error()}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	defer cleanup()
	out, exit, timedOut, runErr := msfRunRC(lt, rcPath, msfExploitTimeout, strat)
	if timedOut {
		summary.Skipped = []string{fmt.Sprintf("msf-exploit: msfconsole timed out after %s (exploit run killed with the timeout — no session left behind)", msfExploitTimeout)}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	if runErr != nil && exit != 0 && len(out) == 0 {
		summary.Skipped = []string{fmt.Sprintf("msf-exploit: msfconsole failed (exit %d): %s", exit, runErr)}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	sessions := parseMSFSessions(out)
	if len(sessions) == 0 {
		// No session: the exploit launched but no callback
		// arrived. On an internet target this is the
		// EXPECTED outcome (callbacks do not route) — it
		// is recorded as a note, not a finding, and never
		// presented as a successful exploit.
		summary.Note = "exploit launched after a Vulnerable check, but no session opened (callback did not route — expected for internet targets; full exploit runs are lab/local-target only)"
		summary.Skipped = []string{summary.Note}
		_ = writeReconSummary(outDir, "msf-exploit.json", summary)
		return nil, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 0, "check": string(code)}, summary.Skipped
	}
	// A session opened: record it as a candidate, then it is
	// already killed (the .rc ends with `sessions -K`).
	sess := sessions[0]
	sessHash := msfProofHash(module + "|" + host + "|" + strconv.Itoa(port) + "|" + sess.Type)
	summary.Found = true
	summary.Session = sess.Type
	summary.SessionID = sess.ID
	_ = writeReconSummary(outDir, "msf-exploit.json", summary)
	proof := fmt.Sprintf("msf:%s sha256:%s host=%s port=%d check=%s session=%s", module, sessHash, host, port, code, sess.Type)
	newCand := core.Candidate{
		ID:         fmt.Sprintf("EV-MSF-EXPLOIT-%03d", 1),
		Module:     "tools_msf",
		Title:      "Metasploit " + module + ": session opened on " + host + " (exploit confirmed, session killed immediately)",
		URL:        msfCandidateURL(host, port),
		Severity:   "High",
		Confidence: "High",
		OWASP:      "A03",
		CWE:        "CWE-94",
		Proof:      proof,
	}
	return []core.Candidate{newCand}, map[string]any{"tool": "msf-exploit", "ran": true, "candidates": 1, "check": string(code)}, nil
}

// ---------------------------------------------------------------------
// Validate — re-confirm (cmdValidate branch)
// ---------------------------------------------------------------------

// ReconfirmMSF re-proves a tools_msf candidate by re-running
// the same module and requiring the same signal (sha256-
// compared). Scanner candidates re-run the version scanner;
// check/session candidates re-run `check` (a session is
// never re-proven by re-exploiting — the check is the
// re-proof). Auth candidates re-run the same login attempt
// (the password is NOT stored in the proof, so the reconfirm
// needs --msf-user + SHIKARI_MSF_PASSWORD env again — without them it
// rejects with a reason, never silently confirms).
// Returns (ok, reason). ok=false means "rejected" to the
// caller.
func ReconfirmMSF(s *core.Scope, cd core.Candidate) (bool, string) {
	proof := cd.Proof
	// The msf token is "msf:<module>" (colon) — msfProofToken
	// reads both separators.
	module := msfProofToken(proof, "msf")
	host := msfProofToken(proof, "host")
	portStr := msfProofToken(proof, "port")
	wantHash := msfProofToken(proof, "sha256")
	if module == "" || host == "" || wantHash == "" {
		return false, "msf: candidate proof is missing module/host/sha256 — cannot re-confirm"
	}
	port, _ := strconv.Atoi(portStr)
	if !s.HostAllowed(host) {
		return false, "msf: host " + host + " is out of scope"
	}
	// Scanner candidate: re-run the version scanner.
	if _, ok := msfScannerModules[module]; ok {
		lt, skip := msfResolve()
		if skip != "" {
			return false, "msf: " + skip
		}
		rc, err := msfResourceScript([]msfModuleRun{{Module: module, Host: host, Port: port, Mode: "scan"}})
		if err != nil {
			return false, "msf: " + err.Error()
		}
		rcPath, cleanup, err := msfWriteRC(lt, rc)
		if err != nil {
			return false, "msf: cannot write resource script: " + err.Error()
		}
		defer cleanup()
		out, _, timedOut, _ := msfRunRC(lt, rcPath, msfCheckTimeout, nil)
		if timedOut {
			return false, "msf: re-confirm timed out"
		}
		for _, sig := range parseMSFScanner(out) {
			if msfProofHash(sig.Text) == wantHash {
				return true, ""
			}
		}
		return false, "msf: version signal not reproduced on re-run"
	}
	// Auth candidate: needs the credentials again.
	if msfAuthModule(module) {
		return false, "msf: auth candidate needs --msf-user + SHIKARI_MSF_PASSWORD env to re-confirm (the password is never stored) — re-run validate with the same credentials"
	}
	// Check / session candidate: re-run `check`.
	if !msfValidExploitModule(module) {
		return false, "msf: unknown module " + module + " — cannot re-confirm"
	}
	code, signal, skips := RunMSFCheck(s, module, host, port, "", ".")
	if len(skips) > 0 {
		return false, "msf: " + strings.Join(skips, "; ")
	}
	if code != msfCheckVulnerable && code != msfCheckAppears {
		return false, "msf: check no longer returns Vulnerable/Appears (" + string(code) + ")"
	}
	// The check signal must match the stored hash when the
	// stored proof was a check signal; a session proof's
	// hash is over module|host|port|type (not reproducible
	// from a check), so a Vulnerable/Appears check alone
	// confirms a session candidate.
	if msfProofToken(proof, "session") == "" && signal != "" && msfProofHash(signal) != wantHash {
		return false, "msf: check signal changed on re-run"
	}
	return true, ""
}
