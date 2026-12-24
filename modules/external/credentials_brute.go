// Batch 7 credentials (wire-all Phase 2): online login
// brute-force — hydra, medusa, patator, ncrack.
//
// Safety shape (INVENTORY.md "Exploitation shape" + Phase 2
// conventions):
//   - Every runner is behind its own --approve gate (--approve
//     bruteforce, checked in main.go with one g.Check per phase)
//     and never runs by default. The runners below also take an
//     `approved` bool and refuse to run when it is false.
//   - Scope: targets come ONLY from the current run's
//     discovery/ports.json (naabu/nmap open ports), filtered
//     through scope.HostAllowed — a brute-force runner never
//     receives an out-of-scope target. No target is invented:
//     without a ports.json the phase skips ("run discover
//     first"). Only the login ports in bruteServiceMap are
//     attempted; HTTP(S) login forms are NOT attempted (no
//     reliable form signal — that stays a hunter/manual step).
//   - Never destructive: low thread counts (hydra/medusa -t 4,
//     ncrack -T 2), stop on first valid pair (-f / -f), small
//     hunter-owned lists only (max 20 users, max 100 passwords —
//     over the cap the phase skips and names the cap, so a
//     10k-line list can never hammer a service into lockout),
//     180 s per tool-target attempt, max 3 targets per run.
//     Once ANY tool finds valid credentials for a target, the
//     remaining tools are NOT tried on that target.
//   - No secrets anywhere: candidate Proof and bruteforce.json
//     record the valid USERNAME only, never the password. Tool
//     stdout is parsed in memory for the "found" marker and the
//     password side is never stored, never logged, never put on
//     argv (lists travel as file paths).
//   - Runners strengthen, never veto: a valid login becomes a
//     candidate (Medium, CWE-307 — the service accepted a
//     guessable credential); a negative only records "no valid
//     credentials found within the cap" and deletes nothing.
//
// pipelines.json drift (left UNCHANGED per convention; all four
// tools are non_web_excluded with NO pipeline invocation — the
// real argv is what the runners below use):
//   - hydra: `hydra -L <users> -P <passes> -t 4 -f -o <out>
//     <host> <service> -s <port>` (non-standard port only).
//     Success line: "[22][ssh] host: 1.2.3.4 login: admin
//     password: ...".
//   - medusa: `medusa -h <host> -U <users> -P <passes>
//     -M <module> -t 4 -f -n <port>`. Success line:
//     "ACCOUNT FOUND: [ssh] Host: ... User: ... Password: ...
//     [SUCCESS]".
//   - patator: `patator <module>_login host=<host> port=<port>
//     user=FILE0 password=FILE1 0=<users> 1=<passes>
//     --max-retries 1 --timeout 10 -x ignore:mesg='...'`.
//     Success rows are the attempt-table rows whose message is
//     NOT a failure ("Authentication failed." / "Login
//     incorrect." / "Permission denied."). The exact success
//     message varies by module, so the parser is a heuristic
//     (see parsePatator — unverified live, laptop first-run
//     check in REPORT.md).
//   - ncrack: `ncrack -T 2 -f -U <users> -P <passes>
//     <host>:<port>` (bare host:port — ncrack auto-detects the
//     service from the port, so no service name is guessed).
//     Success lines follow "Discovered credentials for ...":
//     "<host> <port>/tcp <svc>: <user> <pass>".
package external

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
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
)

const (
	// Batch 7 brute-force caps.
	maxBruteTargets   = 3
	maxBruteUsers     = 20
	maxBrutePasswords = 100
	bruteTimeout      = 180 * time.Second
)

// BruteTarget is one login service to attempt: an in-scope host
// with an open login port from discovery/ports.json.
type BruteTarget struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service"`
}

// URL returns the candidate URL for a found login, e.g.
// "ssh://host:22". It is fail-closed under validate's generic
// re-GET (the Batch 7 validate branch confirms these by the
// tool's own output instead).
func (t BruteTarget) URL() string {
	return t.Service + "://" + t.Host + ":" + strconv.Itoa(t.Port)
}

// bruteServiceMap maps an open port to the module/service name
// each brute-force tool needs. A "" entry means the tool has no
// module for that service and skips it with that reason.
// (ncrack takes a bare host:port and auto-detects the service,
// so it needs no name at all.)
var bruteServiceMap = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3",
	143: "imap", 3306: "mysql", 5432: "postgres", 3389: "rdp", 5900: "vnc",
}

// portsDoc mirrors discovery/ports.json (see discovery/ports.go
// portsDoc): {"target","ports":[{"host","port","service"}],
// "scanned", ...}. There is no LoadPorts in discovery, so the
// brute-force phase reads the file itself.
type portsDoc struct {
	Target  string                 `json:"target"`
	Ports   []discovery.PortResult `json:"ports"`
	Scanned bool                   `json:"scanned"`
}

// loadBruteTargets reads discovery/ports.json under outDir and
// returns the in-scope login services, deduped, sorted by port,
// capped at maxBruteTargets. A missing/unreadable file, no open
// login ports, or no in-scope rows is a skip with a reason —
// never an invented target.
func loadBruteTargets(outDir string, scope *core.Scope) ([]BruteTarget, string) {
	data, err := os.ReadFile(filepath.Join(outDir, "discovery", "ports.json"))
	if err != nil {
		return nil, "bruteforce: no discovery/ports.json — run discover first (naabu/nmap write it)"
	}
	var doc portsDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Sprintf("bruteforce: discovery/ports.json is not JSON: %v", err)
	}
	seen := map[string]bool{}
	var out []BruteTarget
	for _, p := range doc.Ports {
		svc, ok := bruteServiceMap[p.Port]
		if !ok {
			continue
		}
		_ = svc
		host := strings.TrimSpace(p.Host)
		if host == "" {
			continue
		}
		if scope != nil {
			h := host
			if u, err := url.Parse("https://" + host); err == nil {
				h = u.Hostname()
			}
			if !scope.HostAllowed(h) {
				continue
			}
		}
		key := host + ":" + strconv.Itoa(p.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		service := p.Service
		if service == "" {
			service = bruteServiceName(p.Port)
		}
		out = append(out, BruteTarget{Host: host, Port: p.Port, Service: service})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Host < out[j].Host
	})
	if len(out) > maxBruteTargets {
		out = out[:maxBruteTargets]
	}
	if len(out) == 0 {
		return nil, "bruteforce: no in-scope login ports in discovery/ports.json (want one of 21/22/23/25/110/143/3306/5432/3389/5900)"
	}
	return out, ""
}

// bruteServiceName returns the canonical service name for a
// login port (used when ports.json carries no service string).
func bruteServiceName(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 110:
		return "pop3"
	case 143:
		return "imap"
	case 3306:
		return "mysql"
	case 5432:
		return "postgres"
	case 3389:
		return "rdp"
	case 5900:
		return "vnc"
	default:
		return "tcp"
	}
}

// bruteLists resolves the hunter-owned credential lists: the
// env vars must point at existing files, capped at
// maxBruteUsers / maxBrutePasswords entries. Returns the
// (users, passes) paths and a skip reason when unusable.
func bruteLists() (usersFile, passesFile string, skip string) {
	usersFile, reason := wordlistFile(bruteUsersEnv)
	if reason != "" {
		return "", "", "bruteforce: " + reason
	}
	passesFile, reason = wordlistFile(brutePassesEnv)
	if reason != "" {
		return "", "", "bruteforce: " + reason
	}
	if _, reason := readListLines(usersFile, maxBruteUsers); reason != "" {
		return "", "", "bruteforce: users list: " + reason
	}
	if _, reason := readListLines(passesFile, maxBrutePasswords); reason != "" {
		return "", "", "bruteforce: passwords list: " + reason
	}
	return usersFile, passesFile, ""
}

// bruteLockoutRe matches account-lockout / throttling signals
// in tool output. On a hit the target stops: sibling tools are
// NOT tried (more attempts only deepen a lockout).
var bruteLockoutRe = regexp.MustCompile(`(?i)(account (is )?(locked|disabled)|locked out|too many (failed )?(login )?attempts|temporarily (locked|blocked)|rate.?limit(ed|ing)?|try again later|421[ -].*(closing|too many))`)

func bruteLockoutSignal(out string) bool { return bruteLockoutRe.MatchString(out) }

// BruteGatePlan is the exact enumeration the confirmation card
// must show: targets, list sizes, worst-case combos per target
// and a hash binding approval to that enumeration. Approval for
// one enumeration never covers different targets/lists.
type BruteGatePlan struct {
	Targets       []BruteTarget
	Users         int
	Passwords     int
	CombosPerTgt  int
	EnumerationID string
	Summary       string
}

func BruteGateEnumeration(outDir string, scope *core.Scope) (BruteGatePlan, string) {
	usersFile, passesFile, lskip := bruteLists()
	if lskip != "" {
		return BruteGatePlan{}, lskip
	}
	targets, tskip := loadBruteTargets(outDir, scope)
	if tskip != "" {
		return BruteGatePlan{}, tskip
	}
	ul, r1 := readListLines(usersFile, maxBruteUsers)
	pl, r2 := readListLines(passesFile, maxBrutePasswords)
	if r1 != "" || r2 != "" {
		return BruteGatePlan{}, "bruteforce: credential list unreadable/over cap"
	}
	combos := len(ul) * len(pl)
	if combos > 2000 {
		combos = 2000
	}
	var parts []string
	for _, t := range targets {
		parts = append(parts, t.URL())
	}
	canon := strings.Join(parts, ",") + fmt.Sprintf("|users=%d|passwords=%d|combos_per_target<=%d", len(ul), len(pl), combos)
	sum := sha256.Sum256([]byte(canon))
	plan := BruteGatePlan{Targets: targets, Users: len(ul), Passwords: len(pl),
		CombosPerTgt: combos, EnumerationID: hex.EncodeToString(sum[:])[:16]}
	plan.Summary = fmt.Sprintf("targets=%s users=%d passwords=%d worst_case_combos_per_target<=%d enumeration=%s own/test accounts only; lockout signal stops target",
		strings.Join(parts, ","), len(ul), len(pl), combos, plan.EnumerationID)
	return plan, ""
}

// ---------------------------------------------------------------------
// Result parsers — username only, never the password
// ---------------------------------------------------------------------

// hydraFoundRe matches hydra's success line:
// "[22][ssh] host: 1.2.3.4   login: admin   password: secret".
// Group 1 is the service, group 2 the login. The password side
// is never captured.
var hydraFoundRe = regexp.MustCompile(`(?m)^\[(\d+)\]\[(\w+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:`)

func parseHydra(out string) (service, user string, ok bool) {
	m := hydraFoundRe.FindStringSubmatch(out)
	if m == nil {
		return "", "", false
	}
	return m[2], m[4], true
}

// bruteScopeOK is defense in depth (batch04): each runner
// re-checks scope itself instead of trusting loadBruteTargets.
func bruteScopeOK(s *core.Scope, target BruteTarget) bool {
	if s == nil {
		return true
	}
	h := target.Host
	if u, err := url.Parse("https://" + h); err == nil && u.Hostname() != "" {
		h = u.Hostname()
	}
	return s.HostAllowed(h)
}

// bruteCandidate builds the candidate for one valid login. The
// username IS the finding's substance (it names the weak
// account); the password is never recorded anywhere.
func bruteCandidate(module, tool string, target BruteTarget, user string, n int) core.Candidate {
	return core.Candidate{
		ID:         fmt.Sprintf("EV-%s-%03d", strings.ToUpper(module), n),
		Module:     "tools_" + module,
		Title:      tool + " found valid credentials for user " + user + " on " + target.URL(),
		URL:        target.URL(),
		Severity:   "Medium",
		Confidence: "Medium",
		OWASP:      "A07",
		CWE:        "CWE-307",
		Proof: fmt.Sprintf("%s: valid login for user %s on %s (first valid pair stops this target) | password value never recorded",
			tool, user, target.URL()),
	}
}

// ---------------------------------------------------------------------
// Per-tool runners (one target each)
// ---------------------------------------------------------------------

// BruteAttempt is one tool's attempt on one target.
type BruteAttempt struct {
	Tool    string `json:"tool"`
	Target  string `json:"target"`
	Ran     bool   `json:"ran"`
	Found   bool   `json:"found"`
	User    string `json:"user,omitempty"`
	Skipped bool   `json:"skipped"`
	Lockout bool   `json:"lockout_signal,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// RunHydra attempts one login service with hydra: -t 4 threads,
// -f stops on the first valid pair, -o writes the machine
// output for parsing. -s is passed only for a non-standard
// port (hydra maps the service name to its default port).
func RunHydra(c *core.Client, s *core.Scope, approved bool, target BruteTarget, usersFile, passesFile, outDir string, strat *strategy.Strategy) ([]core.Candidate, BruteAttempt, []string) {
	_ = c
	att := BruteAttempt{Tool: "hydra", Target: target.URL()}
	if !bruteScopeOK(s, target) {
		att.Skipped = true
		att.Reason = "hydra: target host out of scope — refusing"
		return nil, att, []string{att.Reason}
	}
	if !approved {
		att.Skipped = true
		att.Reason = "hydra: needs --approve bruteforce"
		return nil, att, []string{att.Reason}
	}
	svc, ok := bruteServiceMap[target.Port]
	if !ok || svc == "" {
		att.Skipped = true
		att.Reason = fmt.Sprintf("hydra: no hydra service for port %d", target.Port)
		return nil, att, []string{att.Reason}
	}
	tmp, err := os.MkdirTemp("", "shikari-hydra-*")
	if err != nil {
		att.Skipped = true
		att.Reason = fmt.Sprintf("hydra: cannot make temp dir: %v", err)
		return nil, att, []string{att.Reason}
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "hydra-out.txt")
	tool, tskip := resolveCredTool("hydra")
	if tskip != "" {
		att.Skipped = true
		att.Reason = "hydra: " + tskip
		return nil, att, []string{att.Reason}
	}
	// hydra resolves the tool binary for its own argv; the
	// -o path must be translated for WSL like any file arg.
	// Batch04 rate pin: -t 1 -c 1 (1 task, 1s wait per attempt
	// across threads; vendor default -t 16, old -t 4 with no wait
	// was concurrency, not rate). -I ignores restore-session
	// prompts. -s goes BEFORE server/service (canonical order).
	args := []string{"-L", tool.path(absPath(usersFile)), "-P", tool.path(absPath(passesFile)),
		"-t", "1", "-c", "1", "-f", "-I", "-o", tool.path(outFile)}
	if stdPort := map[string]int{"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "pop3": 110, "imap": 143, "mysql": 3306, "postgres": 5432, "rdp": 3389, "vnc": 5900}[svc]; stdPort != target.Port {
		args = append(args, "-s", strconv.Itoa(target.Port))
	}
	args = append(args, target.Host, svc)
	out, _, timedOut, runErr := tool.runStrat(bruteTimeout, -1, strat, args...)
	att.Ran = true
	text := string(out)
	if data, rerr := os.ReadFile(outFile); rerr == nil && len(data) > 0 {
		text = string(data)
	}
	if bruteLockoutSignal(text) {
		att.Lockout = true
		att.Reason = fmt.Sprintf("hydra: LOCKOUT signal on %s — target stopped, sibling tools not tried", target.URL())
		return nil, att, []string{att.Reason}
	}
	if _, _, ok := parseHydra(text); !ok && (timedOut || runErr != nil) {
		att.Reason = fmt.Sprintf("hydra: %s on %s (partial output parsed, no valid login)", map[bool]string{true: "timed out", false: "failed"}[timedOut], target.URL())
		return nil, att, []string{att.Reason}
	}
	if _, user, ok := parseHydra(text); ok {
		att.Found = true
		att.User = user
		att.Reason = fmt.Sprintf("hydra: valid login for user %s on %s", user, target.URL())
		return []core.Candidate{bruteCandidate("hydra", "hydra", target, user, 1)}, att, nil
	}
	att.Reason = fmt.Sprintf("hydra: no valid credentials on %s (lists exhausted within the cap)", target.URL())
	return nil, att, nil
}

// ---------------------------------------------------------------------
// RunBruteForce — the --approve bruteforce phase orchestrator
// ---------------------------------------------------------------------

// BruteStats is the bruteforce.json summary.
type BruteStats struct {
	Tool       string         `json:"tool"`
	Targets    []BruteTarget  `json:"targets"`
	Attempts   []BruteAttempt `json:"attempts"`
	Candidates int            `json:"candidates"`
	Skipped    bool           `json:"skipped"`
	Reason     string         `json:"reason,omitempty"`
}

// RunBruteForce runs the whole online phase: targets from
// discovery/ports.json (in-scope login ports only, max 3),
// credential lists from $SHIKARI_BRUTE_USERS /
// $SHIKARI_BRUTE_PASSWORDS (max 20 users / 100 passwords).
// Per target the tools run in order hydra → medusa → patator →
// ncrack, and the first tool that finds valid credentials stops
// the target — the remaining tools are never tried on it. Each
// tool runs independently: one tool missing never blocks the
// others. Returns candidates (possibly empty) plus a skip
// reason per tool/target that did not run.
func RunBruteForce(c *core.Client, s *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, BruteStats, []string) {
	_ = c
	stats := BruteStats{Tool: "bruteforce"}
	var cands []core.Candidate
	var skips []string
	if !approved {
		stats.Skipped = true
		stats.Reason = "bruteforce: needs --approve bruteforce"
		return nil, stats, []string{stats.Reason}
	}
	usersFile, passesFile, lskip := bruteLists()
	if lskip != "" {
		stats.Skipped = true
		stats.Reason = lskip
		return nil, stats, []string{lskip}
	}
	targets, tskip := loadBruteTargets(outDir, s)
	if tskip != "" {
		stats.Skipped = true
		stats.Reason = tskip
		return nil, stats, []string{tskip}
	}
	stats.Targets = targets
	// phase374 B5: attempt budget is PER TARGET, not per tool.
	// 20 users x 100 passwords = 2000 combos; four tools must
	// not multiply that to 8000 against one login service.
	combosPerTool := maxBruteUsers * maxBrutePasswords
	if ul, rerr := readListLines(usersFile, maxBruteUsers); rerr == "" {
		if pl, rerr2 := readListLines(passesFile, maxBrutePasswords); rerr2 == "" && len(ul) > 0 && len(pl) > 0 {
			combosPerTool = len(ul) * len(pl)
		}
	}
	const maxBruteCombosPerTarget = 2000
	n := 0
	for _, target := range targets {
		found := false
		members := []func(*core.Client, *core.Scope, bool, BruteTarget, string, string, string, *strategy.Strategy) ([]core.Candidate, BruteAttempt, []string){
			RunHydra,
		}
		// Phase C H1: the family strategy's tool-choice pick
		// decides which member runs FIRST (the strategy
		// carries no argv fragments — every
		// bruteforce-online dimension has argv {} — so the
		// pick is the whole hook). Unknown/absent pick keeps
		// the fixed order.
		order := []int{0}
		if strat != nil {
			if pick, ok := strat.Picks["tool-choice"]; ok {
				names := []string{"hydra"}
				for i, n := range names {
					if n == pick && i != 0 {
						order = append([]int{i}, append(order[:i], order[i+1:]...)...)
						break
					}
				}
			}
		}
		spent := 0
		for _, mi := range order {
			run := members[mi]
			if found {
				break
			}
			if spent+combosPerTool > maxBruteCombosPerTarget && spent > 0 {
				skips = append(skips, fmt.Sprintf("bruteforce: per-target attempt budget %d reached on %s (%d combos spent); remaining tools not tried (lockout guard)", maxBruteCombosPerTarget, target.URL(), spent))
				break
			}
			spent += combosPerTool
			tCands, att, tSkips := run(c, s, true, target, usersFile, passesFile, outDir, strat)
			if att.Lockout {
				stats.Attempts = append(stats.Attempts, att)
				skips = append(skips, tSkips...)
				skips = append(skips, fmt.Sprintf("bruteforce: lockout signal on %s — remaining tools NOT tried on this target", target.URL()))
				found = true // stop target loop (not a credential find)
				break
			}
			stats.Attempts = append(stats.Attempts, att)
			skips = append(skips, tSkips...)
			if len(tCands) > 0 {
				n++
				for i := range tCands {
					tCands[i].ID = fmt.Sprintf("EV-%s-%03d", strings.ToUpper(att.Tool), n)
				}
				cands = append(cands, tCands...)
				found = true
			}
		}
		if !found {
			skips = append(skips, fmt.Sprintf("bruteforce: no valid credentials on %s within the cap (hydra tried)", target.URL()))
		}
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "bruteforce", "targets": stats.Targets, "attempts": stats.Attempts,
		"candidates": stats.Candidates, "skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "bruteforce.json", summary); werr != nil {
		return cands, stats, append(skips, fmt.Sprintf("bruteforce: could not write bruteforce.json: %v", werr))
	}
	return cands, stats, skips
}
