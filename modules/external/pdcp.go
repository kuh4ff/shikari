// PDCP consumers (cred-lane Phase 2, Batch 9; DESIGN.md
// §1 A2/A6/B1/B3/A9, PLAN.md Batch 9 item 5).
//
// ONE identity, FOUR tools. The single stored PDCP key
// (identity "pdcp") feeds:
//
//	Consumer            Channel the key reaches it by
//	------------------  ----------------------------------------
//	asnmap              PDCP_API_KEY child env (Batch 3, exists)
//	chaos (direct CLI)  PDCP_API_KEY child env; -key never passed
//	subfinder (Chaos    GENERATED provider-config.yaml (temp
//	  dataset, A6/B1)    file, 0600, deleted after the run) with
//	                    a `chaos:` section holding the key,
//	                    pointed at with -pc; the user's own
//	                    provider-config.yaml is MERGED in, never
//	                    overwritten (see below)
//	nuclei (B3)         PDCP_API_KEY child env; -auth NEVER
//	                    passed (see nucleiPDCPEnv: the flag is
//	                    a boolean interactive prompt)
//	interactsh-client   PDCP_API_KEY child env; -auth NEVER
//	  (A9)              passed (same boolean/interactive flag)
//
// The -auth correction matters: PLAN.md Batch 9 says
// "nuclei -auth (B3)" as if -auth took a key. It does not —
// in current nuclei/interactsh-client the flag is boolean
// ("configure projectdiscovery cloud (pdcp) api key (default
// true)") and bare -auth starts an interactive prompt that
// would hang a non-interactive run waiting for stdin. The
// README form -auth=<key> exists for interactsh-client, but
// it puts the key on argv, which the never-on-argv rule
// forbids. So the served channel for both is the child env,
// which the shared ProjectDiscovery auth code reads
// (PDCP_API_KEY, same as asnmap/chaos). If a future release
// removes the env channel, the runners must be revisited —
// they must NOT silently start passing -auth=<key>.
//
// Subfinder merge rule: subfinder reads ONLY its
// provider-config.yaml for the Chaos key (no env channel for
// it — SUBFINDER_PROVIDER_CONFIG only names the FILE). The
// generated file starts from the user's own provider-config
// (default ~/.config/subfinder/provider-config.yaml, or
// $SUBFINDER_PROVIDER_CONFIG when set): every section the
// user already has is copied verbatim, and the `chaos:`
// section is replaced with the resolved key (one entry). When
// the user has no provider-config at all, the generated file
// holds only the chaos section. The file is written to a
// temp location with 0600, passed with -pc, and removed after
// the run — the user's own file is never written. Without a
// PDCP key there is nothing to generate and subfinder runs
// exactly as today (keyless sources only; Chaos silently
// contributes zero — the pre-flight row says so).
package external

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const (
	chaosTimeout     = 120 * time.Second
	subfinderTimeout = 300 * time.Second
	maxChaosNames    = 1000 // stored names cap; Counts reflect the full total
)

// PDCPConsumer is one row of the one-identity-four-consumers
// table: which tool consumes the PDCP key, and through which
// channel. The table is data so the test can pin it and the
// REPORT can quote it without re-reading code.
type PDCPConsumer struct {
	Tool    string // catalog tool name
	Channel string // "child-env PDCP_API_KEY" | "generated provider-config -pc" | "child-env PDCP_API_KEY (no -auth)"
	AuthArg string // argv flag that must NEVER carry the key ("-key", "-auth", "")
}

// PDCPConsumers is the table, in run order.
var PDCPConsumers = []PDCPConsumer{
	{Tool: "asnmap", Channel: "child-env PDCP_API_KEY", AuthArg: ""},
	{Tool: "chaos", Channel: "child-env PDCP_API_KEY", AuthArg: "-key"},
	{Tool: "subfinder", Channel: "generated provider-config.yaml (-pc), chaos section", AuthArg: ""},
	{Tool: "nuclei", Channel: "child-env PDCP_API_KEY (no -auth)", AuthArg: "-auth"},
	{Tool: "interactsh-client", Channel: "child-env PDCP_API_KEY (no -auth)", AuthArg: "-auth"},
}

// ChaosSummary is chaos.json: Chaos-dataset subdomains for
// one target, scope-filtered.
type ChaosSummary struct {
	Tool   string   `json:"tool"`
	Found  bool     `json:"found"`
	Ran    bool     `json:"ran"`
	Note   string   `json:"note,omitempty"`
	Target string   `json:"target"`
	Names  []string `json:"names"`
	Total  int      `json:"total"`
}

// chaosArgv builds the chaos argv (pipelines.json argv,
// exact — no credential on it; the PDCP key reaches chaos
// via the child env, see chaosChildEnv). -key is never
// passed: it would put the key on argv.
func chaosArgv(path, target string) []string {
	return []string{path, "-d", target, "-silent", "-json", "-duc"}
}

// parseChaos parses `chaos -json` output (batch06 real
// shape: one {"domain","subdomains":[relative labels]}
// object; legacy JSONL/plain lines also accepted via
// tools.ParseChaosJSONRecords). Only names that are the
// target or end in "."+target are kept.
func parseChaos(out []byte, target string) []string {
	// batch06: real chaos -json is ONE object
	// {"domain":"x","subdomains":["*","api",...]} with
	// RELATIVE labels. The pre-batch06 parser expected
	// invented JSONL rows and kept only the apex metadata,
	// so chaos contributed zero names while reporting
	// success. tools.ParseChaosJSONRecords expands labels;
	// scope filter here keeps target + subdomains only.
	target = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	recs, err := tools.ParseChaosJSONRecords(string(out))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, r := range recs {
		name := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.Host, ".")))
		name = strings.TrimPrefix(name, "*.")
		if name == "" || name == "*" || seen[name] {
			continue
		}
		if name != target && !strings.HasSuffix(name, "."+target) {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RunChaos runs the chaos CLI for the scope target and
// returns the scope-kept names plus the status. Gated on a
// PDCP key (hasPDCPKey): without one the client exits
// fatal, so the run skips with the `keys add` reason. The
// key reaches chaos as PDCP_API_KEY on the child env only;
// -key is never passed. An IP target has no Chaos subdomains
// and skips (Chaos only supports domain queries).
func RunChaos(s *core.Scope, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: false, Ran: false,
			Note: "chaos: no scope target"}
	}
	if net.ParseIP(s.Target) != nil {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: false, Ran: false,
			Note: "chaos: IP target — Chaos only supports domain queries"}
	}
	if !hasPDCPKey() {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: false, Ran: false,
			Note: "chaos: no PDCP API key configured — run `shikari keys add pdcp` (sign up: https://cloud.projectdiscovery.io)"}
	}
	path, _, ok := tools.Resolve("chaos")
	if !ok {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: false, Ran: false,
			Note: "chaos not installed - run `shikari tools install chaos`"}
	}
	argv := chaosArgv(path, s.Target)
	out, _, timedOut, runErr := runReconEnvWithStrategy("", chaosTimeout, -1, chaosChildEnv(), strat, argv...)
	// batch06: parse partial stdout on timeout/error instead
	// of discarding names already returned.
	names := parseChaos(out, s.Target)
	if timedOut && len(names) == 0 {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: true, Ran: true,
			Note: "chaos timed out after " + chaosTimeout.String() + " on " + s.Target}
	}
	if runErr != nil && len(names) == 0 {
		return nil, discovery.ToolStatus{Tool: "chaos", Found: true, Ran: true,
			Note: fmt.Sprintf("chaos failed on %s: %v (check the PDCP key is valid)", s.Target, runErr)}
	}
	total := len(names)
	stored, _ := capStored(names, maxChaosNames)
	sum := ChaosSummary{Tool: "chaos", Found: true, Ran: true, Target: s.Target, Names: stored, Total: total}
	if total == 0 {
		sum.Note = fmt.Sprintf("chaos: 0 subdomains for %s (PDCP key configured — an empty Chaos dataset, not a missing key)", s.Target)
	} else {
		sum.Note = fmt.Sprintf("chaos: %d subdomain(s) for %s", total, s.Target)
	}
	if err := writeReconSummary(outDir, "chaos.json", sum); err != nil {
		return names, discovery.ToolStatus{Tool: "chaos", Found: true, Ran: true,
			Note: "chaos: cannot write chaos.json: " + err.Error()}
	}
	return names, discovery.ToolStatus{Tool: "chaos", Found: true, Ran: true, Note: sum.Note,
		Funnel: discovery.Funnel{In: 1, Parsed: total, Deduped: total, InScope: total, Routed: total}, Feed: discovery.ToolFeedLabel("chaos")}
}

// --- subfinder provider-config generation ---

// subfinderProviderConfigPath is the user's own subfinder
// provider-config.yaml: $SUBFINDER_PROVIDER_CONFIG when set,
// else ~/.config/subfinder/provider-config.yaml (the
// upstream default; on Windows the upstream default is
// %USERPROFILE%\AppData\Roaming\subfinder\provider-config.yaml
// — os.UserHomeDir resolves the profile the same way the
// keys store does, and the merge reads whichever file
// exists at the computed path).
func subfinderProviderConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("SUBFINDER_PROVIDER_CONFIG")); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "subfinder", "provider-config.yaml")
}

// buildSubfinderProviderConfig merges a resolved PDCP key
// into a subfinder provider-config.yaml body: the user's
// existing sections are copied verbatim (line-based, so
// unknown sections and comments survive), and the `chaos:`
// section is replaced with a single entry holding the key.
// A file with no chaos section gains one appended. The
// returned body holds the key — callers write it only to a
// 0600 temp file and remove it after the run; it is never
// written to the user's own config path.
func buildSubfinderProviderConfig(userBody, key string) string {
	key = strings.TrimSpace(key)
	var out []string
	inChaos := false
	chaosSeen := false
	flushChaos := func() {
		out = append(out, "chaos:", "  - "+key)
		chaosSeen = true
	}
	for _, raw := range strings.Split(userBody, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, ":") && !strings.HasPrefix(trimmed, "-") && !strings.Contains(trimmed, " ") {
			// A top-level section header.
			if inChaos {
				inChaos = false
			}
			if strings.EqualFold(strings.TrimSuffix(trimmed, ":"), "chaos") {
				flushChaos()
				inChaos = true
				continue
			}
			out = append(out, line)
			continue
		}
		if inChaos {
			// Skip the user's old chaos entries (any
			// "- ..." line under the chaos header).
			if strings.HasPrefix(trimmed, "- ") || trimmed == "" {
				continue
			}
			inChaos = false
			out = append(out, line)
			continue
		}
		out = append(out, line)
	}
	if !chaosSeen {
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		flushChaos()
	}
	return strings.Join(out, "\n")
}

// writeSubfinderProviderConfig writes the merged provider
// config for the resolved PDCP key to a 0600 temp file and
// returns its path. The caller MUST remove it after the run
// (defer os.Remove). It returns ("", nil) when no PDCP key
// is configured — subfinder then runs exactly as today.
func writeSubfinderProviderConfig() (string, error) {
	res, err := resolveCredential("pdcp")
	if err != nil || res.Source == "missing" {
		return "", nil
	}
	userBody := ""
	if p := subfinderProviderConfigPath(); p != "" {
		if data, rerr := os.ReadFile(p); rerr == nil {
			userBody = string(data)
		}
	}
	body := buildSubfinderProviderConfig(userBody, res.Entry.Value)
	tmp, err := os.CreateTemp("", "shikari-subfinder-pc-*.yaml")
	if err != nil {
		return "", fmt.Errorf("subfinder: cannot make provider-config file: %w", err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("subfinder: cannot write provider-config file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("subfinder: cannot tighten provider-config file: %w", err)
	}
	_ = tmp.Close()
	return tmp.Name(), nil
}

// subfinderPDCPArgv builds the subfinder argv for a
// PDCP-fed run: the pipelines.json argv plus -pc <generated
// provider-config>. When pcPath is "" (no PDCP key) the argv
// is the plain pipelines argv — the caller decides that from
// writeSubfinderProviderConfig's return, never by guessing.
func subfinderPDCPArgv(path, target, pcPath string) []string {
	argv := append([]string{path}, discovery.SubfinderArgs(target, 5)...)
	if strings.TrimSpace(pcPath) != "" {
		argv = append(argv, "-pc", pcPath)
	}
	return argv
}

// --- interactsh-client argv (Batch 9: PDCP env, no -auth) ---

// interactshClientArgv builds the interactsh-client argv
// for StartInteractshSession (pipelines argv + the session
// flags the session already used). -auth is NEVER added:
// it is a boolean interactive prompt, not a key channel —
// the PDCP key reaches the client as PDCP_API_KEY on the
// child env (interactshPDCPEnv), applied by
// StartInteractshSession.
func interactshClientArgv(path, server, outFile, payloadFile string) []string {
	return []string{path, "-s", server, "-n", "1", "-json", "-o", outFile, "-psf", payloadFile, "-pi", "5", "-duc", "-auth=false"} // batch11: -auth defaults TRUE in 1.4.1 help (interactive PDCP prompt) -- pin false; PDCP key via env only
}
