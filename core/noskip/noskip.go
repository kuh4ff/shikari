// Package noskip is Lane F (19 Dec 2026 NO-SKIP/NO-EMPTY wave):
// har skip ka asal raasta. A skip is never a terminal state by
// itself; it resolves to exactly one of:
//
//   - auto-fix at setup/first-hunt (install the missing tool,
//     generate the missing default config, reuse a saved
//     one-time consent, run the hunter's alternate flow), or
//   - a named blocked state with exactly ONE user action and a
//     coverage-hole record the report banner consumes (Lane G).
//
// Standing rules preserved: exploitation stays approve-gated per
// run (exploit-class gates are NEVER saveable as consent),
// scope guard unchanged, sessions/keys are never invented, and
// a generated default config is labelled generated -- it never
// manufactures a finding by itself.
//
// Stdlib only, no shikari imports: tools/ must stay
// dependency-free and main/discovery both consume this.
package noskip

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Resolution states. The first group is work SHIKARI does
// itself; the second group is a named hole with one user
// action. There is no bare "skipped" state.
const (
	StateInstallWindows  = "install-windows"  // setup installs/repairs it (one approval)
	StateInstallWSL      = "install-wsl"      // setup installs inside the distro (one approval)
	StateConfigGenerate  = "config-generate"  // default config generated, labelled
	StateConsentSaved    = "consent-saved"    // one-time consent reused
	StateConsentAskOnce  = "consent-ask-once" // ask at setup/target-choice, save, reuse
	StateAlternate       = "alternate-flow"   // no-surface: alternate runs instead
	StateCoveredBy       = "covered-by"       // another tool already produced this data
	StateScope           = "scope"            // scope guard: correct refusal, not a hole
	StateBlockedSession  = "blocked:session"  // needs test-a/test-b capture (user input)
	StateBlockedKey      = "blocked:key"      // needs an API key (user input)
	StateBlockedLuna     = "blocked:luna"     // Luna relay down; deterministic engine runs
	StateBlockedHardware = "blocked:hardware" // wifi/BLE/device class, no auto path
	StateBlockedManual   = "blocked:manual"   // catalog-only/manual-never-auto class
	StateBlockedWSL      = "blocked:wsl"      // no/wedged distro: named blocker
	StateBlockedBudget   = "blocked:budget"   // deferred list, second pass owed
	StateBlockedUnknown  = "blocked:unknown"  // classifier gap: itself a bug, grep-able
)

// SkipInput is one skipped item with everything the classifier
// needs. ReasonCode is the Lane A taxonomy code
// (tool-missing-windows, tool-missing-wsl:<distro>,
// approve-gated, scope, covered-by:<tool>, blocked:<detail>).
type SkipInput struct {
	Item              string
	ReasonCode        string
	Note              string
	CatalogKnown      bool // present in tools/catalog.json
	SupportsCurrentOS bool
	ManualNeverAuto   bool // contracts manual-never-auto / catalog-only class
	HardwareClass     bool // aircrack/bettercap/crackle type: needs radio/device
	ConsentSaved      bool // a saved one-time consent covers this gate+target
	AlternateExists   bool // hunter alternate seeded for this trigger
}

// Resolution is the one named outcome for a skip.
type Resolution struct {
	Item       string `json:"item"`
	State      string `json:"state"`
	Action     string `json:"action"`      // what SHIKARI does (or did)
	UserAction string `json:"user_action"` // "" when SHIKARI handles it; else exactly one step
	AutoFix    bool   `json:"auto_fix"`    // true: no user action needed beyond setup approval
}

// Classify maps a Lane A skip reason to its Lane F resolution.
// It never returns a bare skip: an unclassifiable reason is
// blocked:unknown, which the acceptance gate counts as a bug.
func Classify(in SkipInput) Resolution {
	code := strings.TrimSpace(in.ReasonCode)
	low := strings.ToLower(in.Note)
	r := Resolution{Item: in.Item}
	switch {
	case in.HardwareClass:
		r.State, r.Action = StateBlockedHardware, "hardware/radio class: never auto-run, named in coverage"
		r.UserAction = "run it manually on your own hardware/lab if this surface matters"
	case in.ManualNeverAuto || (!in.CatalogKnown && strings.HasPrefix(code, "tool-missing")):
		// msfconsole class: in strategy profiles but not the
		// installable catalog. Named state, not a skip.
		r.State, r.Action = StateBlockedManual, "catalog-only/manual-never-auto class: exploitation/manual tier stays operator-driven"
		r.UserAction = "approve and drive it manually only if the hunt needs this tier"
	case strings.HasPrefix(code, "tool-missing-wsl"):
		if strings.HasSuffix(code, ":unavailable") || strings.Contains(low, "no wsl") || strings.Contains(low, "wedged") {
			r.State, r.Action = StateBlockedWSL, "linux-only tool, no usable WSL distro"
			r.UserAction = "run `shikari setup --only wsl` once (approve distro + pack); every linux tool then installs inside it"
		} else {
			r.State, r.Action, r.AutoFix = StateInstallWSL, "setup installs it inside the WSL distro from missing-tools.json (one approval for the whole list)", true
		}
	case strings.HasPrefix(code, "tool-missing-") && !strings.HasPrefix(code, "tool-missing-wsl"): // hunt-next4: tool-missing-<goos>
		if in.CatalogKnown && !in.SupportsCurrentOS {
			r.State, r.Action, r.AutoFix = StateInstallWSL, "linux-only catalog tool mislabelled windows-missing: route to WSL pack install", true
		} else {
			r.State, r.Action, r.AutoFix = StateInstallWindows, "setup installs/repairs it from missing-tools.json (one approval for the whole list)", true
		}
	case code == "approve-gated":
		if in.ConsentSaved {
			r.State, r.Action, r.AutoFix = StateConsentSaved, "saved one-time consent for this gate+target reused; scope guard still applies per request", true
		} else {
			r.State, r.Action = StateConsentAskOnce, "ask once at setup/target-choice, save per gate+target, reuse on later hunts"
			r.UserAction = "answer the one-time consent prompt for this gate (exploitation gates are never saved)"
		}
	case code == "scope":
		r.State, r.Action, r.AutoFix = StateScope, "scope guard refusal is correct behaviour, not a coverage hole", true
	case strings.HasPrefix(code, "covered-by"):
		r.State, r.Action, r.AutoFix = StateCoveredBy, "covering tool produced this data; duplicate run would add nothing", true
	case strings.Contains(code, "config") || strings.Contains(low, "config/") && strings.Contains(low, "missing"):
		r.State, r.Action, r.AutoFix = StateConfigGenerate, "default config generated at setup/first hunt (labelled generated, never overwrites user config)", true
	case strings.Contains(code, "no-session") || strings.Contains(low, "no session"):
		if in.AlternateExists {
			r.State, r.Action, r.AutoFix = StateAlternate, "anonymous alternate flow runs now; authenticated surface stays a named hole", true
			r.UserAction = "capture test-a/test-b at target choice to unlock the authenticated surface"
		} else {
			r.State, r.Action = StateBlockedSession, "authenticated surface not tested"
			r.UserAction = "capture test-a/test-b at target choice (own accounts only)"
		}
	case strings.Contains(code, "key-missing") || strings.Contains(low, "api key"):
		r.State, r.Action = StateBlockedKey, "key-gated source not queried"
		r.UserAction = "add the named key once with `shikari keys add <identity>` (setup keys step)"
	case strings.Contains(low, "luna"):
		r.State, r.Action, r.AutoFix = StateBlockedLuna, "Luna advisory off; deterministic engine is the core and runs fully", true
		r.UserAction = "revive the Luna relay only if you want advisory notes"
	case strings.Contains(code, "no-surface") || strings.Contains(low, "no-surface") || strings.Contains(low, "no surface"):
		if in.AlternateExists {
			r.State, r.Action, r.AutoFix = StateAlternate, "primary surface absent: seeded alternate flow runs instead of a skip", true
		} else {
			r.State, r.Action, r.AutoFix = StateAlternate, "primary surface absent: inventory/identify alternate records the absence with its denominator", true
		}
	case strings.Contains(code, "budget") || strings.Contains(low, "budget-exhausted"):
		r.State, r.Action = StateBlockedBudget, "deferred by phase budget; named list recorded for second pass"
		r.UserAction = "re-run with the deep flag, or accept the named deferred list in the report"
	case code == "" || code == "blocked:unspecified-reason":
		r.State, r.Action = StateBlockedUnknown, "skip reached the report without a classifiable reason: classifier/call-site bug"
		r.UserAction = "none: SHIKARI must thread the real reason (acceptance gate counts this)"
	default:
		r.State, r.Action = StateBlockedUnknown, "unmapped reason code "+code+": extend the Lane F classifier"
		r.UserAction = "none: SHIKARI must map this reason (acceptance gate counts this)"
	}
	return r
}

// --- one-time consent store ----------------------------------

// SaveableGates are the approve gates a one-time consent may
// cover: detect/payload-class, scope-guarded, own-account
// bounded. Everything else -- every exploitation gate -- is
// per-run approve-gated forever (standing rule).
var SaveableGates = map[string]bool{
	"graphql": true, "race": true, "payloads": true,
	"osint": true, "enum": true, "dns": true,
	"portscan": true, "bruteforce-detect": true,
	"snmp": true, "smtp": true, "zap": true,
}

// NeverSaveable names exploitation gates explicitly so a typo
// in SaveableGates cannot silently widen consent.
var NeverSaveable = map[string]bool{
	"sqlmap-exploit": true, "xsser-exploit": true,
	"commix": true, "crack": true, "bruteforce": true,
	"poison": true, "exploit": true, "file-read": true,
	// NEXT31 H61: share write probe is per-run --approve only,
	// never a saved consent.
	"share-write": true,
	// Auto-approve is per-run only and is NEVER written to
	// the consent store: a saved auto-approve would turn
	// every future run into an auto-approved run.
	"auto-approve": true, "auto_approve": true, "all": true,
}

// ConsentGrant is one saved one-time consent, bound to a
// target + scope hash so a scope change re-asks.
type ConsentGrant struct {
	Gate      string   `json:"gate"`
	Target    string   `json:"target"`
	ScopeHash string   `json:"scope_hash"`
	Hosts     []string `json:"hosts,omitempty"` // granted in-scope hosts (Lane C)
	GrantedAt string   `json:"granted_at"`
	ExpiresAt string   `json:"expires_at"`
}

// ConsentStore persists grants in config/consents.json (0600:
// it records what the operator approved, treat like config).
type ConsentStore struct {
	Path   string
	Grants []ConsentGrant `json:"grants"`
}

// ScopeHash fingerprints the in-scope host list (sorted).
func ScopeHash(hosts []string) string {
	sorted := append([]string{}, hosts...)
	sort.Strings(sorted)
	h := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(h[:8])
}

// LoadConsents reads the store; a missing file is an empty
// store, a corrupt file is an error (never silently reset
// consent history).
func LoadConsents(path string) (*ConsentStore, error) {
	s := &ConsentStore{Path: path}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("consents %s does not parse: %w", path, err)
	}
	s.Path = path
	return s, nil
}

// Grant saves a one-time consent. Exploitation gates are
// refused here, at the store, not just in the UI.
func (s *ConsentStore) Grant(gate, target, scopeHash string, ttl time.Duration, now time.Time) error {
	return s.GrantWithHosts(gate, target, scopeHash, nil, ttl, now)
}

// GrantWithHosts is Grant plus the granted host list, so a
// later session whose scope is a SUBSET of the granted scope
// (session scope.yaml [host] vs home scope [host, *.host])
// still matches, while any host beyond the grant re-asks.
// Lane C run-2: hash-only binding made setup-saved consent
// unfindable from the TUI session dir.
func (s *ConsentStore) GrantWithHosts(gate, target, scopeHash string, hosts []string, ttl time.Duration, now time.Time) error {
	gate = strings.ToLower(strings.TrimSpace(gate))
	if NeverSaveable[gate] || !SaveableGates[gate] {
		return fmt.Errorf("gate %q is never saveable: exploitation approval is per-run", gate)
	}
	if target == "" || scopeHash == "" {
		return fmt.Errorf("consent must bind to a target and scope hash")
	}
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	s.Revoke(gate, target)
	s.Grants = append(s.Grants, ConsentGrant{
		Gate: gate, Target: target, ScopeHash: scopeHash, Hosts: dedupSorted(hosts),
		GrantedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(ttl).UTC().Format(time.RFC3339),
	})
	return s.save()
}

// Has reports a live grant for gate+target+scope. A scope
// change (different hash) or expiry means ask again.
func (s *ConsentStore) Has(gate, target, scopeHash string, now time.Time) bool {
	for _, g := range s.Grants {
		if g.Gate != gate || g.Target != target || g.ScopeHash != scopeHash {
			continue
		}
		exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
		return err == nil && now.Before(exp)
	}
	return false
}

// HasHosts reports a live grant covering every current
// in-scope host: exact hash, or granted hosts a superset of
// current hosts. Legacy grants without hosts need the hash.
func (s *ConsentStore) HasHosts(gate, target string, hosts []string, now time.Time) bool {
	if s.Has(gate, target, ScopeHash(hosts), now) {
		return true
	}
	for _, g := range s.Grants {
		if g.Gate != gate || g.Target != target || len(g.Hosts) == 0 {
			continue
		}
		exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
		if err != nil || !now.Before(exp) {
			continue
		}
		granted := map[string]bool{}
		for _, h := range g.Hosts {
			granted[strings.ToLower(h)] = true
		}
		covered := true
		for _, h := range hosts {
			if !granted[strings.ToLower(h)] {
				covered = false
				break
			}
		}
		if covered && len(hosts) > 0 {
			return true
		}
	}
	return false
}

// Revoke drops grants for gate+target (all scopes).
func (s *ConsentStore) Revoke(gate, target string) {
	kept := s.Grants[:0]
	for _, g := range s.Grants {
		if g.Gate == gate && g.Target == target {
			continue
		}
		kept = append(kept, g)
	}
	s.Grants = kept
}

func (s *ConsentStore) save() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.Path, append(data, '\n'), 0o600)
}

// --- default config generation -------------------------------

// GeneratedConfig records one default file written (or kept).
type GeneratedConfig struct {
	Path      string `json:"path"`
	Created   bool   `json:"created"`
	Generated bool   `json:"generated"` // true: SHIKARI default, labelled in-file
	Note      string `json:"note"`
}

// EnsureDefaultConfigs writes the defaults whose absence
// skipped hunters in the 19 Dec live run, under dir/config/:
//
//   - flows.json (h05): a generic labelled flow model so the
//     trace checker runs; transitions are permissive-order
//     only, candidates stay Low model-gap leads.
//   - spec.yaml (h42): snapshot of inventory paths. Drift on
//     THIS run is zero by construction and says so in-file;
//     the value is next run's drift against this snapshot.
//   - race-targets.candidates.json (h08): state-changing
//     inventory URLs as CANDIDATES. Deliberately not
//     race-targets.json: the user confirms the list once at
//     target choice (one action), SHIKARI never races a URL
//     it picked by itself.
//
// Existing user files are never overwritten. inventoryPaths /
// stateChanging may be empty at setup time; files are still
// created with the generated label and an honest empty note,
// and first-hunt regeneration fills spec/race candidates when
// inventory exists (only while still labelled generated).
func EnsureDefaultConfigs(dir string, inventoryPaths, stateChanging []string) ([]GeneratedConfig, error) {
	cfg := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		return nil, err
	}
	var out []GeneratedConfig

	flows := filepath.Join(cfg, "flows.json")
	if _, err := os.Stat(flows); err == nil {
		out = append(out, GeneratedConfig{flows, false, false, "user config kept"})
	} else {
		def := []map[string]any{{
			"name":        "generated-default-web-flow",
			"states":      []string{"landing", "auth", "account", "checkout", "confirm"},
			"transitions": [][2]string{{"landing", "auth"}, {"landing", "account"}, {"auth", "account"}, {"account", "checkout"}, {"checkout", "confirm"}, {"account", "landing"}, {"auth", "landing"}},
			"match":       map[string]string{"/login": "auth", "/signin": "auth", "/account": "account", "/profile": "account", "/checkout": "checkout", "/cart": "checkout", "/confirm": "confirm", "/success": "confirm", "/": "landing"},
			"_generated":  "SHIKARI Lane F default (19 Dec 2026): replace with your real flow model; candidates from this model are Low model-gap leads only",
		}}
		data, _ := json.MarshalIndent(def, "", "  ")
		if err := os.WriteFile(flows, append(data, '\n'), 0o644); err != nil {
			return out, err
		}
		out = append(out, GeneratedConfig{flows, true, true, "h05 runs against labelled default model"})
	}

	spec := filepath.Join(cfg, "spec.yaml")
	if existing, err := os.ReadFile(spec); err == nil && !strings.Contains(string(existing), "SHIKARI Lane F generated") {
		out = append(out, GeneratedConfig{spec, false, false, "user spec kept"})
	} else {
		paths := dedupSorted(inventoryPaths)
		var b strings.Builder
		b.WriteString("# SHIKARI Lane F generated spec snapshot (19 Dec 2026).\n")
		b.WriteString("# Drift this run is zero by construction; value = next run vs this snapshot.\n")
		b.WriteString("# Replace with your real OpenAPI/spec paths to make h42 a true drift check.\n")
		b.WriteString("paths:\n")
		for _, p := range paths {
			b.WriteString("  " + p + ":\n")
		}
		if err := os.WriteFile(spec, []byte(b.String()), 0o644); err != nil {
			return out, err
		}
		out = append(out, GeneratedConfig{spec, true, true, fmt.Sprintf("h42 snapshot of %d distinct inventory paths", len(paths))})
	}

	race := filepath.Join(cfg, "race-targets.candidates.json")
	if _, err := os.Stat(filepath.Join(cfg, "race-targets.json")); err == nil {
		out = append(out, GeneratedConfig{filepath.Join(cfg, "race-targets.json"), false, false, "user race targets kept"})
	} else {
		urls := dedupSorted(stateChanging)
		data, _ := json.MarshalIndent(urls, "", "  ")
		if err := os.WriteFile(race, append(data, '\n'), 0o644); err != nil {
			return out, err
		}
		out = append(out, GeneratedConfig{race, true, true,
			fmt.Sprintf("%d state-changing candidate(s); confirm once at target choice to promote to race-targets.json (own account, saved race consent)", len(urls))})
	}
	return out, nil
}

func dedupSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// --- coverage holes (Lane G banner data) ---------------------

// CoverageHole is one cannot-run item for the report: named
// state, reason, and the single user action that unlocks it.
type CoverageHole struct {
	Item       string `json:"item"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	UserAction string `json:"user_action"`
}

// HolesFromResolutions keeps only true holes: auto-fix,
// covered-by and scope states are work done or correct
// refusals, not holes. Session/key/manual/hardware/wsl/budget
// and unknown are holes.
func HolesFromResolutions(res []Resolution) []CoverageHole {
	var holes []CoverageHole
	seen := map[string]bool{}
	for _, r := range res {
		switch r.State {
		case StateInstallWindows, StateInstallWSL, StateConfigGenerate,
			StateConsentSaved, StateAlternate, StateCoveredBy, StateScope:
			continue
		}
		if seen[r.Item] {
			continue
		}
		seen[r.Item] = true
		holes = append(holes, CoverageHole{r.Item, r.State, r.Action, r.UserAction})
	}
	sort.Slice(holes, func(i, j int) bool { return holes[i].Item < holes[j].Item })
	return holes
}

// WriteCoverageHoles writes coverage-holes.json (always, even
// empty: absence of the file must never mean "unknown") and
// returns the banner line for report/TUI/console. Empty holes
// = empty banner.
func WriteCoverageHoles(dir string, holes []CoverageHole) (string, error) {
	if holes == nil {
		holes = []CoverageHole{}
	}
	data, err := json.MarshalIndent(holes, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "coverage-holes.json"), append(data, '\n'), 0o644); err != nil {
		return "", err
	}
	if len(holes) == 0 {
		return "", nil
	}
	byState := map[string]int{}
	for _, h := range holes {
		byState[h.State]++
	}
	var parts []string
	for st, n := range byState {
		parts = append(parts, fmt.Sprintf("%s x%d", st, n))
	}
	sort.Strings(parts)
	return fmt.Sprintf("COVERAGE HOLES: %d distinct item(s) did not run (%s) - each has one named user action in coverage-holes.json; nothing was skipped without a reason",
		len(holes), strings.Join(parts, ", ")), nil
}

// AlternateTrigger maps a hunter skip note to the seeded
// alternate trigger vocabulary (tools/hunter_alternates.go).
func AlternateTrigger(note string) string {
	low := strings.ToLower(note)
	switch {
	case strings.Contains(low, "no-surface"), strings.Contains(low, "no surface"),
		strings.Contains(low, "no ") && strings.Contains(low, "in inventory"):
		return "surface-absent"
	case strings.Contains(low, "no session"), strings.Contains(low, "no-session"):
		return "blocked:no-session"
	case strings.Contains(low, "approve"), strings.Contains(low, "approval"):
		return "blocked:no-approve"
	case strings.Contains(low, "degraded"):
		return "degraded-empty"
	case strings.Contains(low, "inconclusive"), strings.Contains(low, "baseline fetch failed"):
		return "inconclusive"
	default:
		return "signal-absent"
	}
}
