// The Brain v2 strategy engine (DESIGN.md §5). Phase A: data +
// loader + engine core. Phase B: wired into the DAG (nuclei +
// ffuf pilots) and the hunt phase (nuclei via runExternalTools);
// the engine is opt-out (--strategy-off) and nil-engine hunts
// behave exactly as before. Tests drive it; the DAG hook is in
// core/orchestrate, the nuclei hook in main.go runExternalTools.
//
// What the engine does: given a tool + invocation context (target,
// target type, run ID, invocation index), it picks ONE concrete
// strategy — one value per profile dimension — and renders the
// exact argv to run. Selection is deterministic, seeded and
// replayable: the same (target, tool, runID, index, history
// snapshot) always yields the same strategy. There is no unseeded
// randomness anywhere: every random draw comes from a rand.Rand
// seeded by sha256(target|tool|runID|index).
//
// How selection works (DESIGN.md §5.3):
//  1. Profile load (unknown tool -> a built-in generic profile:
//     timing + input-source only, 9 configurations).
//  2. Gate filter: variants whose --approve gate is not granted
//     in this run are removed from the candidate pool. The engine
//     never grants a gate — it only filters by what the run was
//     granted (core/gate's job, unchanged).
//  3. Target-type weights (DESIGN.md §4 mapping, Phase A interim:
//     the table lives here; Phase B moves it into Plan v2): the
//     mapping biases the seeded draw (preferred values weigh 3/2,
//     others 1), it does not fix the choice — the seed still
//     explores the space, which is what TestStrategySpacePerTool
//     proves (200 seeds -> >= 50 distinct strategies).
//  4. History consult (DESIGN.md §6): a confirmed strategy is
//     promoted (reused verbatim), a rejected/empty one is demoted
//     (the engine retries with the next seed, up to 5 times).
//     Skipped/error rows never promote or demote anything.
//  5. Seed tie-break + argv build (profile base argv + per-value
//     fragments, placeholders substituted from the context and
//     the selected values' vars overrides).
//  6. Audit: the caller records the returned Strategy with
//     WriteStrategyRecord (audit.go).
//
// What the engine NEVER does (§5.6/§7): bypass a gate, change
// scope, invent a payload, use a destructive flag (they are not
// in the catalog at all), or pick a strategy for a tool it cannot
// see a profile for without saying so (generic profile, logged
// in the Reason).
package strategy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"regexp"
	"strings"
	"time"

	"shikari/core/store"
	"shikari/core/targettype"
	"shikari/tools"
)

// DefaultStrategyBudget is the per-tool-per-hunt strategy budget
// (DESIGN.md §5.3, approved default Q2: 3).
const DefaultStrategyBudget = 3

// MaxStrategyBudget is the per-tool-per-hunt cap (DESIGN.md §5.3:
// max 10 — more than that in one hunt hammers the target).
const MaxStrategyBudget = 10

// DefaultHistoryMaxAge is the feedback aging window (Phase C
// §5.2, Q3: time-based 30 days). Rows older than this are
// ignored by lookup. 0 means no aging (tests only).
const DefaultHistoryMaxAge = 30 * 24 * time.Hour

// MaxDemoteRetries is how many seeded retries Select makes when
// history demotes a candidate before it gives up and returns the
// last candidate with the exhaustion noted in the Reason.
const MaxDemoteRetries = 5

// InvocationContext is one tool invocation the engine must plan.
type InvocationContext struct {
	Tool       string // "nuclei" (catalog name)
	Phase      string // "discover" | "hunt" | "validate"
	Target     string // "hostinger.com"
	TargetType string // "e-commerce" (plan.Class)
	RunID      string // run identifier (part of the seed)
	Index      int    // this tool's invocation index in the run (0,1,2...)
	Findings   int    // findings so far (feedback input, Phase C)
	Candidates int    // candidates so far (feedback input, Phase C)
	// WAFSignal is the WAF classification of the response
	// that triggered this invocation's bypass (Resilience
	// Phase B, core/waf Signal: "waf-block" | "rate-limit" |
	// "challenge" | "ip-reputation" | "not-blocked"). Empty
	// when no WAF signal is involved. The engine reads it
	// as an INPUT (it biases selection toward variants that
	// worked against this signal); it never changes a gate.
	WAFSignal string
	// BypassAttempts is how many WAF-bypass attempts the run
	// has spent so far (Resilience Phase B). The engine reads
	// it as an INPUT (near the 50/hunt budget, prefer the
	// cheapest variant); it never raises the budget.
	BypassAttempts int
	// Budget is the engine's per-tool-per-hunt budget for this
	// invocation (set by the caller from eng.Budget; 0 when
	// unknown). It feeds the audit trail's budget field (§6.3)
	// — it is not a second budget gate (SelectWithinBudget
	// already enforces the budget from ctx.Index).
	Budget int
}

// Strategy is one concrete strategy for one invocation: the full
// variant spec (Variants), the runnable rendering (Argv), the
// pacing, and the audit fields (Seed, Reason, HistoryUsed).
// Picks is the dimension->value map the runner reads to translate
// a strategy into tool flags (e.g. nuclei severity, ffuf
// wordlist); it is derived from Variants in profile order, so a
// runner that only needs one dimension does not have to know the
// profile layout.
// Fragments (Phase C C2) is the rendered argv contribution of the
// profile's dimensions only — base_argv excluded — in dimension
// order, placeholders substituted. A hooked runner appends
// Fragments to its own base argv via ApplyFragments
// (fragments.go); a profile whose dimensions define no argv
// fragments has Fragments == nil and the runner's argv is
// unchanged by the strategy (selection + audit still happen).
type Strategy struct {
	Tool      string            `json:"tool"`
	Variants  []string          `json:"variants"` // one value per dimension, profile order
	Picks     map[string]string `json:"picks,omitempty"`
	Argv      []string          `json:"argv"` // exact argv to run
	Fragments []string          `json:"fragments,omitempty"`

	// ExecutedArgv is the argv the runner actually executed for
	// this selection (absolute, resolved paths), recorded by the
	// runner. Argv above is the engine's schematic rendering
	// (profile fragments such as "-t misconfiguration/" and
	// "-l archive-urls.txt" are relative placeholders the runner
	// replaces with real paths); ExecutedArgv is what ran, and is
	// what the audit row carries as proof. Empty for baseline
	// runs (no strategy) and for selections that never ran.
	ExecutedArgv []string          `json:"executed_argv,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Pacing       string            `json:"pacing"` // S60-S65 (S60 = full-rate default)
	Seed         string            `json:"seed"`
	Reason       string            `json:"reason"`
	HistoryUsed  bool              `json:"history_used"`
	// Audit-only feedback fields (Phase C §6.3). They are NOT
	// part of Key() (the key is StrategyHash(Variants),
	// unchanged) and are not selection inputs — the audit
	// trail reads them off the returned Strategy.
	HistorySource  string   `json:"history_source,omitempty"`   // "exact" | "same-type" | "cross-type" | "none"
	HistoryAgeDays float64  `json:"history_age_days,omitempty"` // age of the history row used, days, 1 decimal; -1 = no history
	HistoryAgedOut bool     `json:"history_aged_out,omitempty"` // true when the tool has rows but all are older than the window
	Demoted        []string `json:"demoted,omitempty"`          // strategy keys demoted during this Select, in order
	// PointKey (Resilience Phase C §3.2) is the injectable
	// point a WAF bypass was tried on (WAF records only —
	// the engine leaves it empty). Audit-only, like the
	// fields above: NOT part of Key().
	PointKey string `json:"point_key,omitempty"`
}

// Key is the stable identity of a strategy: the hash of its
// variant set (store.StrategyHash). The same variant set always
// has the same key, whatever order the variants were picked in.
func (s Strategy) Key() string {
	return store.StrategyHash(s.Variants)
}

// History is the strategy-history lookup the engine consults.
// *store.Store implements it (core/store/strategy_history.go);
// tests use a fake. The engine never writes history itself —
// recording an outcome is the caller's job (Phase B/C).
// LookupStrategy / LookupConfirmedTool are the un-aged wrappers
// (maxAge = 0, no aging — the Phase A tests keep passing
// unchanged); the engine calls the Aged variants with
// e.HistoryMaxAge (Phase C §5.1/§5.2). HistoryAgedOut reports
// the audit's history_aged_out signal (§6.3).
type History interface {
	LookupStrategy(tool, targetType, strategyHash string) (store.StrategyRecord, bool, error)
	LookupStrategyAged(tool, targetType, strategyHash string, maxAge time.Duration) (store.StrategyRecord, bool, error)
	LookupConfirmedTool(tool string) (store.StrategyRecord, bool, error)
	LookupConfirmedToolAged(tool string, maxAge time.Duration) (store.StrategyRecord, bool, error)
	HistoryAgedOut(tool string, maxAge time.Duration) (float64, bool, error)
}

// Engine selects strategies. Profiles is required; History may be
// nil (no history consulted); Approvals maps granted --approve
// values (nil = none granted); Seed overrides the run seed
// (--strategy-seed); Budget is validated by NewEngine. Plan is
// optional: when set (Phase B, targettype Plan v2), the engine
// derives its weights from Plan.Strategies for the plan's class
// instead of the hardcoded weightsFor table — the plan is the
// machine-readable §4 mapping, so it wins when present. When
// Plan is nil the hardcoded table is used (Phase A behaviour).
type Engine struct {
	Profiles  *tools.StrategyProfiles
	History   History
	Approvals map[string]bool
	Seed      string
	Budget    int
	Plan      *targettype.Plan
	// HistoryMaxAge is the feedback aging window (Phase C
	// §5.2, default DefaultHistoryMaxAge = 30d; 0 = no aging,
	// for tests). Set by --strategy-history-age
	// (buildStrategyEngine); NewEngine defaults it.
	HistoryMaxAge time.Duration
}

// NewEngine builds an Engine. budget <= 0 means the default (3);
// budget > MaxStrategyBudget is an error (the cap is a safety
// bound, not a suggestion).
func NewEngine(profiles *tools.StrategyProfiles, history History, approvals map[string]bool, seed string, budget int) (*Engine, error) {
	if profiles == nil {
		return nil, fmt.Errorf("strategy: engine needs profiles")
	}
	if budget < 0 {
		return nil, fmt.Errorf("strategy: budget %d is negative", budget)
	}
	if budget == 0 {
		budget = DefaultStrategyBudget
	}
	if budget > MaxStrategyBudget {
		return nil, fmt.Errorf("strategy: budget %d exceeds max %d", budget, MaxStrategyBudget)
	}
	return &Engine{Profiles: profiles, History: history, Approvals: approvals, Seed: seed, Budget: budget, HistoryMaxAge: DefaultHistoryMaxAge}, nil
}

// Close releases the engine's history store, if it holds a
// closable one (a *store.Store opened by buildStrategyEngine).
// A nil History or a non-closable History (a test fake) is a
// no-op; Close is idempotent. After Close the engine consults
// no history.
// Only close an engine whose history you own: an engine built
// on a shared store (flow/auto pass one in) must NOT be closed
// while the caller still uses that store.
// (Brain v2 Phase B fixround: the engine owned a closable store
// with no release path, so every test that built an engine
// leaked the shikari.db handle and failed TempDir cleanup on
// Windows, where an open file cannot be deleted.)
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	if c, ok := e.History.(io.Closer); ok {
		e.History = nil
		return c.Close()
	}
	e.History = nil
	return nil
}

// Store returns the engine's history store when History is a
// *store.Store (the store buildStrategyEngine opened), else nil.
// Callers pass it to recordStrategyOutcome so a long hunt shares
// one store handle (closed once by Engine.Close()) instead of
// opening + closing one per recorded outcome (DESIGN.md §5.5).
func (e *Engine) Store() *store.Store {
	if e == nil {
		return nil
	}
	if st, ok := e.History.(*store.Store); ok {
		return st
	}
	return nil
}

// deriveSeed is the per-invocation seed (DESIGN.md §5.3 step 5):
// sha256(target|tool|runID|index)[:16], with an optional
// "|retry-N" suffix for demotion retries. Same inputs -> same
// seed -> same strategy (replayable).
func deriveSeed(target, tool, runID string, index, attempt int) string {
	material := target + "|" + tool + "|" + runID + "|" + fmt.Sprint(index)
	if attempt > 0 {
		material += "|retry-" + fmt.Sprint(attempt)
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])[:16]
}

// seedInt turns a 16-hex-char seed into a deterministic rand seed.
func seedInt(seed string) int64 {
	b, err := hex.DecodeString(seed)
	if err != nil || len(b) < 8 {
		return 0
	}
	var n int64
	for i := 0; i < 8; i++ {
		n = n<<8 | int64(b[i])
	}
	return n
}

// typeWeights is the (tool, target-type) preference table
// (DESIGN.md §4). dims maps a dimension name to its preferred
// values in order; tiers lists preferred group tiers in order
// (grouped profiles only). A preference for a value the profile
// does not offer is skipped, never invented.
type typeWeights struct {
	dims  map[string][]string
	tiers []string
}

// weightsByToolType is the Phase A interim mapping. Phase B moves
// it into targettype Plan v2 (Strategies field); until then the
// engine carries the DESIGN.md §4 table verbatim.
var weightsByToolType = map[string]map[string]typeWeights{
	"nuclei": {
		"e-commerce":   {dims: map[string][]string{"template-set": {"S96", "S97"}, "severity": {"sev-critical", "sev-high"}, "input-source": {"S66"}}},
		"saas-app":     {dims: map[string][]string{"template-set": {"S98", "S95"}, "input-source": {"S72"}, "timing": {"S61"}}},
		"api-only":     {dims: map[string][]string{"template-set": {"S98", "S95"}, "severity": {"sev-critical", "sev-high", "sev-medium"}, "timing": {"S61"}}},
		"content-blog": {dims: map[string][]string{"template-set": {"S96"}, "severity": {"sev-critical", "sev-high"}, "timing": {"S60"}}},
	},
	"sqlmap": {
		"e-commerce":   {dims: map[string][]string{"technique": {"S116"}, "method": {"S53"}, "encoding": {"S02"}}},
		"saas-app":     {dims: map[string][]string{"technique": {"S114"}, "method": {"S54"}, "encoding": {"S03"}}},
		"api-only":     {dims: map[string][]string{"technique": {"S114", "S115"}, "encoding": {"S06"}, "level": {"S120"}}},
		"content-blog": {dims: map[string][]string{"technique": {"S115"}, "method": {"S53"}, "level": {"S119"}}},
	},
	"ffuf": {
		"e-commerce":   {dims: map[string][]string{"wordlist": {"S93"}, "extensions": {"S145"}, "recursion": {"S143"}}},
		"saas-app":     {dims: map[string][]string{"wordlist": {"S93"}, "status-match": {"status-200-301-302"}, "filter": {"S148"}}},
		"api-only":     {dims: map[string][]string{"wordlist": {"S92"}, "method": {"S54"}, "status-match": {"status-200"}}},
		"content-blog": {dims: map[string][]string{"extensions": {"S145"}, "recursion": {"S143"}, "wordlist": {"S93"}}},
	},
	"john": {
		"auth-gated": {dims: map[string][]string{"attack-mode": {"S125"}, "wordlist": {"wordlist-rockyou"}, "rules": {"rules-on"}}},
		"saas-app":   {dims: map[string][]string{"attack-mode": {"S126", "S125"}}},
	},
	"msfconsole": {
		"e-commerce": {tiers: []string{"S132"}},
		"auth-gated": {tiers: []string{"S133"}},
	},
}

func weightsFor(tool, targetType string) typeWeights {
	if byType, ok := weightsByToolType[tool]; ok {
		if w, ok := byType[targetType]; ok {
			return w
		}
	}
	return typeWeights{}
}

// weightsForTool is the Phase B weights entry point: when the
// engine has a Plan (targettype Plan v2) and it applies to this
// invocation's target type, the plan's Strategies are the
// weights (the §4 mapping, machine-readable); otherwise the
// hardcoded weightsFor table (Phase A behaviour). A plan whose
// class disagrees with the invocation's target type does not
// apply — the caller aligned them, so a mismatch means the plan
// is stale for this invocation.
// Phase C §5.4 adds ONE weights rule on top: when WAFSignal is
// "waf-block" or "rate-limit", the SQLi/XSS-adjacent families
// prefer encoding variants S03/S06/S09 and timing S61/S64. It
// is a weights preference, not a hard rule — pickWeighted only
// ever draws values the profile offers, so a preference for a
// value the profile does not offer is ignored. When WAFSignal
// is "challenge" no WAF preference is applied at all (Select
// notes "no bypass attempted" in the Reason instead).
func (e *Engine) weightsForTool(tool string, ctx InvocationContext) typeWeights {
	var w typeWeights
	if e.Plan != nil {
		if pw, ok := weightsFromPlan(e.Plan, e.Profiles, tool, ctx.TargetType); ok {
			w = pw
		} else {
			w = weightsFor(tool, ctx.TargetType)
		}
	} else {
		w = weightsFor(tool, ctx.TargetType)
	}
	if ctx.WAFSignal != "waf-block" && ctx.WAFSignal != "rate-limit" {
		return w
	}
	if !isWAFAdjacent(tool) {
		return w
	}
	if w.dims == nil {
		w.dims = map[string][]string{}
	}
	w.dims["encoding"] = mergePreferred([]string{"S03", "S06", "S09"}, w.dims["encoding"])
	w.dims["timing"] = mergePreferred([]string{"S61", "S64"}, w.dims["timing"])
	return w
}

// isWAFAdjacent reports whether the tool is in a SQLi/XSS-adjacent
// family (§5.4): the WAF weights rule applies to these tools only.
func isWAFAdjacent(tool string) bool {
	switch tool {
	case "dalfox", "xsser", "airixss", "gxss", "sqlmap":
		return true
	}
	return false
}

// mergePreferred prepends preferred values (in order) before
// existing ones, deduplicated — the WAF preference outranks the
// target-type preference, and pickWeighted weighs the first
// value 3, the second 2, the rest 1.
func mergePreferred(preferred, existing []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range append(append([]string{}, preferred...), existing...) {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// weightsFromPlan turns one Plan.Strategies entry into weights:
// for each dimension the profile offers, the first listed variant
// of that dimension gets weight 3, the second weight 2 (the same
// 3/2/1 rule pickWeighted uses). A variant the profile does not
// offer is skipped (never invented). ok is false when the plan
// has no entry for the tool, or when the plan's class does not
// match the invocation's target type — a plan only ever applies
// to its own class, so an invocation that runs before
// classification (ffufFallback, target type "unknown") is never
// biased by a plan for another class. A plan whose class IS
// "unknown" still applies (generic mapping, §4.5 rule 2).
func weightsFromPlan(plan *targettype.Plan, profiles *tools.StrategyProfiles, tool, targetType string) (typeWeights, bool) {
	if plan == nil || plan.Class != targetType {
		return typeWeights{}, false
	}
	var ts *targettype.ToolStrategy
	for i := range plan.Strategies {
		if plan.Strategies[i].Tool == tool {
			ts = &plan.Strategies[i]
			break
		}
	}
	if ts == nil {
		return typeWeights{}, false
	}
	prof, ok := profiles.ProfileFor(tool)
	if !ok {
		return typeWeights{}, false
	}
	dims := map[string][]string{}
	for _, v := range ts.Variants {
		name := dimensionOf(&prof, v)
		if name == "" {
			continue
		}
		dims[name] = append(dims[name], v)
	}
	return typeWeights{dims: dims}, true
}

// dimensionOf returns the dimension a variant value belongs to
// in a profile (flat dimensions first, then grouped dimensions),
// or "" when the value is not offered.
func dimensionOf(prof *tools.StrategyProfile, value string) string {
	for _, d := range prof.Dimensions {
		for _, v := range d.Values {
			if v == value {
				return d.Name
			}
		}
	}
	for _, g := range prof.Groups {
		for _, d := range g.Dimensions {
			for _, v := range d.Values {
				if v == value {
					return d.Name
				}
			}
		}
	}
	return ""
}

// NewRunID returns a per-run identifier for seeding (the
// YYYYMMDD-HHMMSS session format, UTC). The same runID + target
// + tool + index always seeds the same strategy; a new run gets
// a new runID, so strategies explore across runs. Tests set
// RunID explicitly for determinism.
func NewRunID() string {
	return time.Now().UTC().Format("20060102-150405")
}

// pickWeighted draws one value from values with a seeded rand:
// the first preferred value weighs 3, the second 2, every other
// value 1. Preferred values not in values are ignored. The draw
// is deterministic for a given rnd.
func pickWeighted(values, preferred []string, rnd *rand.Rand) string {
	weight := make(map[string]int, len(values))
	for _, v := range values {
		weight[v] = 1
	}
	for i, v := range preferred {
		if i == 0 {
			weight[v] = 3
		} else if i == 1 {
			weight[v] = 2
		}
	}
	total := 0
	for _, v := range values {
		total += weight[v]
	}
	roll := rnd.Intn(total)
	for _, v := range values {
		roll -= weight[v]
		if roll < 0 {
			return v
		}
	}
	return values[len(values)-1]
}

// allowedValues returns a dimension's values whose gates are
// granted in this run (ungated values always pass).
func (e *Engine) allowedValues(prof *tools.StrategyProfile, dim tools.ProfileDimension) []string {
	out := []string{}
	for _, v := range dim.Values {
		if gate, gated := prof.GateFor(v); gated && !e.Approvals[gate] {
			continue
		}
		out = append(out, v)
	}
	return out
}

// genericProfile is the fallback for a tool with no profile
// (DESIGN.md §5.3 step 1): only timing + input-source vary (9
// configurations). It is built in, not in the JSON — a typo'd
// tool name still gets a strategy, and the Reason says so.
func genericProfile(tool string) tools.StrategyProfile {
	return tools.StrategyProfile{
		Name:     tool,
		Binary:   tool,
		Category: "generic",
		Class:    "generic",
		Source:   "generic",
		BaseArgv: []string{tool},
		Dimensions: []tools.ProfileDimension{
			{Name: "timing", Values: []string{"S60", "S61", "S62"}},
			{Name: "input-source", Values: []string{"S66", "S67", "S77"}},
		},
		Space: 9,
	}
}

// targetURL renders ctx.Target as a URL for placeholder
// substitution: a target that already has a scheme is used
// as-is, a bare host gets https://.
func targetURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	return "https://" + target
}

// buildArgv renders the runnable argv: base argv + each selected
// dimension value's fragment in dimension order, then placeholder
// substitution from base vars + the selected values' vars
// overrides (later dimensions win on collision). A placeholder
// with no value is an error — an invocation is never built with
// a placeholder left in it.
// buildArgv renders a strategy's argv: base_argv + one fragment
// list per dimension (in dimension order), placeholders
// substituted from baseVars + per-value vars. It also returns
// the rendered fragments alone (frags) so a hooked runner can
// append just the strategy's contribution to its own base argv
// (ApplyFragments, fragments.go) without re-rendering base_argv.
// A dimension value with no argv entry contributes nothing.
func buildArgv(base []string, dims []tools.ProfileDimension, picks map[string]string, baseVars map[string]string) (argv []string, frags []string, err error) {
	vars := map[string]string{}
	for k, v := range baseVars {
		vars[k] = v
	}
	argv = append([]string{}, base...)
	for _, d := range dims {
		v := picks[d.Name]
		argv = append(argv, d.Argv[v]...)
		for k, val := range d.Vars[v] {
			vars[k] = val
		}
	}
	for i, tok := range argv {
		if !strings.Contains(tok, "{") {
			continue
		}
		// Malformed placeholders in the ORIGINAL token are an
		// error. Substitution is a single pass over the original
		// token: substituted VALUES are inserted verbatim and
		// never rescanned (a value like {"q":1} contains braces
		// of its own — rescanning it would mistake "q" for a
		// placeholder).
		rest := placeholderRe.ReplaceAllString(tok, "")
		if strings.ContainsAny(rest, "{}") {
			return nil, nil, fmt.Errorf("strategy: argv token %q has a malformed placeholder", tok)
		}
		var subErr error
		resolved := placeholderRe.ReplaceAllStringFunc(tok, func(ph string) string {
			val, ok := vars[ph]
			if !ok {
				subErr = fmt.Errorf("strategy: argv token %q needs placeholder %s", tok, ph)
				return ph
			}
			return val
		})
		if subErr != nil {
			return nil, nil, subErr
		}
		argv[i] = resolved
	}
	// Fragments are the argv tokens past base_argv, after
	// substitution (a fragment token may itself carry a
	// placeholder, e.g. sqlmap --data {post_data}).
	frags = append([]string{}, argv[len(base):]...)
	return argv, frags, nil
}

var placeholderRe = regexp.MustCompile(`\{[a-z_]+\}`)

// pacingFor returns the pacing of a strategy: the selected value
// of the "timing" dimension when it is an S60-S65 ID, else the
// scope default S60 (full-rate-5s).
func pacingFor(dims []tools.ProfileDimension, picks map[string]string) string {
	for _, d := range dims {
		if d.Name != "timing" {
			continue
		}
		switch picks[d.Name] {
		case "S60", "S61", "S62", "S63", "S64", "S65":
			return picks[d.Name]
		}
	}
	return "S60"
}

// buildCandidate builds the seeded candidate strategy for an
// attempt (attempt 0 = the first try, >0 = demotion retries).
// It returns the strategy and a flag saying whether the tool
// used the generic fallback profile.
func (e *Engine) buildCandidate(tool string, ctx InvocationContext, attempt int) (Strategy, bool, error) {
	prof, ok := e.Profiles.ProfileFor(tool)
	generic := false
	if !ok {
		prof = genericProfile(tool)
		generic = true
	}
	runID := ctx.RunID
	if e.Seed != "" {
		runID = e.Seed
	}
	seed := deriveSeed(ctx.Target, tool, runID, ctx.Index, attempt)
	rnd := rand.New(rand.NewSource(seedInt(seed)))
	w := e.weightsForTool(tool, ctx)
	baseVars := map[string]string{
		"{target}":      ctx.Target,
		"{url}":         targetURL(ctx.Target),
		"{base_url}":    targetURL(ctx.Target),
		"{output_file}": tool + "-out.jsonl",
		"{post_data}":   `{"q":1}`,
	}
	var variants []string
	var argv []string
	var frags []string
	var dims []tools.ProfileDimension
	var err error
	if len(prof.Groups) > 0 {
		variants, argv, frags, dims, err = e.buildGrouped(&prof, ctx, w, rnd, baseVars)
	} else {
		variants, argv, frags, dims, err = e.buildFlat(&prof, ctx, w, rnd, baseVars)
	}
	if err != nil {
		return Strategy{}, generic, err
	}
	reason := "target-type " + ctx.TargetType + " weights applied; seed tie-break " + seed
	if generic {
		reason = "no profile for " + tool + " — generic profile (timing + input-source only); " + reason
	}
	picks := picksOf(dims, variants, len(prof.Groups) > 0)
	return Strategy{
		Tool:      tool,
		Variants:  variants,
		Picks:     picks,
		Argv:      argv,
		Fragments: frags,
		Pacing:    pacingFor(dims, picks),
		Seed:      seed,
		Reason:    reason,
	}, generic, nil
}

// picksOf rebuilds the dimension->value map from a built variant
// list (flat: one value per dimension in order; grouped: tier
// first, then one value per group dimension in order).
func picksOf(dims []tools.ProfileDimension, variants []string, grouped bool) map[string]string {
	picks := map[string]string{}
	vals := variants
	if grouped {
		vals = variants[1:]
	}
	for i, d := range dims {
		if i < len(vals) {
			picks[d.Name] = vals[i]
		}
	}
	return picks
}

// buildFlat builds a candidate for a profile without groups.
func (e *Engine) buildFlat(prof *tools.StrategyProfile, ctx InvocationContext, w typeWeights, rnd *rand.Rand, baseVars map[string]string) ([]string, []string, []string, []tools.ProfileDimension, error) {
	picks := map[string]string{}
	variants := []string{}
	for _, d := range prof.Dimensions {
		allowed := e.allowedValues(prof, d)
		if len(allowed) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("strategy: no selectable strategy for %s: dimension %q has no gate-allowed values (grant the gate or skip the tool)", prof.Name, d.Name)
		}
		v := pickWeighted(allowed, w.dims[d.Name], rnd)
		picks[d.Name] = v
		variants = append(variants, v)
	}
	argv, frags, err := buildArgv(prof.BaseArgv, prof.Dimensions, picks, baseVars)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return variants, argv, frags, prof.Dimensions, nil
}

// buildGrouped builds a candidate for a grouped profile: pick an
// eligible group first (tier preference weights the draw), then
// one value per group dimension. The tier variant leads the
// variant list so history and audit can see which tier ran.
func (e *Engine) buildGrouped(prof *tools.StrategyProfile, ctx InvocationContext, w typeWeights, rnd *rand.Rand, baseVars map[string]string) ([]string, []string, []string, []tools.ProfileDimension, error) {
	groups := []tools.ProfileGroup{}
	tiers := []string{}
	for _, g := range prof.Groups {
		if gate, gated := prof.GateFor(g.Tier); gated && !e.Approvals[gate] {
			continue
		}
		eligibleGroup := true
		for _, d := range g.Dimensions {
			if len(e.allowedValues(prof, d)) == 0 {
				eligibleGroup = false
				break
			}
		}
		if !eligibleGroup {
			continue
		}
		groups = append(groups, g)
		tiers = append(tiers, g.Tier)
	}
	if len(groups) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("strategy: no selectable strategy for %s: no tier is eligible (grant msf-auth/msf-exploit or skip the tool)", prof.Name)
	}
	tier := pickWeighted(tiers, w.tiers, rnd)
	var group tools.ProfileGroup
	for _, g := range groups {
		if g.Tier == tier {
			group = g
			break
		}
	}
	picks := map[string]string{}
	variants := []string{tier}
	for _, d := range group.Dimensions {
		allowed := e.allowedValues(prof, d)
		v := pickWeighted(allowed, w.dims[d.Name], rnd)
		picks[d.Name] = v
		variants = append(variants, v)
	}
	argv, frags, err := buildArgv(prof.BaseArgv, group.Dimensions, picks, baseVars)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return variants, argv, frags, group.Dimensions, nil
}

// strategyFromVariants rebuilds a Strategy from a recorded
// variant set (history promotion). It validates the variants
// against the current profile: one value per dimension (tier
// first for grouped profiles), every gate granted. ok=false means
// the recorded strategy no longer applies (profile changed or
// gate revoked) and the caller falls back to the candidate.
func (e *Engine) strategyFromVariants(tool string, ctx InvocationContext, seed string, variants []string) (Strategy, bool) {
	prof, ok := e.Profiles.ProfileFor(tool)
	if !ok || len(variants) == 0 {
		return Strategy{}, false
	}
	baseVars := map[string]string{
		"{target}":      ctx.Target,
		"{url}":         targetURL(ctx.Target),
		"{base_url}":    targetURL(ctx.Target),
		"{output_file}": tool + "-out.jsonl",
		"{post_data}":   `{"q":1}`,
	}
	if len(prof.Groups) > 0 {
		group, ok := prof.GroupForTier(variants[0])
		if !ok || len(variants) != len(group.Dimensions)+1 {
			return Strategy{}, false
		}
		if gate, gated := prof.GateFor(group.Tier); gated && !e.Approvals[gate] {
			return Strategy{}, false
		}
		picks := picksOf(group.Dimensions, variants, true)
		for _, d := range group.Dimensions {
			v, ok := picks[d.Name]
			if !ok || !contains(d.Values, v) {
				return Strategy{}, false
			}
			if gate, gated := prof.GateFor(v); gated && !e.Approvals[gate] {
				return Strategy{}, false
			}
		}
		argv, frags, err := buildArgv(prof.BaseArgv, group.Dimensions, picks, baseVars)
		if err != nil {
			return Strategy{}, false
		}
		return Strategy{Tool: tool, Variants: append([]string{}, variants...), Picks: picks, Argv: argv,
			Fragments: frags, Pacing: pacingFor(group.Dimensions, picks), Seed: seed}, true
	}
	if len(variants) != len(prof.Dimensions) {
		return Strategy{}, false
	}
	picks := picksOf(prof.Dimensions, variants, false)
	for _, d := range prof.Dimensions {
		v, ok := picks[d.Name]
		if !ok || !contains(d.Values, v) {
			return Strategy{}, false
		}
		if gate, gated := prof.GateFor(v); gated && !e.Approvals[gate] {
			return Strategy{}, false
		}
	}
	argv, frags, err := buildArgv(prof.BaseArgv, prof.Dimensions, picks, baseVars)
	if err != nil {
		return Strategy{}, false
	}
	return Strategy{Tool: tool, Variants: append([]string{}, variants...), Picks: picks, Argv: argv,
		Fragments: frags, Pacing: pacingFor(prof.Dimensions, picks), Seed: seed}, true
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// historySourceFor classifies a lookup record against the
// candidate it was looked up for: "exact" (same strategy hash
// and target type), "same-type" (same target type, different
// strategy), "cross-type" (different target type).
func historySourceFor(rec store.StrategyRecord, ctx InvocationContext, key string) string {
	if rec.TargetType != ctx.TargetType {
		return "cross-type"
	}
	if rec.Strategy == key {
		return "exact"
	}
	return "same-type"
}

// ageDaysOf returns the age of a history row in days, 1 decimal
// (the audit's history_age_days precision, §6.3). An empty or
// unparsable RecordedAt (a test fake, never a real store row —
// RecordStrategy always stamps one) is 0 (fresh).
func ageDaysOf(recordedAt string) float64 {
	if recordedAt == "" {
		return 0
	}
	at, err := time.Parse(time.RFC3339, recordedAt)
	if err != nil {
		return 0
	}
	days := time.Since(at).Hours() / 24
	return float64(int(days*10+0.5)) / 10
}

// Select picks the strategy for one invocation (DESIGN.md §5.3,
// Phase C §5.1/§5.2): seeded candidate first, then history —
// the MOST RECENT row for the exact (tool, target-type,
// strategy) within the aging window promotes (confirmed) or
// demotes (rejected/empty, seeded retry up to MaxDemoteRetries);
// a same-type confirmed row promotes; a cross-type confirmed row
// is the tie-break only. Rows older than e.HistoryMaxAge are
// ignored (0 = no aging). With no history at all for the
// (tool, type), a cross-type confirmed strategy is used as a
// tie-break only. The returned Strategy carries the §6.3 audit
// fields (HistorySource, HistoryAgeDays, HistoryAgedOut,
// Demoted); its Reason notes every demotion, promotion, and
// aging decision in plain text.
func (e *Engine) Select(tool string, ctx InvocationContext) (Strategy, error) {
	if ctx.Tool == "" {
		ctx.Tool = tool
	}
	if ctx.Phase == "" {
		ctx.Phase = "hunt"
	}
	cand, _, err := e.buildCandidate(tool, ctx, 0)
	if err != nil {
		return Strategy{}, err
	}
	// Phase C §5.4: a JS challenge / CAPTCHA means NO bypass
	// variant is selected (0 retries) — the tool runs without a
	// WAF-biased strategy, and the audit notes it. The note is
	// appended here so it propagates into promoted strategies'
	// Reasons too (they are built from cand.Reason).
	if ctx.WAFSignal == "challenge" {
		cand.Reason += "; waf_signal: challenge, no bypass attempted"
	}
	cand.HistorySource = "none"
	cand.HistoryAgeDays = -1
	if e.History == nil {
		return cand, nil
	}
	rec, found, err := e.History.LookupStrategyAged(tool, ctx.TargetType, cand.Key(), e.HistoryMaxAge)
	if err != nil {
		return Strategy{}, fmt.Errorf("strategy: history lookup: %w", err)
	}
	if !found {
		// No same-type history: cross-type confirmed, tie-break only.
		if cross, ok, err := e.History.LookupConfirmedToolAged(tool, e.HistoryMaxAge); err != nil {
			return Strategy{}, fmt.Errorf("strategy: cross-type history lookup: %w", err)
		} else if ok {
			if promoted, valid := e.strategyFromVariants(tool, ctx, cand.Seed, cross.Variants); valid {
				promoted.Reason = "history: cross-type confirmed strategy reused (same-type history empty); " + cand.Reason
				promoted.HistoryUsed = true
				promoted.HistorySource = "cross-type"
				promoted.HistoryAgeDays = ageDaysOf(cross.RecordedAt)
				return promoted, nil
			}
		}
		// Nothing usable: fresh candidate. When the tool HAS
		// rows but all are older than the window, say so in
		// the Reason (the §5.2 aging decision, audit §6.3).
		if e.HistoryMaxAge > 0 {
			if oldest, agedOut, err := e.History.HistoryAgedOut(tool, e.HistoryMaxAge); err == nil && agedOut {
				cand.HistoryAgedOut = true
				cand.Reason += fmt.Sprintf("; history aged out (%.1fd > %.0fd), fresh candidate", oldest, e.HistoryMaxAge.Hours()/24)
			}
		}
		return cand, nil
	}
	source := historySourceFor(rec, ctx, cand.Key())
	// Lane A: productive (discovery surface produced) promotes
	// exactly like confirmed. Degraded/error/skipped rows never
	// reach here -- the store lookup excludes them (neutral).
	if rec.Outcome == store.StrategyConfirmed || rec.Outcome == store.StrategyProductive {
		if promoted, valid := e.strategyFromVariants(tool, ctx, cand.Seed, rec.Variants); valid {
			promoted.Reason = "history: " + rec.Outcome + " strategy reused; " + cand.Reason
			promoted.HistoryUsed = true
			promoted.HistorySource = source
			promoted.HistoryAgeDays = ageDaysOf(rec.RecordedAt)
			return promoted, nil
		}
		return cand, nil
	}
	if rec.Outcome == store.StrategyRejected || rec.Outcome == store.StrategyEmpty {
		// Demote: retry with the next seed, up to MaxDemoteRetries.
		demoted := []string{cand.Key()}
		ageDays := ageDaysOf(rec.RecordedAt)
		for attempt := 1; attempt <= MaxDemoteRetries; attempt++ {
			next, _, err := e.buildCandidate(tool, ctx, attempt)
			if err != nil {
				return Strategy{}, err
			}
			next.HistorySource = source
			next.HistoryAgeDays = ageDays
			next.Demoted = append([]string{}, demoted...)
			rec2, found2, err := e.History.LookupStrategyAged(tool, ctx.TargetType, next.Key(), e.HistoryMaxAge)
			if err != nil {
				return Strategy{}, fmt.Errorf("strategy: history lookup: %w", err)
			}
			if !found2 {
				next.Reason += "; history: previous candidate demoted (rejected/empty), retry " + fmt.Sprint(attempt)
				return next, nil
			}
			if rec2.Outcome == store.StrategyConfirmed || rec2.Outcome == store.StrategyProductive {
				if promoted, valid := e.strategyFromVariants(tool, ctx, next.Seed, rec2.Variants); valid {
					promoted.Reason = "history: " + rec2.Outcome + " strategy reused after demotion; " + next.Reason
					promoted.HistoryUsed = true
					promoted.HistorySource = historySourceFor(rec2, ctx, next.Key())
					promoted.HistoryAgeDays = ageDaysOf(rec2.RecordedAt)
					promoted.Demoted = append([]string{}, demoted...)
					return promoted, nil
				}
				return next, nil
			}
			// Still rejected/empty: keep retrying.
			demoted = append(demoted, next.Key())
		}
		cand.HistorySource = source
		cand.HistoryAgeDays = ageDays
		cand.Demoted = demoted
		cand.Reason += "; history: all demotion retries exhausted, kept last candidate"
		return cand, nil
	}
	// LookupStrategyAged never returns skipped/error rows; any other
	// outcome is treated as no usable history.
	return cand, nil
}

// SelectWithinBudget is the Phase B caller-side budget gate
// (DESIGN.md §5.5, Q2: budget default 3 per tool per hunt, max
// 10). When the caller's per-tool invocation count (ctx.Index)
// has reached the engine's Budget, it returns (nil, nil) — the
// caller then uses the fixed argv (old behaviour), never a
// fourth strategy. Otherwise it returns Select's strategy.
// Index is 0-based: with budget 3, Index 0, 1, 2 get strategies
// and Index 3+ get nil. A nil engine is never called (the caller
// checks e != nil first); a budget <= 0 here means the default
// was not applied by NewEngine and is treated as the default.
func (e *Engine) SelectWithinBudget(tool string, ctx InvocationContext) (*Strategy, error) {
	budget := e.Budget
	if budget <= 0 {
		budget = DefaultStrategyBudget
	}
	if ctx.Index >= budget {
		return nil, nil
	}
	s, err := e.Select(tool, ctx)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// PlanAll plans one strategy per tool for a hunt: each tool gets
// its list position as its invocation index, so different tools
// get different seeds. Phase is "hunt" for every tool.
func (e *Engine) PlanAll(target, targetType, runID string, tools []string) ([]Strategy, error) {
	out := []Strategy{}
	for i, tool := range tools {
		s, err := e.Select(tool, InvocationContext{
			Tool: tool, Phase: "hunt", Target: target,
			TargetType: targetType, RunID: runID, Index: i,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
