// Per-tool strategy profiles (Brain v2 Phase A, DESIGN.md §3).
//
// tools/strategy-profiles.json is the machine-readable form of the
// strategy dimension catalog (DESIGN.md §2: 156 variants, S01-S156)
// plus one profile per pilot tool (nuclei, sqlmap, ffuf, john,
// msfconsole). A profile says which dimensions a tool can vary,
// which argv fragment each value renders, which values need an
// --approve gate, and which dimensions it never varies. The
// strategy engine (core/strategy) reads profiles through this
// loader; nothing else in the hunt path reads the JSON directly.
//
// The loader fails loudly, mirroring tools/pipelines.go: an unknown
// variant ID, a space that does not recompute, a space under 100
// without a reasoned exception, an unknown --approve value, or a
// `never` entry that overlaps the profile's own dimensions all
// reject the file at load — never silently run a wrong strategy.
//
// Ground truth notes:
//   - The --approve value set below is copied from the hunt usage
//     text + flag comparisons in main.go (fresh tree, 2026-11-29):
//     17 values. If main.go gains a new --approve value, this list
//     must gain it too (the test pins the count).
//   - Profiles with source "pipelines" must name a web-pipeline
//     tool in flow.json (binary must match). Profiles with source
//     "wire-all" name a runner (RunJohn, RunMSFCheck, ...) and are
//     NOT required to be in flow.json — msfconsole is not in
//     flow.json (253 tools, verified 2026-11-29), and john is
//     offline-analysis there, so a flow-membership check would
//     wrongly reject both pilot profiles.
package tools

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed strategy-profiles.json
var embeddedStrategyProfiles []byte

// StrategyProfilesVersion is the only strategy-profiles schema
// version accepted.
const StrategyProfilesVersion = 1

// StrategyProfilesSchema is the schema tag the file must carry.
const StrategyProfilesSchema = "shikari-strategy-profiles/1"

// StrategySpaceMinimum is the smallest strategy space a profile
// may claim without a reasoned space_exception (DESIGN.md §3.7).
const StrategySpaceMinimum = 100

// KnownApproveValues is the closed set of --approve values a
// profile gate may name. Source: main.go hunt usage text +
// flagVal(args, "--approve", "") comparisons (fresh tree,
// 2026-11-29). "none" is deliberately absent: it is the gate
// package's audit placeholder for "no capability", not a value a
// user can pass to --approve.
// "sqlmap-deep" (Phase C C2, DESIGN §9 Q1): the new --approve
// value for sqlmap level 3/5 + risk 3 (Read/write per the opclass
// taxonomy); the runner's level/risk cap gains an approved param
// for the same values, and the sqlmap profile gates S120/S121/
// S124 on it.
var KnownApproveValues = map[string]bool{
	"payloads": true, "graphql": true, "race": true,
	"msf-auth": true, "msf-exploit": true,
	"smtp":   true,
	"commix": true, "sqli-exploit": true,
	"crack": true, "bruteforce": true, "zap": true,
	"xsser-exploit": true, "sqlmap-exploit": true,
	"sqlmap-deep": true,
	// Lane A auto-approve census (22 Dec 2026): osint and
	// msf-scan are real approveHas capabilities in hunt/
	// discover but were missing here, so a profile could
	// never gate on them.
	"osint": true, "msf-scan": true,
	// NEXT31 H61: share-write is a real approveHas capability
	// (write probe only); a profile may gate on it.
	"share-write": true,
}

// ProfileDimension is one varying dimension of a tool: its values
// in priority order, the argv fragment each value renders (empty
// means the value contributes no flag — e.g. a timing value sets
// Strategy.Pacing instead), and per-value placeholder overrides
// (keys are "{...}" tokens from the document placeholders).
type ProfileDimension struct {
	Name   string                       `json:"name"`
	Values []string                     `json:"values"`
	Argv   map[string][]string          `json:"argv"`
	Vars   map[string]map[string]string `json:"vars"`
}

// ProfileGroup is one tier/mode of a grouped profile (msfconsole):
// the group is selected by its Tier variant, then its dimensions
// vary inside the group. Space is the SUM of group products, not
// the naive product — the naive product counts combinations the
// tier constraints forbid (DESIGN.md §3.1 groups rule).
type ProfileGroup struct {
	Name       string             `json:"name"`
	Tier       string             `json:"tier"`
	Dimensions []ProfileDimension `json:"dimensions"`
}

// StrategyProfile is one tool's strategy profile.
type StrategyProfile struct {
	Name           string             `json:"name"`
	Binary         string             `json:"binary"`
	Category       string             `json:"category"`
	Class          string             `json:"class"`
	Source         string             `json:"source"` // "pipelines" | "wire-all"
	Runner         string             `json:"runner"` // wire-all runner func, "" for pipelines
	BaseArgv       []string           `json:"base_argv"`
	Dimensions     []ProfileDimension `json:"dimensions"`
	Local          map[string]string  `json:"local"` // profile-local variant IDs
	Never          []string           `json:"never"` // catalog IDs or "S01-S12" ranges
	NeverReason    string             `json:"never_reason"`
	Gates          map[string]*string `json:"gates"` // variant -> --approve value (nil = no gate)
	Groups         []ProfileGroup     `json:"groups"`
	Space          int                `json:"space"`
	SpaceException string             `json:"space_exception"`
	Notes          string             `json:"notes"`
	// Phase C (§3.4): family membership, per-class dimension
	// preferences, and a per-tool budget override. All three are
	// optional — the 5 pilots omit them (zero values).
	Family        []string                       `json:"family"`         // tools this family profile covers; empty = per-tool profile
	TargetWeights map[string]map[string][]string `json:"target_weights"` // class -> dimension -> preferred values, priority order
	Budget        int                            `json:"budget"`         // per-tool budget override; 0 = engine default (3); max 10
}

// TargetTypeClasses is the 9 targettype classes a target_weights
// key may name (core/targettype AllClasses, same order). The
// loader keeps its own copy so tools/strategy.go still imports
// only stdlib (DESIGN §4.1); the test pins the two lists equal.
var TargetTypeClasses = []string{
	"e-commerce", "saas-app", "search", "social", "content-blog",
	"api-only", "auth-gated", "static", "unknown",
}

// MaxStrategyBudget is the largest per-tool budget override a
// profile may carry (§3.4: Budget 0 = engine default, 1-10 =
// override, >10 = load error).
const MaxStrategyBudget = 10

// StrategyProfiles is the whole tools/strategy-profiles.json
// document.
type StrategyProfiles struct {
	Version      int               `json:"version"`
	Schema       string            `json:"schema"`
	Generated    string            `json:"generated"`
	Plan         string            `json:"plan"`
	Dimensions   map[string]string `json:"dimensions"` // S01..S148 -> name
	Placeholders map[string]string `json:"placeholders"`
	Tools        []StrategyProfile `json:"tools"`
}

// LoadStrategyProfiles parses the embedded strategy-profiles.json
// and validates it. A bad file fails loudly at load.
func LoadStrategyProfiles() (*StrategyProfiles, error) {
	p, err := parseStrategyProfiles(embeddedStrategyProfiles)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// LoadStrategyProfilesFile parses and validates a strategy
// profiles file at path (tests / a newer file). Same loud
// validation as LoadStrategyProfiles.
func LoadStrategyProfilesFile(path string) (*StrategyProfiles, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tools strategy-profiles: cannot read %s: %w", path, err)
	}
	p, err := parseStrategyProfiles(data)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func parseStrategyProfiles(data []byte) (*StrategyProfiles, error) {
	var p StrategyProfiles
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("tools strategy-profiles: invalid JSON: %w", err)
	}
	if p.Version != StrategyProfilesVersion {
		return nil, fmt.Errorf("tools strategy-profiles: unsupported version %d (want %d)", p.Version, StrategyProfilesVersion)
	}
	if p.Schema != StrategyProfilesSchema {
		return nil, fmt.Errorf("tools strategy-profiles: unsupported schema %q (want %q)", p.Schema, StrategyProfilesSchema)
	}
	return &p, nil
}

// ProfileFor returns the strategy profile for a tool, or false.
func (p *StrategyProfiles) ProfileFor(name string) (StrategyProfile, bool) {
	for _, t := range p.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return StrategyProfile{}, false
}

// IsCatalogVariant reports whether id is a §2 catalog variant
// (S01-S156 in this document's dimension table).
func (p *StrategyProfiles) IsCatalogVariant(id string) bool {
	_, ok := p.Dimensions[id]
	return ok
}

// catalogIDs returns the sorted catalog variant IDs.
func (p *StrategyProfiles) catalogIDs() []string {
	ids := make([]string, 0, len(p.Dimensions))
	for id := range p.Dimensions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

var catalogIDRe = regexp.MustCompile(`^S(0?[1-9]|[1-9][0-9]|1[0-5][0-9])$`)

// catalogNum parses "S42" -> 42 (0 when malformed).
func catalogNum(id string) int {
	if !strings.HasPrefix(id, "S") {
		return 0
	}
	n, err := strconv.Atoi(id[1:])
	if err != nil {
		return 0
	}
	return n
}

// expandNever expands one `never` entry — a single catalog ID or
// a "S01-S12" range — into catalog IDs.
func expandNever(entry string) ([]string, error) {
	if !strings.Contains(entry, "-") {
		if !catalogIDRe.MatchString(entry) || catalogNum(entry) > 156 {
			return nil, fmt.Errorf("never entry %q is not a catalog variant ID (S01-S156)", entry)
		}
		return []string{entry}, nil
	}
	parts := strings.SplitN(entry, "-", 2)
	if len(parts) != 2 || !catalogIDRe.MatchString(parts[0]) || !catalogIDRe.MatchString(parts[1]) {
		return nil, fmt.Errorf("never range %q is malformed (want Sxx-Syy)", entry)
	}
	lo, hi := catalogNum(parts[0]), catalogNum(parts[1])
	if lo > hi {
		return nil, fmt.Errorf("never range %q is reversed", entry)
	}
	if hi > 156 {
		return nil, fmt.Errorf("never range %q exceeds the §2 catalog (S01-S156)", entry)
	}
	out := []string{}
	for n := lo; n <= hi; n++ {
		out = append(out, fmt.Sprintf("S%02d", n))
	}
	return out, nil
}

// productOf is the cross-product of one dimension list's value
// counts (a 1-value dimension contributes x1).
func productOf(dims []ProfileDimension) int {
	n := 1
	for _, d := range dims {
		n *= len(d.Values)
	}
	return n
}

// ComputeSpace recomputes a profile's strategy space: the product
// of its dimension value counts, or the SUM of its group products
// when the profile uses groups.
func (p *StrategyProfile) ComputeSpace() int {
	if len(p.Groups) > 0 {
		total := 0
		for _, g := range p.Groups {
			total += productOf(g.Dimensions)
		}
		return total
	}
	return productOf(p.Dimensions)
}

// GateFor returns the --approve value a variant needs, and whether
// it is gated at all. A missing key or a null value means no gate.
func (p *StrategyProfile) GateFor(variant string) (string, bool) {
	if p.Gates == nil {
		return "", false
	}
	g, ok := p.Gates[variant]
	if !ok || g == nil {
		return "", false
	}
	return *g, true
}

// GroupForTier returns the profile group selected by a tier
// variant (S132/S133/S134 for msfconsole), or false.
func (p *StrategyProfile) GroupForTier(tier string) (ProfileGroup, bool) {
	for _, g := range p.Groups {
		if g.Tier == tier {
			return g, true
		}
	}
	return ProfileGroup{}, false
}

// NeverSet expands a profile's `never` list into a set of catalog
// IDs (ranges expanded). It errors on a malformed entry.
func (p *StrategyProfile) NeverSet() (map[string]bool, error) {
	out := map[string]bool{}
	for _, e := range p.Never {
		ids, err := expandNever(e)
		if err != nil {
			return nil, fmt.Errorf("tools strategy-profiles: profile %q: %w", p.Name, err)
		}
		for _, id := range ids {
			out[id] = true
		}
	}
	return out, nil
}

// Validate enforces every §3.1 field rule. Any violation names
// the tool and the rule — a drifted file must fail loudly, never
// silently run a wrong strategy.
func (p *StrategyProfiles) Validate() error {
	if strings.TrimSpace(p.Generated) == "" {
		return fmt.Errorf("tools strategy-profiles: empty generated date")
	}
	if strings.TrimSpace(p.Plan) == "" {
		return fmt.Errorf("tools strategy-profiles: empty plan reference")
	}
	if len(p.Placeholders) == 0 {
		return fmt.Errorf("tools strategy-profiles: no placeholders documented")
	}
	for ph := range p.Placeholders {
		if !strings.HasPrefix(ph, "{") || !strings.HasSuffix(ph, "}") || len(ph) < 3 {
			return fmt.Errorf("tools strategy-profiles: placeholder %q is malformed (want {name})", ph)
		}
	}
	// The dimension table IS the §2 catalog: exactly S01-S156.
	if len(p.Dimensions) != 156 {
		return fmt.Errorf("tools strategy-profiles: dimension table has %d entries, want 156 (S01-S156)", len(p.Dimensions))
	}
	for i := 1; i <= 156; i++ {
		id := fmt.Sprintf("S%02d", i)
		name, ok := p.Dimensions[id]
		if !ok {
			return fmt.Errorf("tools strategy-profiles: dimension table is missing %s", id)
		}
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("tools strategy-profiles: dimension %s has an empty name", id)
		}
	}
	flow, err := LoadFlow()
	if err != nil {
		return fmt.Errorf("tools strategy-profiles: cannot load flow.json for cross-check: %w", err)
	}
	flowByName := map[string]FlowEntry{}
	for _, e := range flow.Tools {
		flowByName[e.Name] = e
	}
	// phase374 cross-cutting: a tool demoted in flow.json
	// (catalog-only etc.) must not hard-fail EVERY strategy
	// profile load. Its stale pipelines-source profile is
	// dropped here (demoted = not selectable); other profiles
	// validate normally. Wire-all profiles are kept.
	{
		var kept []StrategyProfile
		for _, prof := range p.Tools {
			if prof.Source == "pipelines" {
				if fe, ok := flowByName[prof.Name]; ok && fe.Class != FlowWebPipeline {
					continue
				}
			}
			kept = append(kept, prof)
		}
		p.Tools = kept
	}
	seen := map[string]bool{}
	for i := range p.Tools {
		t := &p.Tools[i]
		label := fmt.Sprintf("profile %q (entry %d)", t.Name, i)
		if strings.TrimSpace(t.Name) == "" {
			return fmt.Errorf("tools strategy-profiles: entry %d has an empty name", i)
		}
		if seen[t.Name] {
			return fmt.Errorf("tools strategy-profiles: duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
		if strings.TrimSpace(t.Binary) == "" {
			return fmt.Errorf("tools strategy-profiles: %s has an empty binary", label)
		}
		if strings.TrimSpace(t.Category) == "" || strings.TrimSpace(t.Class) == "" {
			return fmt.Errorf("tools strategy-profiles: %s has an empty category/class", label)
		}
		switch t.Source {
		case "pipelines":
			if strings.TrimSpace(t.Runner) != "" {
				return fmt.Errorf("tools strategy-profiles: %s is source pipelines but names a runner %q", label, t.Runner)
			}
			fe, ok := flowByName[t.Name]
			if !ok {
				return fmt.Errorf("tools strategy-profiles: %s is not in flow.json", label)
			}
			if fe.Class != FlowWebPipeline {
				return fmt.Errorf("tools strategy-profiles: %s is class %q in flow.json, not web-pipeline", label, fe.Class)
			}
			if t.Binary != fe.Binary {
				return fmt.Errorf("tools strategy-profiles: %s binary %q != flow.json %q", label, t.Binary, fe.Binary)
			}
		case "wire-all":
			if strings.TrimSpace(t.Runner) == "" {
				return fmt.Errorf("tools strategy-profiles: %s is source wire-all but names no runner", label)
			}
		default:
			return fmt.Errorf("tools strategy-profiles: %s has unknown source %q (want pipelines|wire-all)", label, t.Source)
		}
		if len(t.BaseArgv) == 0 {
			return fmt.Errorf("tools strategy-profiles: %s has an empty base_argv", label)
		}
		if t.BaseArgv[0] != t.Binary {
			return fmt.Errorf("tools strategy-profiles: %s base_argv starts with %q, want binary %q", label, t.BaseArgv[0], t.Binary)
		}
		if err := p.validateArgvTokens(label, t.BaseArgv); err != nil {
			return err
		}
		if strings.TrimSpace(t.NeverReason) == "" && len(t.Never) > 0 {
			return fmt.Errorf("tools strategy-profiles: %s has never entries but no never_reason", label)
		}
		neverSet, err := t.NeverSet()
		if err != nil {
			return err
		}
		// Local IDs must not collide with the catalog.
		for id := range t.Local {
			if p.IsCatalogVariant(id) {
				return fmt.Errorf("tools strategy-profiles: %s local variant %q collides with the §2 catalog", label, id)
			}
			if strings.TrimSpace(t.Local[id]) == "" {
				return fmt.Errorf("tools strategy-profiles: %s local variant %q has an empty description", label, id)
			}
		}
		// Collect every dimension value the profile uses (flat or
		// grouped) for the never/gates/local checks below.
		usedValues := map[string]bool{}
		if len(t.Groups) > 0 && len(t.Dimensions) > 0 {
			return fmt.Errorf("tools strategy-profiles: %s has both top-level dimensions and groups (one or the other)", label)
		}
		if len(t.Groups) == 0 && len(t.Dimensions) == 0 {
			return fmt.Errorf("tools strategy-profiles: %s has neither dimensions nor groups", label)
		}
		if len(t.Groups) > 0 {
			tiers := map[string]bool{}
			for gi := range t.Groups {
				g := &t.Groups[gi]
				glabel := fmt.Sprintf("%s group %q", label, g.Name)
				if strings.TrimSpace(g.Name) == "" {
					return fmt.Errorf("tools strategy-profiles: %s has an empty group name", label)
				}
				// Phase C: a tier is a catalog variant (msfconsole
				// S132/S133/S134) OR a profile-local tier (xsser
				// xsser-detect/xsser-exploit, declared in Local).
				// Anything else is still a load error.
				if !p.IsCatalogVariant(g.Tier) {
					if _, ok := t.Local[g.Tier]; !ok {
						return fmt.Errorf("tools strategy-profiles: %s tier %q is neither a catalog variant nor a profile-local tier", glabel, g.Tier)
					}
				}
				if tiers[g.Tier] {
					return fmt.Errorf("tools strategy-profiles: %s reuses tier %q in two groups", label, g.Tier)
				}
				tiers[g.Tier] = true
				usedValues[g.Tier] = true
				if len(g.Dimensions) == 0 {
					return fmt.Errorf("tools strategy-profiles: %s has no dimensions", glabel)
				}
				if err := p.validateDimensions(glabel, g.Dimensions, t, neverSet, usedValues); err != nil {
					return err
				}
			}
		} else {
			if err := p.validateDimensions(label, t.Dimensions, t, neverSet, usedValues); err != nil {
				return err
			}
		}
		// Every local ID must be used somewhere (dead local IDs
		// are typos waiting to happen).
		for id := range t.Local {
			if !usedValues[id] {
				return fmt.Errorf("tools strategy-profiles: %s local variant %q is declared but never used", label, id)
			}
		}
		// Gates: keys must be used values (dimension values or
		// group tiers); values must be known --approve values.
		for variant, gate := range t.Gates {
			if !usedValues[variant] {
				return fmt.Errorf("tools strategy-profiles: %s gate on %q, which no dimension or tier uses", label, variant)
			}
			if gate != nil && !KnownApproveValues[*gate] {
				return fmt.Errorf("tools strategy-profiles: %s gate on %q names unknown --approve value %q", label, variant, *gate)
			}
		}
		// Space: recompute must match, and >=100 or a reasoned
		// exception. An exception with space >=100 is
		// contradictory and fails too.
		space := t.ComputeSpace()
		if space != t.Space {
			return fmt.Errorf("tools strategy-profiles: %s space %d != recomputed %d", label, t.Space, space)
		}
		if space < StrategySpaceMinimum && strings.TrimSpace(t.SpaceException) == "" {
			return fmt.Errorf("tools strategy-profiles: %s space %d < %d with no space_exception", label, space, StrategySpaceMinimum)
		}
		if space >= StrategySpaceMinimum && strings.TrimSpace(t.SpaceException) != "" {
			return fmt.Errorf("tools strategy-profiles: %s space %d >= %d but space_exception is set", label, space, StrategySpaceMinimum)
		}
		// Phase C (§3.4): budget range. 0 = engine default,
		// 1-10 = override, anything else is a load error.
		if t.Budget < 0 || t.Budget > MaxStrategyBudget {
			return fmt.Errorf("tools strategy-profiles: %s budget %d out of range (want 0-%d)", label, t.Budget, MaxStrategyBudget)
		}
		// Phase C (§3.4): target_weights keys must be one of
		// the 9 targettype classes; values must be dimension
		// names the profile offers, and every listed value
		// must be offered by the profile.
		if err := p.validateTargetWeights(label, t); err != nil {
			return err
		}
	}
	// Phase C (§3.4): family rules, across profiles. Family
	// non-empty ⟺ family profile. Every member must be a wired
	// tool (a name in the embedded catalog); two families must
	// not share a member (a tool belongs to exactly one profile).
	if err := p.validateFamilies(); err != nil {
		return err
	}
	return nil
}

// validateTargetWeights enforces the §3.4 target_weights rule
// for one profile.
func (p *StrategyProfiles) validateTargetWeights(label string, t *StrategyProfile) error {
	if len(t.TargetWeights) == 0 {
		return nil
	}
	classes := map[string]bool{}
	for _, c := range TargetTypeClasses {
		classes[c] = true
	}
	offered := map[string]map[string]bool{}
	collect := func(dims []ProfileDimension) {
		for _, d := range dims {
			vals, ok := offered[d.Name]
			if !ok {
				vals = map[string]bool{}
				offered[d.Name] = vals
			}
			for _, v := range d.Values {
				vals[v] = true
			}
		}
	}
	collect(t.Dimensions)
	for _, g := range t.Groups {
		collect(g.Dimensions)
	}
	for class, dims := range t.TargetWeights {
		if !classes[class] {
			return fmt.Errorf("tools strategy-profiles: %s target_weights key %q is not a targettype class", label, class)
		}
		for dimName, values := range dims {
			vals, ok := offered[dimName]
			if !ok {
				return fmt.Errorf("tools strategy-profiles: %s target_weights[%q] names dimension %q, which the profile does not offer", label, class, dimName)
			}
			for _, v := range values {
				if !vals[v] {
					return fmt.Errorf("tools strategy-profiles: %s target_weights[%q][%q] lists value %q, which the profile does not offer", label, class, dimName, v)
				}
			}
		}
	}
	return nil
}

// validateFamilies enforces the §3.4 family rules across the
// whole document.
func (p *StrategyProfiles) validateFamilies() error {
	hasFamily := false
	for i := range p.Tools {
		if len(p.Tools[i].Family) > 0 {
			hasFamily = true
			break
		}
	}
	if !hasFamily {
		return nil
	}
	catalog, err := DefaultCatalog()
	if err != nil {
		return fmt.Errorf("tools strategy-profiles: cannot load catalog.json for family cross-check: %w", err)
	}
	seen := map[string]string{}
	for i := range p.Tools {
		t := &p.Tools[i]
		if len(t.Family) == 0 {
			continue
		}
		label := fmt.Sprintf("profile %q (entry %d)", t.Name, i)
		if t.Source != "wire-all" {
			return fmt.Errorf("tools strategy-profiles: %s is a family profile but source is %q (want wire-all)", label, t.Source)
		}
		for _, member := range t.Family {
			if catalog.ByName(member) == nil {
				return fmt.Errorf("tools strategy-profiles: %s family member %q is not a catalog tool", label, member)
			}
			if prev, ok := seen[member]; ok {
				return fmt.Errorf("tools strategy-profiles: family member %q belongs to both %q and %q (a tool belongs to exactly one profile)", member, prev, t.Name)
			}
			seen[member] = t.Name
		}
	}
	return nil
}

// validateDimensions checks one dimension list: names unique,
// values non-empty and unique, every value a catalog ID or a
// profile-local ID, no value in the profile's `never` set, argv
// fragment keys + placeholder use valid.
func (p *StrategyProfiles) validateDimensions(label string, dims []ProfileDimension, t *StrategyProfile, neverSet map[string]bool, usedValues map[string]bool) error {
	names := map[string]bool{}
	for di := range dims {
		d := &dims[di]
		dlabel := fmt.Sprintf("%s dimension %q", label, d.Name)
		if strings.TrimSpace(d.Name) == "" {
			return fmt.Errorf("tools strategy-profiles: %s has an empty dimension name", label)
		}
		if names[d.Name] {
			return fmt.Errorf("tools strategy-profiles: %s repeats dimension %q", label, d.Name)
		}
		names[d.Name] = true
		if len(d.Values) == 0 {
			return fmt.Errorf("tools strategy-profiles: %s has no values", dlabel)
		}
		seen := map[string]bool{}
		for _, v := range d.Values {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("tools strategy-profiles: %s has an empty value", dlabel)
			}
			if seen[v] {
				return fmt.Errorf("tools strategy-profiles: %s repeats value %q", dlabel, v)
			}
			seen[v] = true
			usedValues[v] = true
			if !p.IsCatalogVariant(v) {
				if _, ok := t.Local[v]; !ok {
					return fmt.Errorf("tools strategy-profiles: %s value %q is neither a catalog variant nor a profile-local variant", dlabel, v)
				}
			}
			if neverSet[v] {
				return fmt.Errorf("tools strategy-profiles: %s value %q is also in never (overlap)", dlabel, v)
			}
		}
		for value, frag := range d.Argv {
			if !seen[value] {
				return fmt.Errorf("tools strategy-profiles: %s argv fragment for %q, which is not a value of this dimension", dlabel, value)
			}
			if err := p.validateArgvTokens(dlabel, frag); err != nil {
				return err
			}
			if err := validateBannedFragments(dlabel, t, frag); err != nil {
				return err
			}
		}
		for value, vars := range d.Vars {
			if !seen[value] {
				return fmt.Errorf("tools strategy-profiles: %s vars override for %q, which is not a value of this dimension", dlabel, value)
			}
			for ph := range vars {
				if _, ok := p.Placeholders[ph]; !ok {
					return fmt.Errorf("tools strategy-profiles: %s vars override for %q uses undocumented placeholder %q", dlabel, value, ph)
				}
			}
		}
	}
	return nil
}

// validateArgvTokens checks argv tokens: no empty token, every
// {placeholder} documented.
func (p *StrategyProfiles) validateArgvTokens(label string, argv []string) error {
	for _, tok := range argv {
		if strings.TrimSpace(tok) == "" {
			return fmt.Errorf("tools strategy-profiles: %s has an empty argv token", label)
		}
		if strings.ContainsAny(tok, "{}") {
			for _, ph := range placeholderInToken(tok) {
				if _, ok := p.Placeholders[ph]; !ok {
					return fmt.Errorf("tools strategy-profiles: %s uses undocumented placeholder %q in %q", label, ph, tok)
				}
			}
			rest := placeholderRe.ReplaceAllString(tok, "")
			if strings.ContainsAny(rest, "{}") {
				return fmt.Errorf("tools strategy-profiles: %s has a malformed placeholder in %q", label, tok)
			}
		}
	}
	return nil
}

// validateBannedFragments is the loader-level P0 gate: a
// strategy profile must not even declare a fragment that
// negates a runner safety pin. trufflehog verification is
// banned by default (--no-verification assertion; the
// --no-no-verification last-wins hole), gitleaks --log-opts
// is a git-verb flag the dir runner rejects, and nuclei
// exclude tags/protocols are runner-owned pins.
func validateBannedFragments(label string, t *StrategyProfile, frag []string) error {
	banned := map[string]bool{"--no-no-verification": true, "--no-redact": true}
	tool := ""
	if t != nil {
		tool = t.Name
	}
	switch tool {
	case "trufflehog":
		banned["--verifier"] = true
	case "gitleaks":
		banned["--log-opts"] = true
	case "nuclei":
		for _, f := range []string{"-etags", "-exclude-tags", "--exclude-tags", "-ept", "-exclude-protocols", "--exclude-protocols"} {
			banned[f] = true
		}
	}
	for _, tok := range frag {
		key := tok
		if i := strings.Index(tok, "="); i >= 0 {
			key = tok[:i]
		}
		if banned[key] {
			return fmt.Errorf("tools strategy-profiles: %s declares banned fragment %q for tool %q (runner safety pin, never a dimension)", label, tok, tool)
		}
	}
	return nil
}

var placeholderRe = regexp.MustCompile(`\{[a-z_]+\}`)

func placeholderInToken(tok string) []string {
	return placeholderRe.FindAllString(tok, -1)
}
