package tools

// Per-tool flow routing registry (Lane D Phase 0-1, 18 Dec 2026).
//
// Unit of routing is the FLOW, not the tool: one tool declares N
// flows, each independently selectable, gated, budgeted and
// journaled. This file is additive and inert by default:
// RoutingEnabled() is false unless SHIKARI_ROUTING=flows, and no
// existing hunt path calls SelectFlows yet. Rollback = flag off.
//
// Safety shape: a flow names an argv_builder and parser by
// registered Go id only. JSON definitions are decoded with
// DisallowUnknownFields, so a flow file cannot carry argv, shell
// or template strings at all -- flag injection from JSON is
// structurally impossible, not filtered after the fact.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FlowGate classes. Approve gates carry a class suffix:
// "approve:payloads", "approve:bruteforce", ...
const (
	FlowGateAuto   = "auto"
	FlowGateManual = "manual"
)

// ManualReasonEnum is the closed set for gate=manual. A free-text
// suffix after ":" is allowed; the enum head keeps reasons
// countable in the journal.
var ManualReasonEnum = map[string]bool{
	"raw-socket-admin":       true,
	"internal-network-only":  true,
	"credential-dumping":     true,
	"poisoning-mitm":         true,
	"gui-interactive":        true,
	"person-osint-privacy":   true,
	"cloud-account-owner":    true,
	"offline-artifact":       true,
	"superseded":             true,
	"exploitation-framework": true,
	"evidence-capture":       true,
	"missing-binary":         true,
	// Lane E2/F1 seed-reason corrections: medusa.f2/thc-pptp are
	// credential brute (not offline), dnstracer/dnswalk live DNS.
	"credential-bruteforce": true,
	"live-dns-diagnostic":   true,
	"live-dns-zone-walk":    true,
}

// RegisteredArgvBuilders / RegisteredParsers are the only ids a
// flow definition may reference. Phase 4 expansion registers new
// ids here together with the Go builder/parser implementation;
// a JSON file alone can never introduce one.
var RegisteredArgvBuilders = map[string]bool{}
var RegisteredParsers = map[string]bool{}

func registerFlowIDs() {
	for _, id := range []string{
		"subfinder.passive", "httpx.liveProbe", "dnsx.resolve",
		"naabu.portSweep", "nmap.serviceVersion", "katana.crawl",
		"ffuf.contentFuzz", "arjun.paramMine", "nuclei.shard",
		"dalfox.xssScan", "sqlmap.detect", "gitleaks.scan",
		"trufflehog.scan", "interactsh.watch", "hydra.spray",
		"hashcat.crack", "manual.taskCard",
	} {
		RegisteredArgvBuilders[id] = true
	}
	for _, id := range []string{
		"parseSubfinderJSON", "parseHttpxJSON", "parseDnsxJSON",
		"parseNaabuJSON", "parseNmapXML", "parseKatanaJSONL",
		"parseFfufJSON", "parseArjunJSON", "parseNucleiJSONL",
		"parseDalfoxJSON", "parseSqlmapLog", "parseGitleaksJSON",
		"parseTrufflehogJSON", "parseInteractshJSON",
		"parseHydraJSON", "parseHashcatPotfile", "parseManualImport",
	} {
		RegisteredParsers[id] = true
	}
}

func init() { registerFlowIDs() }

// FlowPreconditions are the signals a flow needs before it may
// be selected. Signals come from the asset store with provenance;
// no signal, no flow, and the skip reason names the first absent
// signal instead of pretending the tool ran clean.
type FlowPreconditions struct {
	Signals       []string `json:"signals,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	ParamClass    []string `json:"param_class,omitempty"`
	Auth          string   `json:"auth,omitempty"` // none|own-session|own-account|test-account
	Inputs        []string `json:"inputs,omitempty"`
	Keys          []string `json:"keys,omitempty"`
	MinConfidence float64  `json:"min_confidence,omitempty"`
}

// FlowBudget bounds one flow. Approve-gated flows must declare
// MaxRequests > 0 or Offline=true; unbounded approve flows do
// not load.
type FlowBudget struct {
	RateClass      string `json:"rate_class,omitempty"`
	MaxRequests    int    `json:"max_requests,omitempty"`
	MaxTargets     int    `json:"max_targets,omitempty"`
	TimeoutS       int    `json:"timeout_s,omitempty"`
	ParallelismCap int    `json:"parallelism_cap,omitempty"`
	Offline        bool   `json:"offline,omitempty"`
}

// FlowEvidence declares what the journal may hold. Secret-bearing
// flows may never record raw values.
type FlowEvidence struct {
	Record         string `json:"record,omitempty"`          // counts|hash-only|username-only|raw
	SecretHandling string `json:"secret_handling,omitempty"` // none|never-record|hash-only|vault-only
	Control        string `json:"control,omitempty"`         // benign control / abort rule id
}

// ToolFlow is one selectable flow of one tool.
type ToolFlow struct {
	ID            string            `json:"id"` // globally unique, stable: "<tool>.<flow>"
	Title         string            `json:"title"`
	Phase         string            `json:"phase"` // discover|hunt|validate|report|offline|manual
	Gate          string            `json:"gate"`  // auto|approve:<class>|manual
	Preconditions FlowPreconditions `json:"preconditions,omitempty"`
	Budget        FlowBudget        `json:"budget,omitempty"`
	ArgvBuilder   string            `json:"argv_builder"`
	Parser        string            `json:"parser"`
	Consumer      string            `json:"consumer"` // asset-store|candidate:<class>|evidence|hunter:<id>|none:<reason>
	Evidence      FlowEvidence      `json:"evidence,omitempty"`
	SupersededBy  string            `json:"superseded_by,omitempty"`
	ManualReason  string            `json:"manual_reason,omitempty"`
}

// ToolFlowSet is one tool's flow definitions (one JSON file per
// tool under tools/flows/, or the embedded seed below).
type ToolFlowSet struct {
	Tool         string     `json:"tool"`
	VersionFloor string     `json:"version_floor,omitempty"`
	Platform     string     `json:"platform,omitempty"` // wsl|either|native
	Flows        []ToolFlow `json:"flows"`
}

// FlowRegistry is the validated set of tool flow definitions.
type FlowRegistry struct {
	Sets []ToolFlowSet `json:"sets"`
}

// Routing modes (Lane E, 19 Dec 2026 NO-SKIP/NO-EMPTY order:
// every flow must be in work, nothing silently skipped).
//
//   - observe (DEFAULT, SHIKARI_ROUTING unset or "observe"):
//     selection decides all 594 seeded flows, the level-2 ledger
//     is written, selected flows claim/stamp/parse at the lease
//     and journal choke points, re-selection and hunter
//     alternates run. The execution gate denies nothing: a
//     hard-gated tool launches exactly as before and its verdict
//     reason names observe-would-deny, so the would-be deny set
//     is measured on real hunts instead of guessed. Dangerous
//     argv on a claimed selected flow still denies (os-shell /
//     file-write / unapproved dump, spray, crack shapes).
//   - enforce (SHIKARI_ROUTING=flows): the pre-Lane-E behaviour;
//     hard-gated tools are withheld at the choke point. Measured
//     would-deny set at hunt start is 131 distinct tools with no
//     approvals and 115 with payloads (incl. manual-only utility
//     glue curl/wget/git/jq), so enforce is not the default
//     until that set is reconciled tool by tool.
//   - off (SHIKARI_ROUTING=off|0|none): strict no-op rollback;
//     no selection, no ledger, no stamps, stale plan cleared.
const (
	RoutingModeObserve = "observe"
	RoutingModeEnforce = "enforce"
	RoutingModeOff     = "off"
)

// RoutingMode resolves SHIKARI_ROUTING. Unknown values are off,
// never a guessed enable: a typo must not arm enforcement.
func RoutingMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SHIKARI_ROUTING"))) {
	case "", "observe":
		return RoutingModeObserve
	case "flows", "enforce":
		return RoutingModeEnforce
	default:
		return RoutingModeOff
	}
}

// RoutingEnabled reports whether flow routing runs at all
// (observe or enforce). Default true since Lane E.
func RoutingEnabled() bool {
	return RoutingMode() != RoutingModeOff
}

// RoutingEnforce reports whether the execution gate may withhold
// hard-gated launches. Observe never withholds.
func RoutingEnforce() bool {
	return RoutingMode() == RoutingModeEnforce
}

// LoadFlowRegistryJSON strictly decodes one registry document.
// Unknown fields (argv, shell, template, ...) are rejected, so a
// definition file cannot smuggle flags into a builder.
func LoadFlowRegistryJSON(data []byte) (*FlowRegistry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var reg FlowRegistry
	if err := dec.Decode(&reg); err != nil {
		return nil, fmt.Errorf("flow registry: %w", err)
	}
	return &reg, nil
}

// LoadFlowRegistryDir loads tools/flows/*.json (one ToolFlowSet
// per file, sorted by filename for determinism) with the same
// strict decoding. A missing directory is an error, not an
// empty registry: silent absence is the failure mode this
// registry exists to kill.
func LoadFlowRegistryDir(dir string) (*FlowRegistry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("flow registry dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	reg := &FlowRegistry{}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("flow registry %s: %w", name, err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var set ToolFlowSet
		if err := dec.Decode(&set); err != nil {
			return nil, fmt.Errorf("flow registry %s: %w", name, err)
		}
		reg.Sets = append(reg.Sets, set)
	}
	return reg, nil
}

var validFlowPhases = map[string]bool{
	"discover": true, "hunt": true, "validate": true,
	"report": true, "offline": true, "manual": true,
}

var validFlowPlatforms = map[string]bool{
	"": true, "wsl": true, "either": true, "native": true,
}

// ValidateFlowRegistry enforces the loader contract. catalog may
// be nil to skip catalog membership (unit fixtures); when given,
// every tool must exist in it and superseded_by must resolve to
// a flow id or catalog tool. Every seeded tool must declare at
// least one flow -- a tool with zero flows is drift, loud-fail.
func ValidateFlowRegistry(reg *FlowRegistry, catalog map[string]bool) error {
	if reg == nil || len(reg.Sets) == 0 {
		return fmt.Errorf("flow registry: empty")
	}
	flowIDs := map[string]bool{}
	toolsSeen := map[string]bool{}
	for _, set := range reg.Sets {
		if set.Tool == "" {
			return fmt.Errorf("flow registry: set with empty tool")
		}
		if toolsSeen[set.Tool] {
			return fmt.Errorf("flow registry: duplicate tool set %q", set.Tool)
		}
		toolsSeen[set.Tool] = true
		if catalog != nil && !catalog[set.Tool] {
			return fmt.Errorf("flow registry: tool %q not in catalog", set.Tool)
		}
		if !validFlowPlatforms[set.Platform] {
			return fmt.Errorf("flow registry: %s platform %q invalid", set.Tool, set.Platform)
		}
		if len(set.Flows) == 0 {
			return fmt.Errorf("flow registry: tool %q declares zero flows", set.Tool)
		}
		for _, f := range set.Flows {
			if err := validateFlow(set.Tool, f, flowIDs); err != nil {
				return err
			}
			flowIDs[f.ID] = true
		}
	}
	// superseded_by resolution needs the full id set first.
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.SupersededBy == "" {
				continue
			}
			if flowIDs[f.SupersededBy] {
				continue
			}
			if catalog != nil && catalog[f.SupersededBy] {
				continue
			}
			if f.SupersededBy == "native-dedup" {
				// Lane E2/F1: unew/unew circular fix. Dedup is
				// internal pipeline glue; the canonical alternate
				// is SHIKARI's own dedup, not another catalog tool.
				continue
			}
			return fmt.Errorf("flow registry: %s superseded_by %q does not resolve", f.ID, f.SupersededBy)
		}
	}
	return nil
}

func validateFlow(tool string, f ToolFlow, seen map[string]bool) error {
	if f.ID == "" || !strings.HasPrefix(f.ID, tool+".") {
		return fmt.Errorf("flow registry: flow id %q must be %q-prefixed", f.ID, tool+".")
	}
	if seen[f.ID] {
		return fmt.Errorf("flow registry: duplicate flow id %q", f.ID)
	}
	if !validFlowPhases[f.Phase] {
		return fmt.Errorf("flow registry: %s phase %q invalid", f.ID, f.Phase)
	}
	if strings.TrimSpace(f.Title) == "" {
		return fmt.Errorf("flow registry: %s title empty", f.ID)
	}
	switch f.Preconditions.Auth {
	case "", "none", "own-session", "own-account", "test-account":
	default:
		return fmt.Errorf("flow registry: %s auth %q invalid", f.ID, f.Preconditions.Auth)
	}
	if f.Budget.MaxRequests < 0 || f.Budget.MaxTargets < 0 || f.Budget.TimeoutS < 0 || f.Budget.ParallelismCap < 0 {
		return fmt.Errorf("flow registry: %s budget has a negative bound", f.ID)
	}
	if f.SupersededBy == f.ID {
		return fmt.Errorf("flow registry: %s superseded_by itself", f.ID)
	}
	if f.Gate != FlowGateManual && f.ManualReason != "" {
		return fmt.Errorf("flow registry: %s manual_reason on non-manual gate %q", f.ID, f.Gate)
	}
	// Seed consistency (integration lane): a manual.taskCard
	// builder with a non-manual gate can never build argv yet
	// selection could pick it -- the 18-flow inconsistency lane
	// D named. Manual gate with a family builder stays legal
	// (task card with a named family), the reverse does not.
	if f.ArgvBuilder == "manual.taskCard" && f.Gate != FlowGateManual {
		return fmt.Errorf("flow registry: %s manual.taskCard builder requires manual gate, got %q", f.ID, f.Gate)
	}
	if !RegisteredArgvBuilders[f.ArgvBuilder] {
		return fmt.Errorf("flow registry: %s argv_builder %q not registered (JSON cannot introduce builders)", f.ID, f.ArgvBuilder)
	}
	if !RegisteredParsers[f.Parser] {
		return fmt.Errorf("flow registry: %s parser %q not registered", f.ID, f.Parser)
	}
	// Exactly one consumer; none requires a named reason.
	if f.Consumer == "" {
		return fmt.Errorf("flow registry: %s declares no consumer", f.ID)
	}
	if f.Consumer == "none" || strings.HasPrefix(f.Consumer, "none:") {
		if strings.TrimPrefix(f.Consumer, "none:") == f.Consumer || strings.TrimSpace(strings.TrimPrefix(f.Consumer, "none:")) == "" {
			return fmt.Errorf("flow registry: %s consumer none requires a reason (none:<reason>)", f.ID)
		}
	}
	switch {
	case f.Consumer == "asset-store" || f.Consumer == "evidence":
	case strings.HasPrefix(f.Consumer, "candidate:") && strings.TrimSpace(strings.TrimPrefix(f.Consumer, "candidate:")) != "":
	case strings.HasPrefix(f.Consumer, "hunter:") && strings.TrimSpace(strings.TrimPrefix(f.Consumer, "hunter:")) != "":
	case strings.HasPrefix(f.Consumer, "none:"):
	default:
		return fmt.Errorf("flow registry: %s consumer %q kind invalid (asset-store|evidence|candidate:<class>|hunter:<id>|none:<reason>)", f.ID, f.Consumer)
	}
	switch {
	case f.Gate == FlowGateAuto:
	case f.Gate == FlowGateManual:
		head := strings.SplitN(f.ManualReason, ":", 2)[0]
		if !ManualReasonEnum[head] {
			return fmt.Errorf("flow registry: %s manual_reason %q not in closed enum", f.ID, f.ManualReason)
		}
	case strings.HasPrefix(f.Gate, "approve:") && strings.TrimSpace(strings.TrimPrefix(f.Gate, "approve:")) != "":
		for _, r := range strings.TrimPrefix(f.Gate, "approve:") {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("flow registry: %s approve class %q invalid charset", f.ID, f.Gate)
			}
		}
		if f.Budget.MaxRequests <= 0 && !f.Budget.Offline {
			return fmt.Errorf("flow registry: %s approve gate requires bounded max_requests or offline", f.ID)
		}
		if f.Evidence.Control == "" {
			return fmt.Errorf("flow registry: %s approve gate requires an evidence control", f.ID)
		}
	default:
		return fmt.Errorf("flow registry: %s gate %q invalid", f.ID, f.Gate)
	}
	if f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none" && f.Evidence.Record == "raw" {
		return fmt.Errorf("flow registry: %s secret-bearing flow may not record raw", f.ID)
	}
	if f.Preconditions.MinConfidence < 0 || f.Preconditions.MinConfidence > 1 {
		return fmt.Errorf("flow registry: %s min_confidence out of range", f.ID)
	}
	return nil
}

// FlowSignals maps signal id -> confidence (0..1) from the asset
// store. Key presence is signal "key:<name>"; an own session is
// signal "session.own".
type FlowSignals map[string]float64

// SelectOptions carries approvals granted for this hunt (by
// approve class) and flows already run with no new signal since
// (repeat penalty, ordering only).
type SelectOptions struct {
	Approvals map[string]bool
	RanBefore map[string]bool
}

// FlowDecision is one flow's selection outcome. Reason is the
// journal decision_reason: selected flows name matched signals
// and score; non-selected flows name the first failing
// precondition, gate, or manual reason. Every flow gets exactly
// one decision -- explained non-runs, never silent absence.
type FlowDecision struct {
	Tool     string
	Flow     ToolFlow
	Selected bool
	Score    float64
	Reason   string
}

func consumerValue(consumer string) float64 {
	switch {
	case strings.HasPrefix(consumer, "candidate:"), strings.HasPrefix(consumer, "hunter:"):
		return 3
	case consumer == "asset-store":
		return 2
	case consumer == "evidence":
		return 1
	default:
		return 0.5
	}
}

// SelectFlows is deterministic: same signals + same approvals =>
// same selection, ties broken by flow id. Score orders eligible
// flows only; it never creates eligibility. Manual flows are
// never selected (task cards, not executions). Approve flows
// select only when their class was approved for this hunt.
func SelectFlows(reg *FlowRegistry, signals FlowSignals, opts SelectOptions) []FlowDecision {
	var out []FlowDecision
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			d := FlowDecision{Tool: set.Tool, Flow: f}
			d.Selected, d.Score, d.Reason = decideFlow(f, signals, opts)
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Selected != out[j].Selected {
			return out[i].Selected
		}
		if out[i].Selected && out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Flow.ID < out[j].Flow.ID
	})
	return out
}

func decideFlow(f ToolFlow, signals FlowSignals, opts SelectOptions) (bool, float64, string) {
	if f.Gate == FlowGateManual {
		return false, 0, "skipped:manual:" + f.ManualReason
	}
	confSum, confN := 0.0, 0
	for _, sig := range f.Preconditions.Signals {
		conf, ok := signals[sig]
		if !ok {
			return false, 0, "skipped:signal-absent:" + sig
		}
		if conf < f.Preconditions.MinConfidence {
			return false, 0, "skipped:signal-low-confidence:" + sig
		}
		confSum += conf
		confN++
	}
	for _, tech := range f.Preconditions.Tech {
		if _, ok := signals["tech:"+tech]; !ok {
			return false, 0, "skipped:tech-absent:" + tech
		}
	}
	for _, pc := range f.Preconditions.ParamClass {
		if _, ok := signals["endpoint.param:"+pc]; !ok {
			return false, 0, "skipped:param-class-absent:" + pc
		}
	}
	if f.Preconditions.Auth != "" && f.Preconditions.Auth != "none" {
		if _, ok := signals["session.own"]; !ok {
			return false, 0, "blocked:no-session"
		}
	}
	for _, key := range f.Preconditions.Keys {
		if _, ok := signals["key:"+key]; !ok {
			return false, 0, "blocked:key-missing:" + key
		}
	}
	if strings.HasPrefix(f.Gate, "approve:") {
		class := strings.TrimPrefix(f.Gate, "approve:")
		if !opts.Approvals[class] {
			return false, 0, "skipped:approve-required:" + class
		}
	}
	conf := 1.0
	if confN > 0 {
		conf = confSum / float64(confN)
	}
	cost := float64(f.Budget.MaxRequests)/1000.0 + float64(f.Budget.TimeoutS)/600.0
	score := conf*consumerValue(f.Consumer) - cost
	if opts.RanBefore[f.ID] {
		score -= 2
	}
	matched := strings.Join(f.Preconditions.Signals, ",")
	if matched == "" {
		matched = "none-required"
	}
	return true, score, fmt.Sprintf("selected:signals=%s;score=%.3f;gate=%s;consumer=%s", matched, score, f.Gate, f.Consumer)
}

// FlowCoverage reports honest seeded counts against the catalog:
// seeded tools / catalog tools and seeded flows. A defined flow
// is never coverage; this only counts definitions.
func FlowCoverage(reg *FlowRegistry, catalogTotal int) (seededTools, seededFlows, totalTools int) {
	for _, set := range reg.Sets {
		seededTools++
		seededFlows += len(set.Flows)
	}
	return seededTools, seededFlows, catalogTotal
}

// HunterArchetypes are the 12 flow archetypes from Lane C. Every
// hunter's primary archetype is enumerated in the synthesis
// appendix; the seed map below covers notable hunters only --
// the remaining mapping is Phase 4 work, not claimed here.
var HunterArchetypes = map[string]string{
	"F-ANON":   "anonymous surface probe",
	"F-AUTH-A": "authenticated own-object flow (test-a)",
	"F-XAB":    "cross-account A/B, own objects only",
	"F-API":    "REST/API contract variant",
	"F-GQL":    "GraphQL variant",
	"F-PARAM":  "param/header/cookie class mutation",
	"F-WRITE":  "write own-clone, approve-gated, cleanup",
	"F-BLIND":  "blind: OAST / time / boolean differential",
	"F-DOM":    "browser/DOM execution check",
	"F-FILE":   "file upload/export/parser flow",
	"F-PROTO":  "protocol-level (WS, HTTP parsing, DNS, TLS)",
	"F-INV":    "inventory/advisory only, never confirms alone",
}

// HunterArchetypeSeeds maps hunters to archetypes. The full
// 121-hunter Lane C Appendix A table replaces this placeholder
// in flowrouting_seed_laneA.go init(); the entries below are the
// pre-expansion notable seed, kept only as a fallback shape.
var HunterArchetypeSeeds = map[string][]string{
	"H01": {"F-XAB"}, "H02": {"F-INV"}, "H06": {"F-GQL"},
	"H07": {"F-BLIND"}, "H09": {"F-PARAM"}, "H13": {"F-PARAM"},
	"H14": {"F-PROTO"}, "H32": {"F-INV"}, "BC04": {"F-PARAM"},
	"BC09": {"F-BLIND"}, "BC24": {"F-XAB"}, "BC30": {"F-WRITE"},
	"BC33": {"F-API", "F-WRITE"}, "BC40": {"F-FILE"},
	"PSW01": {"F-BLIND"}, "PSW10": {"F-PARAM", "F-BLIND"},
}

// SeedFlowRegistry is the embedded seed: Phase 0-1 core tools
// (20 tools / 40 flows) plus the Lane A expansion in
// flowrouting_seed_laneA.go (63 new tool sets, 191 variants)
// plus the Lane B/D expansion in flowrouting_seed_laneBD.go
// (170 new tool sets, 363 variants incl. 17 delta), for 253
// distinct tools / 594 distinct flows of 253 (593 design
// variants + pre-existing gitleaks.stdin-bundle).
// Honest count via FlowCoverage; definitions are not coverage
// and not live proof.
func SeedFlowRegistry() *FlowRegistry {
	auto := FlowGateAuto
	reg := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "subfinder", Platform: "either", Flows: []ToolFlow{
			{ID: "subfinder.passive-union", Title: "Passive subdomain union, first move", Phase: "discover", Gate: auto, ArgvBuilder: "subfinder.passive", Parser: "parseSubfinderJSON", Consumer: "asset-store", Budget: FlowBudget{RateClass: "passive", TimeoutS: 300}},
			{ID: "subfinder.all-sources-deep", Title: "All sources, yield thin or keys present", Phase: "discover", Gate: auto, ArgvBuilder: "subfinder.passive", Parser: "parseSubfinderJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"yield.thin"}}, Budget: FlowBudget{RateClass: "passive", TimeoutS: 900}},
		}},
		{Tool: "dnsx", Platform: "either", Flows: []ToolFlow{
			{ID: "dnsx.resolve-gate", Title: "Resolve + wildcard filter", Phase: "discover", Gate: auto, ArgvBuilder: "dnsx.resolve", Parser: "parseDnsxJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.candidate"}}, Budget: FlowBudget{TimeoutS: 300}},
			{ID: "dnsx.cname-takeover-map", Title: "CNAME retention for takeover lane", Phase: "discover", Gate: auto, ArgvBuilder: "dnsx.resolve", Parser: "parseDnsxJSON", Consumer: "hunter:H32", Preconditions: FlowPreconditions{Signals: []string{"host.resolved"}}, Budget: FlowBudget{TimeoutS: 300}},
		}},
		{Tool: "httpx", Platform: "either", Flows: []ToolFlow{
			{ID: "httpx.live-fingerprint", Title: "Live host + tech fingerprint gate", Phase: "discover", Gate: auto, ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.resolved"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 600}},
			{ID: "httpx.auth-delta", Title: "Authenticated probe, auth vs unauth delta", Phase: "discover", Gate: auto, ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON", Consumer: "hunter:H01", Preconditions: FlowPreconditions{Signals: []string{"host.live"}, Auth: "own-session"}, Budget: FlowBudget{MaxRequests: 500, TimeoutS: 300}, Evidence: FlowEvidence{Record: "counts", SecretHandling: "never-record"}},
		}},
		{Tool: "naabu", Platform: "either", Flows: []ToolFlow{
			{ID: "naabu.top100-sweep", Title: "Top-100 port discovery, non-CDN", Phase: "discover", Gate: auto, ArgvBuilder: "naabu.portSweep", Parser: "parseNaabuJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.resolved"}}, Budget: FlowBudget{MaxRequests: 10000, TimeoutS: 900}},
			{ID: "naabu.full-ports", Title: "Full port scan, named hosts only", Phase: "discover", Gate: "approve:portscan", ArgvBuilder: "naabu.portSweep", Parser: "parseNaabuJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.interesting"}}, Budget: FlowBudget{MaxRequests: 65535, MaxTargets: 3, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "budget-math-precheck"}},
		}},
		{Tool: "nmap", Platform: "either", Flows: []ToolFlow{
			{ID: "nmap.exact-port-version", Title: "Service identity on naabu-open ports (-Pn -sV, XML parse)", Phase: "discover", Gate: auto, ArgvBuilder: "nmap.serviceVersion", Parser: "parseNmapXML", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"port.open"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 900}},
			{ID: "nmap.scripted-service", Title: "Named NSE scripts on named service", Phase: "hunt", Gate: "approve:portscan", ArgvBuilder: "nmap.serviceVersion", Parser: "parseNmapXML", Consumer: "candidate:service-exposure", Preconditions: FlowPreconditions{Signals: []string{"port.open"}}, Budget: FlowBudget{MaxRequests: 500, MaxTargets: 5, TimeoutS: 900}, Evidence: FlowEvidence{Control: "named-scripts-only"}},
			{ID: "nmap.udp-service", Title: "UDP service check on SRV hint", Phase: "discover", Gate: "approve:portscan", ArgvBuilder: "nmap.serviceVersion", Parser: "parseNmapXML", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"dns.srv-hint"}}, Budget: FlowBudget{MaxRequests: 200, MaxTargets: 3, TimeoutS: 900}, Evidence: FlowEvidence{Control: "top20-udp-only"}},
		}},
		{Tool: "katana", Platform: "either", Flows: []ToolFlow{
			{ID: "katana.standard-unauth", Title: "Standard unauth crawl, fqdn scope", Phase: "discover", Gate: auto, ArgvBuilder: "katana.crawl", Parser: "parseKatanaJSONL", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}, Budget: FlowBudget{MaxRequests: 5000, TimeoutS: 900}},
			{ID: "katana.auth-recrawl", Title: "Authenticated re-crawl, interesting host only", Phase: "discover", Gate: auto, ArgvBuilder: "katana.crawl", Parser: "parseKatanaJSONL", Consumer: "hunter:H01", Preconditions: FlowPreconditions{Signals: []string{"host.live"}, Auth: "own-session"}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 900}, Evidence: FlowEvidence{Record: "counts", SecretHandling: "never-record", Control: "state-changing-link-denylist"}},
			{ID: "katana.headless-spa", Title: "Headless SPA crawl when standard yields ~0", Phase: "discover", Gate: auto, ArgvBuilder: "katana.crawl", Parser: "parseKatanaJSONL", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"surface.spa"}}, Budget: FlowBudget{MaxRequests: 1000, MaxTargets: 1, TimeoutS: 900}},
		}},
		{Tool: "ffuf", Platform: "either", Flows: []ToolFlow{
			{ID: "ffuf.content-precision", Title: "Precision content fuzz, stack-matched wordlist", Phase: "hunt", Gate: auto, ArgvBuilder: "ffuf.contentFuzz", Parser: "parseFfufJSON", Consumer: "candidate:exposed-path", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}, Budget: FlowBudget{MaxRequests: 5000, TimeoutS: 900}, Evidence: FlowEvidence{Control: "catchall-calibration"}},
			{ID: "ffuf.param-fuzz", Title: "Parameter value fuzz on selected endpoint", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "ffuf.contentFuzz", Parser: "parseFfufJSON", Consumer: "candidate:param-behaviour", Preconditions: FlowPreconditions{Signals: []string{"endpoint.param:any"}}, Budget: FlowBudget{MaxRequests: 1000, TimeoutS: 600}, Evidence: FlowEvidence{Control: "benign-value-baseline"}},
			{ID: "ffuf.vhost", Title: "Vhost discovery via Host header", Phase: "hunt", Gate: auto, ArgvBuilder: "ffuf.contentFuzz", Parser: "parseFfufJSON", Consumer: "asset-store", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 600}, Evidence: FlowEvidence{Control: "random-vhost-control"}},
		}},
		{Tool: "arjun", Platform: "either", Flows: []ToolFlow{
			{ID: "arjun.hidden-params", Title: "Hidden parameter discovery, chunk anomaly", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "arjun.paramMine", Parser: "parseArjunJSON", Consumer: "candidate:hidden-param", Preconditions: FlowPreconditions{Signals: []string{"endpoint.selected"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 900}, Evidence: FlowEvidence{Control: "stable-baseline-required"}},
			{ID: "arjun.json-body-params", Title: "JSON body parameter mining, API surface", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "arjun.paramMine", Parser: "parseArjunJSON", Consumer: "candidate:hidden-param", Preconditions: FlowPreconditions{Signals: []string{"surface.api"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 900}, Evidence: FlowEvidence{Control: "stable-baseline-required"}},
		}},
		{Tool: "nuclei", Platform: "either", Flows: []ToolFlow{
			{ID: "nuclei.tech-shard", Title: "Tech-routed template shard, etags intrusive/dos/fuzz/bruteforce/default-login", Phase: "hunt", Gate: auto, ArgvBuilder: "nuclei.shard", Parser: "parseNucleiJSONL", Consumer: "candidate:template-match", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}, Budget: FlowBudget{MaxRequests: 5000, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "template-count-ledger"}},
			{ID: "nuclei.exposure-shard", Title: "Exposure/misconfig shard, info severity split", Phase: "hunt", Gate: auto, ArgvBuilder: "nuclei.shard", Parser: "parseNucleiJSONL", Consumer: "candidate:exposure", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}, Budget: FlowBudget{MaxRequests: 3000, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "template-count-ledger"}},
			{ID: "nuclei.dast-fuzz", Title: "DAST/fuzz templates on ranked params", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "nuclei.shard", Parser: "parseNucleiJSONL", Consumer: "candidate:dast-match", Preconditions: FlowPreconditions{Signals: []string{"endpoint.param:any"}}, Budget: FlowBudget{MaxRequests: 2000, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "benign-control-reprobe"}},
		}},
		{Tool: "dalfox", Platform: "either", Flows: []ToolFlow{
			{ID: "dalfox.reflected-ranked", Title: "Context-aware XSS on ranked reflecting params (version-probed argv)", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "dalfox.xssScan", Parser: "parseDalfoxJSON", Consumer: "candidate:xss", Preconditions: FlowPreconditions{Signals: []string{"endpoint.reflecting"}}, Budget: FlowBudget{MaxRequests: 1000, TimeoutS: 900}, Evidence: FlowEvidence{Control: "random-canary-no-reflection"}},
			{ID: "dalfox.blind-oast", Title: "Blind XSS with per-payload OAST token", Phase: "hunt", Gate: "approve:payloads", ArgvBuilder: "dalfox.xssScan", Parser: "parseDalfoxJSON", Consumer: "candidate:blind-xss", Preconditions: FlowPreconditions{Signals: []string{"endpoint.stored-surface", "oast.ready"}}, Budget: FlowBudget{MaxRequests: 200, TimeoutS: 900}, Evidence: FlowEvidence{Control: "per-payload-token"}},
			{ID: "dalfox.dom-verify", Title: "DOM execution verification hand-off", Phase: "validate", Gate: "approve:payloads", ArgvBuilder: "dalfox.xssScan", Parser: "parseDalfoxJSON", Consumer: "hunter:H16", Preconditions: FlowPreconditions{Signals: []string{"candidate:xss"}}, Budget: FlowBudget{MaxRequests: 100, TimeoutS: 600}, Evidence: FlowEvidence{Control: "headless-execution-required"}},
		}},
		{Tool: "sqlmap", Platform: "wsl", Flows: []ToolFlow{
			{ID: "sqlmap.detect-benign", Title: "SQLi detection, technique/level/risk discipline, benign first", Phase: "hunt", Gate: "approve:exploit", ArgvBuilder: "sqlmap.detect", Parser: "parseSqlmapLog", Consumer: "candidate:sqli", Preconditions: FlowPreconditions{Signals: []string{"endpoint.param:id"}}, Budget: FlowBudget{MaxRequests: 500, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "boolean-differential-control"}},
			{ID: "sqlmap.blind-confirm", Title: "Blind confirm after hunter signal1, own-object row only", Phase: "validate", Gate: "approve:exploit", ArgvBuilder: "sqlmap.detect", Parser: "parseSqlmapLog", Consumer: "candidate:sqli-confirmed", Preconditions: FlowPreconditions{Signals: []string{"candidate:sqli"}}, Budget: FlowBudget{MaxRequests: 300, TimeoutS: 1800}, Evidence: FlowEvidence{Control: "no-dump-no-stacked"}},
		}},
		{Tool: "gitleaks", Platform: "either", Flows: []ToolFlow{
			{ID: "gitleaks.dir-scan", Title: "Staged artefact dir scan, redact always (verb-probed)", Phase: "offline", Gate: auto, ArgvBuilder: "gitleaks.scan", Parser: "parseGitleaksJSON", Consumer: "candidate:secret", Preconditions: FlowPreconditions{Signals: []string{"file.staged:repo"}}, Budget: FlowBudget{Offline: true, TimeoutS: 600}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only"}},
			{ID: "gitleaks.git-history", Title: "Git history scan, per-root staging", Phase: "offline", Gate: auto, ArgvBuilder: "gitleaks.scan", Parser: "parseGitleaksJSON", Consumer: "candidate:secret", Preconditions: FlowPreconditions{Signals: []string{"file.staged:git"}}, Budget: FlowBudget{Offline: true, TimeoutS: 900}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only"}},
			{ID: "gitleaks.stdin-bundle", Title: "JS bundle stdin scan, dedup by secret hash", Phase: "offline", Gate: auto, ArgvBuilder: "gitleaks.scan", Parser: "parseGitleaksJSON", Consumer: "candidate:secret", Preconditions: FlowPreconditions{Signals: []string{"js.bundle"}}, Budget: FlowBudget{Offline: true, TimeoutS: 300}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only"}},
		}},
		{Tool: "trufflehog", Platform: "either", Flows: []ToolFlow{
			{ID: "trufflehog.no-verify-scan", Title: "Detector scan, verification banned by default", Phase: "offline", Gate: auto, ArgvBuilder: "trufflehog.scan", Parser: "parseTrufflehogJSON", Consumer: "candidate:secret", Preconditions: FlowPreconditions{Signals: []string{"file.staged:repo"}}, Budget: FlowBudget{Offline: true, TimeoutS: 900}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only", Control: "no-verification-asserted"}},
			{ID: "trufflehog.verify-secret", Title: "Live secret verification, own explicit decision only", Phase: "validate", Gate: "approve:verify-secret", ArgvBuilder: "trufflehog.scan", Parser: "parseTrufflehogJSON", Consumer: "candidate:secret-verified", Preconditions: FlowPreconditions{Signals: []string{"candidate:secret"}}, Budget: FlowBudget{MaxRequests: 20, TimeoutS: 300}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only", Control: "own-secret-only"}},
		}},
		{Tool: "interactsh-client", Platform: "either", Flows: []ToolFlow{
			{ID: "interactsh-client.token-watch", Title: "Per-payload token callback watch", Phase: "hunt", Gate: auto, ArgvBuilder: "interactsh.watch", Parser: "parseInteractshJSON", Consumer: "candidate:oast-callback", Preconditions: FlowPreconditions{Signals: []string{"oast.ready"}}, Budget: FlowBudget{TimeoutS: 1800}, Evidence: FlowEvidence{Control: "per-payload-token"}},
			{ID: "interactsh-client.dns-only", Title: "DNS-only callback variant", Phase: "hunt", Gate: auto, ArgvBuilder: "interactsh.watch", Parser: "parseInteractshJSON", Consumer: "candidate:oast-callback", Preconditions: FlowPreconditions{Signals: []string{"oast.ready"}}, Budget: FlowBudget{TimeoutS: 1800}, Evidence: FlowEvidence{Control: "per-payload-token"}},
		}},
		{Tool: "hydra", Platform: "wsl", Flows: []ToolFlow{
			{ID: "hydra.default-cred-spray", Title: "Default-cred spray, non-HTTP login service, shared attempt ceiling", Phase: "hunt", Gate: "approve:bruteforce", ArgvBuilder: "hydra.spray", Parser: "parseHydraJSON", Consumer: "candidate:weak-credential", Preconditions: FlowPreconditions{Signals: []string{"port.login-service"}}, Budget: FlowBudget{RateClass: "credential", MaxRequests: 200, MaxTargets: 3, TimeoutS: 180, ParallelismCap: 2}, Evidence: FlowEvidence{Record: "username-only", SecretHandling: "never-record", Control: "lockout-signal-abort"}},
		}},
		{Tool: "hashcat", Platform: "either", Flows: []ToolFlow{
			{ID: "hashcat.own-hash-strength", Title: "Offline own-hash strength check, staged provenance only", Phase: "offline", Gate: "approve:offline-crack", ArgvBuilder: "hashcat.crack", Parser: "parseHashcatPotfile", Consumer: "evidence", Preconditions: FlowPreconditions{Signals: []string{"file.staged:hashfile"}}, Budget: FlowBudget{Offline: true, TimeoutS: 1800}, Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "never-record", Control: "own-hash-provenance"}},
		}},
		{Tool: "burpsuite", Platform: "wsl", Flows: []ToolFlow{
			{ID: "burpsuite.manual-proxy", Title: "Human-in-loop proxy, session capture hash-only", Phase: "manual", Gate: FlowGateManual, ArgvBuilder: "manual.taskCard", Parser: "parseManualImport", Consumer: "evidence", ManualReason: "gui-interactive", Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "never-record"}},
		}},
	}}
	appendLaneASeed(reg)
	appendLaneBDSeed(reg)
	appendLaneN4Seed(reg)
	return reg
}
