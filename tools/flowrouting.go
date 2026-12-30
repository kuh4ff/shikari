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
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// FlowGate classes. Approve gates carry a class suffix:
// "approve:payloads", "approve:bruteforce", ...
const (
	FlowGateAuto   = "auto"
	FlowGateManual = "manual"
)

// validApproveGate reports whether gate is approve:<class>
// with the validator's class charset ([a-z0-9-], non-empty).
// NEXT36: decideFlow aur bridge dono pehle sirf
// "approve:" prefix dekhte the, baaki har gate (typo
// "approve", "auto-typo", "") chupke se auto ban jata tha
// -- approve typo ka matlab bina approval run. Validator
// JSON load par reject karta hai, par seed registry code
// se banta hai aur SelectFlows/BridgeVariants registry
// seedha lete hain, isliye dono side ab fail-closed hain.
func validApproveGate(gate string) bool {
	if !strings.HasPrefix(gate, "approve:") {
		return false
	}
	class := strings.TrimPrefix(gate, "approve:")
	if class == "" {
		return false
	}
	for _, r := range class {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// approveContractGap names why an approve:<class> flow breaks
// the validator's approve contract (bounded max_requests or
// offline, plus an evidence control), or "" when it holds.
// NEXT37: validator JSON load par reject karta tha, par seed
// registry code se banta hai aur SelectFlows/BridgeVariants/
// BuildFlowArgv registry seedha lete hain -- unbounded ya
// control-bina approve flow approval milte hi select/mint/
// build ho jata tha. Teeno side ab fail-closed hain; approval
// contract ki kami ko cure nahi karta. Seed me aisa flow 0
// hai (test-pin), census asar 0.
func approveContractGap(f ToolFlow) string {
	if !validApproveGate(f.Gate) {
		return ""
	}
	if f.Budget.MaxRequests <= 0 && !f.Budget.Offline {
		return "unbounded"
	}
	if strings.TrimSpace(f.Evidence.Control) == "" {
		return "no-control"
	}
	return ""
}

// flowBudgetGap names a negative declared budget bound, or
// "" when every bound is >= 0. NEXT39: validator JSON load
// par negative bound reject karta tha, par seed registry
// code se banta hai aur runtime har side use alag-alag
// ignore karta tha -- decideFlow me negative MaxRequests/
// TimeoutS score ko inflate kar deta tha (cost negative,
// probe me score 201), bridge MaxJobs default 20 par gir
// jata tha aur DeriveFlowBudget declared ceiling ko
// estimate se badal deta tha. Ek hi sach: negative bound
// wala flow named blocked hai har side, approval use cure
// nahi karta. Seed me negative 0 hai (test-pin).
func flowBudgetGap(f ToolFlow) string {
	switch {
	case f.Budget.MaxRequests < 0:
		return "max-requests-negative"
	case f.Budget.MaxTargets < 0:
		return "max-targets-negative"
	case f.Budget.TimeoutS < 0:
		return "timeout-negative"
	case f.Budget.ParallelismCap < 0:
		return "parallelism-negative"
	// NEXT44 ceiling runtime parity: NEXT43 budget
	// ceiling sirf validator par tha -- seed registry
	// code se banta hai aur Select/Derive/Validate/
	// Parse/Bridge 1e9 budget ko selected/derived
	// kar dete the (probe: score -2.6M ke saath
	// selected, timeout 1e9 derived). Wahi ceiling
	// ab ek hi helper me hai, har runtime side
	// fail-closed hai. Seed max req 65535/timeout
	// 1800/par 2/targets 5 hai, census asar 0.
	case f.Budget.MaxRequests > 10000000:
		return "max-requests-unbounded"
	case f.Budget.MaxTargets > 1000000:
		return "max-targets-unbounded"
	case f.Budget.TimeoutS > 604800:
		return "timeout-unbounded"
	case f.Budget.ParallelismCap > 1024:
		return "parallelism-unbounded"
	}
	return ""
}

// validConsumer reports whether consumer is one of the
// validator's kinds: asset-store | evidence |
// candidate:<class> | hunter:<id> | none:<reason> (suffix
// non-blank). NEXT38: consumer typo ("assetstore",
// "candidate:", "") pehle ledger me select ho jata tha,
// bridge me Produces nil ban jata tha aur argv/parse bhi
// chal jata tha -- output kahin nahi jata tha, par run
// coverage me ginna jata tha. Validator JSON load par
// reject karta hai, seed registry code se banta hai.
func validConsumer(consumer string) bool {
	switch {
	case consumer == "asset-store" || consumer == "evidence":
		return true
	case strings.HasPrefix(consumer, "candidate:"):
		return strings.TrimSpace(strings.TrimPrefix(consumer, "candidate:")) != ""
	case strings.HasPrefix(consumer, "hunter:"):
		return strings.TrimSpace(strings.TrimPrefix(consumer, "hunter:")) != ""
	case strings.HasPrefix(consumer, "none:"):
		return strings.TrimSpace(strings.TrimPrefix(consumer, "none:")) != ""
	}
	return false
}

// flowShapeGap names a phase/consumer/platform shape typo
// on a NON-manual flow, or "" when the shape holds.
// platform "" means "not known at this call site" (argv/
// parser side, jahan set nahi milta) aur valid bhi hai
// (validator ka "" = unspecified), isliye platform check
// sirf tab hota hai jab caller asal set platform de --
// uske liye platformKnown alag se aata hai. Phase manual
// + gate non-manual bhi shape jhooth hai: task-card phase
// auto argv nahi ban sakta. NEXT37 ne ye class named
// candidate chhodi thi; NEXT38 ledger+bridge+argv+parser
// chaaro side fail-closed hai. Seed me shape gap 0 hai
// (test-pin), census asar 0.
func flowShapeGap(f ToolFlow, platform string, platformKnown bool) (string, string) {
	if !validFlowPhases[f.Phase] {
		return "phase-invalid", "phase " + f.Phase +
			" invalid (discover|hunt|validate|report|offline|manual only)"
	}
	if f.Phase == "manual" && f.Gate != FlowGateManual {
		return "phase-invalid", "phase manual with gate " + f.Gate +
			" (manual phase is a task card, never auto argv)"
	}
	// NEXT45 phase/budget parity: phase offline par
	// Budget.Offline false validate/select clean tha
	// (probe) -- DeriveFlowBudget phase ko offline
	// padhta tha, approveContractGap budget ko, dono
	// sach ek saath nahi. Seed phase-offline 64 flow
	// sab offline=true hain (probe), census asar 0.
	if f.Phase == "offline" && !f.Budget.Offline {
		return "phase-invalid", "phase offline without offline budget (phase/budget ek hi sach)"
	}
	// NEXT45 title ceiling: 10000-char title validate
	// clean tha (probe) -- journal/report splice
	// bloat hai. Seed title max 90 hai (probe),
	// ceiling usse kahin upar hai.
	if len(f.Title) > 512 {
		return "title-invalid", "title exceeds 512 chars (journal splice bloat)"
	}
	// NEXT48 registry runtime parity agla roop:
	// validator-only sach runtime par fail-open tha
	// (probe sab select clean) -- title/control/
	// manual_reason control-char (newline splice),
	// manual_reason non-manual gate par,
	// manual.taskCard auto gate par, secret+raw
	// record, superseded_by khud par, aur flow id
	// suffix "bad id" shape. Seed sab valid hai
	// (probe 0 bad, census asar 0). Title-empty/
	// builder/parser-unknown select-side hai
	// (decideFlow), parser minimal-fixture sach
	// waisa hi rehta hai.
	for _, txt := range []string{f.Title, f.ManualReason, f.Evidence.Control} {
		for _, r := range txt {
			if r < 0x20 || r == 0x7f {
				return "title-invalid", "title/manual_reason/control carries a control character (journal splice)"
			}
		}
	}
	if f.Gate != FlowGateManual && f.ManualReason != "" {
		return "gate-invalid", "manual_reason on non-manual gate " + f.Gate
	}
	if f.ArgvBuilder == "manual.taskCard" && f.Gate != FlowGateManual {
		return "gate-invalid", "manual.taskCard builder requires manual gate, got " + f.Gate
	}
	if f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none" &&
		f.Evidence.Record == "raw" {
		return "evidence-invalid", "secret-bearing flow may not record raw"
	}
	if f.SupersededBy != "" && f.SupersededBy == f.ID {
		return "superseded-invalid", "superseded_by itself"
	}
	if i := strings.Index(f.ID, "."); i >= 0 &&
		!flowIDSuffixRe.MatchString(f.ID[i+1:]) {
		return "id-invalid", "flow id " + f.ID +
			" suffix must match [a-z0-9][a-z0-9_-]*"
	}
	// Duplicate precondition yahan nahi hai: NEXT38
	// sach me runtime score dedup + validator reject
	// dono pin hain (dup selected, score barabar) --
	// pehle bada targeted set usi pin par fail hua,
	// dup roop waisa rakha, chhupa nahi.
	if !validConsumer(f.Consumer) {
		return "consumer-invalid", "consumer " + f.Consumer +
			" invalid (asset-store|evidence|candidate:<class>|hunter:<id>|none:<reason> only)"
	}
	// NEXT47 registry runtime parity: validator-only
	// sach runtime par fail-open tha (probe sab select
	// clean) -- consumer class "../evil", signal
	// "../evil"/"Host.Live", auth/record/secret/
	// rate_class enum typo aur control 10000-char.
	// Seed registry code se banta hai, isliye wahi
	// validator sach flowShapeGap me hai: select/
	// argv/parser/audit chaaro fail-closed, census
	// asar 0 (seed sab valid, test-pin).
	for _, pfx := range []string{"candidate:", "hunter:", "none:"} {
		if strings.HasPrefix(f.Consumer, pfx) &&
			!flowConsumerClassRe.MatchString(strings.TrimPrefix(f.Consumer, pfx)) {
			return "consumer-invalid", "consumer " + f.Consumer +
				" class must match [A-Za-z0-9][A-Za-z0-9_-]*"
		}
	}
	if len(f.Evidence.Control) > 256 || len(f.ManualReason) > 256 {
		return "evidence-invalid", "evidence control/manual_reason exceeds 256 chars (journal splice bloat)"
	}
	// Auth typo yahan nahi hai: NEXT35/36 sach me wo
	// blocked:no-session:<typo> + bridge session
	// ExtraGate se pehle se fail-closed hai, reason
	// pin waisa hi rehta hai.
	switch f.Evidence.Record {
	case "", "counts", "hash-only", "username-only", "raw":
	default:
		return "evidence-invalid", "evidence record " + f.Evidence.Record + " invalid"
	}
	switch f.Evidence.SecretHandling {
	case "", "none", "never-record", "hash-only", "vault-only":
	default:
		return "evidence-invalid", "secret_handling " + f.Evidence.SecretHandling + " invalid"
	}
	switch f.Budget.RateClass {
	case "", "active", "passive", "credential", "bruteforce":
	default:
		return "rate-class-invalid", "rate_class " + f.Budget.RateClass + " invalid"
	}
	for _, group := range [][]string{f.Preconditions.Signals,
		f.Preconditions.Tech, f.Preconditions.ParamClass,
		f.Preconditions.Inputs, f.Preconditions.Keys} {
		for _, e := range group {
			// Blank entry NEXT36 signal-absent pin
			// hai, waisa hi rehta hai.
			if strings.TrimSpace(e) != "" && !flowSignalRe.MatchString(e) {
				return "signal-invalid", "precondition entry " + e +
					" is not a signal shape (never matches a producer signal)"
			}
		}
	}
	// NEXT46 registry parity: rate_class credential/
	// bruteforce gate auto ke saath validate/select
	// clean tha (probe dono) -- credential kaam bina
	// approve chal jata tha, rate cap 1 hona approval
	// nahi hai. Seed credential sirf hydra
	// approve:bruteforce par hai (probe), bruteforce
	// rate_class seed me 0 hai. Manual task card
	// waisa hi sach hai (run nahi hota).
	if (f.Budget.RateClass == "credential" ||
		f.Budget.RateClass == "bruteforce") &&
		f.Gate != FlowGateManual && !validApproveGate(f.Gate) {
		return "gate-invalid", "rate_class " + f.Budget.RateClass +
			" requires approve gate, got " + f.Gate + " (credential work bina approve kabhi nahi)"
	}
	// NEXT46: consumer none live phase (hunt/discover)
	// gate auto ke saath select ho jata tha (probe) --
	// output kahin nahi jata, par live run coverage
	// me ginna jata tha. Seed none non-manual sirf
	// gpg offline infrastructure hai (probe); offline/
	// manual none waisa hi sach hai.
	if strings.HasPrefix(f.Consumer, "none:") &&
		f.Gate != FlowGateManual && f.Phase != "offline" &&
		!f.Budget.Offline {
		return "consumer-invalid", "consumer " + f.Consumer +
			" on live phase " + f.Phase + " (output nowhere, live run jhooth hai)"
	}
	if platformKnown && !validFlowPlatforms[platform] {
		return "platform-invalid", "platform " + platform +
			" invalid (wsl|either|native only)"
	}
	return "", ""
}

// flowGateGap is the execution-side gate check shared by
// BuildFlowArgv, ValidateFlowArgv and DangerousFlowArgvCheck
// (manual handled by each caller, detail wording differs).
// NEXT37: NEXT36 ne ledger+bridge gate-typo band kiya tha,
// par teeno execution check sirf "approve:" prefix dekhte
// the -- gate "approve" (bina class) / "auto-typo" / ""
// argv build/validate/exec teeno me auto ban jata tha, aur
// nuclei.shard par intrusive-etags exclusion aur
// trufflehog.scan par --no-verification bhi Gate==auto par
// hai, isliye typo intrusive/verification argv bhi khol
// deta tha. Approve-contract bhi yahi fail-closed hai.
// Returns (kind, detail), both "" when the gate holds.
func flowGateGap(f ToolFlow, approvals map[string]bool) (string, string) {
	if f.Gate != FlowGateAuto && !validApproveGate(f.Gate) {
		return "gate-invalid", "gate " + f.Gate +
			" invalid (auto/approve:<class>/manual only)"
	}
	// NEXT38 shape parity: phase/consumer typo execution
	// side bhi fail-closed hai (ledger/bridge parity).
	if kind, detail := flowShapeGap(f, "", false); kind != "" {
		return kind, detail
	}
	if gap := approveContractGap(f); gap != "" {
		return "approve-contract", "approve flow breaks contract: " + gap
	}
	if gap := flowBudgetGap(f); gap != "" {
		return "budget-invalid", "declared budget bound negative: " + gap
	}
	if validApproveGate(f.Gate) {
		class := strings.TrimPrefix(f.Gate, "approve:")
		if !approvals[class] {
			return "approve-required", "approve:" + class + " not granted"
		}
	}
	return "", ""
}

// validConfidence reports whether a confidence value (signal
// confidence or MinConfidence threshold) is inside the
// declared 0..1 contract. NEXT37: NaN threshold decideFlow
// me chupke se disable ho jata tha (conf < NaN hamesha
// false) aur NaN signal confidence MinConfidence 0.8 ko bhi
// pass kar deta tha; negative/>1 values bhi waisa hi
// fail-open the. Validator threshold range check karta hai,
// par signal values producer se aati hain aur registry code
// se banta hai, isliye ledger dono side fail-closed hai.
func validConfidence(v float64) bool {
	return !math.IsNaN(v) && v >= 0 && v <= 1
}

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
	// NEXT41 loader sach (catalog parity): BOM wala
	// document load nahi hota tha, duplicate key last-
	// wins chupke se gir jata tha, aur null/empty-sets
	// document khaali registry ban jata tha bina naam ke
	// (probe teeno).
	data = stripJSONBOM(data)
	if err := checkDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("flow registry: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var reg FlowRegistry
	if err := dec.Decode(&reg); err != nil {
		return nil, fmt.Errorf("flow registry: %w", err)
	}
	// NEXT37: pehle document ke baad ka trailing data chupke
	// se ignore ho jata tha -- dusra document/garbage load
	// me dikhta hi nahi tha. Strict loader ka matlab hai
	// pura input ek hi document ho.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("flow registry: trailing data after document")
	}
	if len(reg.Sets) == 0 {
		return nil, fmt.Errorf("flow registry: no sets declared (null/empty document is broken, not a valid registry)")
	}
	// NEXT42 loader parity: dir loader empty-tool set
	// NEXT41 se reject karta tha, JSON document wala
	// empty/duplicate (case-insensitive) tool set load
	// ho jata tha (probe teeno) -- validator baad me
	// pakadta tha, loader sach aadha tha.
	seenTool := map[string]bool{}
	for _, set := range reg.Sets {
		if strings.TrimSpace(set.Tool) == "" {
			return nil, fmt.Errorf("flow registry: set with empty tool")
		}
		// NEXT43 loader parity: zero-flow set JSON/dir
		// loader se load ho jata tha (probe), validator
		// baad me pakadta tha -- NEXT42 empty-tool
		// wala hi aadha sach. Loader par named reject.
		if len(set.Flows) == 0 {
			return nil, fmt.Errorf("flow registry: tool %q declares zero flows", set.Tool)
		}
		if seenTool[strings.ToLower(set.Tool)] {
			return nil, fmt.Errorf("flow registry: duplicate tool set %q", set.Tool)
		}
		seenTool[strings.ToLower(set.Tool)] = true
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
		// NEXT41: .JSON (Windows-authored) chupke se
		// ignore ho jata tha aur khaali dir khaali
		// registry deta tha (probe) -- missing dir
		// error tha, khaali dir silent tha.
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("flow registry dir %s: no .json flow files (empty registry dir is broken, not a valid registry)", dir)
	}
	sort.Strings(names)
	reg := &FlowRegistry{}
	seenTool := map[string]string{}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("flow registry %s: %w", name, err)
		}
		data = stripJSONBOM(data)
		if err := checkDuplicateJSONKeys(data); err != nil {
			return nil, fmt.Errorf("flow registry %s: %w", name, err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var set ToolFlowSet
		if err := dec.Decode(&set); err != nil {
			return nil, fmt.Errorf("flow registry %s: %w", name, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("flow registry %s: trailing data after document", name)
		}
		if strings.TrimSpace(set.Tool) == "" {
			return nil, fmt.Errorf("flow registry %s: set with empty tool", name)
		}
		if len(set.Flows) == 0 {
			return nil, fmt.Errorf("flow registry %s: tool %q declares zero flows", name, set.Tool)
		}
		// NEXT42: do file ek hi tool (case-insensitive)
		// declare karein to dusra set chupke se jud
		// jata tha (JSON loader wala hi sach).
		if prev, dup := seenTool[strings.ToLower(set.Tool)]; dup {
			return nil, fmt.Errorf("flow registry %s: duplicate tool set %q (already in %s)", name, set.Tool, prev)
		}
		seenTool[strings.ToLower(set.Tool)] = name
		reg.Sets = append(reg.Sets, set)
	}
	return reg, nil
}

var (
	flowIDSuffixRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	flowConsumerClassRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	flowSignalRe        = regexp.MustCompile(`^[a-z0-9]+(?:[.:_-][a-z0-9]+)*$`)
)

var validFlowPhases = map[string]bool{
	"discover": true, "hunt": true, "validate": true,
	"report": true, "offline": true, "manual": true,
}

var validFlowPlatforms = map[string]bool{
	"": true, "wsl": true, "either": true, "native": true,
}

// versionFloorInvalid is the shared exact-token
// sach for validator + select (NEXT53): khaali
// floor sach hai, warna catalog version wala hi
// shape hai -- single token, <=64, float naam
// nahi, .. / trailing dot-dash / slash-query-
// fragment-userinfo wala junk nahi (probe sab
// pehle pass+selected the).
func versionFloorInvalid(floor string) bool {
	if floor == "" {
		return false
	}
	// NEXT54 floor shape parity agla roop:
	// adjacent-separator junk ("v1--2"/"v1++2"/
	// "v1.-2"/"v1-.2"/"v1.+2"/"v1+.2"/"v1.2+")
	// validator pass + select selected the
	// (probe sab) -- catalog version wala
	// shared exact-token helper hi sach hai.
	return strings.ContainsAny(floor, " \t\r\n") ||
		len(floor) > 64 ||
		floatVersionNames[strings.ToLower(floor)] ||
		exactVersionTokenInvalid(floor)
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
		// NEXT41: duplicate tool set case-insensitive
		// bhi hai -- dir loader me Nuclei.json/nuclei.json
		// Windows par ek file hai, catalog naam wala
		// NEXT40 sach registry par bhi.
		if toolsSeen[strings.ToLower(set.Tool)] {
			return fmt.Errorf("flow registry: duplicate tool set %q", set.Tool)
		}
		toolsSeen[strings.ToLower(set.Tool)] = true
		if catalog != nil && !catalog[set.Tool] {
			return fmt.Errorf("flow registry: tool %q not in catalog", set.Tool)
		}
		if !validFlowPlatforms[set.Platform] {
			return fmt.Errorf("flow registry: %s platform %q invalid", set.Tool, set.Platform)
		}
		// NEXT44: version_floor bina jaanch load ho
		// jata tha -- whitespace/control wala floor
		// journal/version tulna me splice jhooth hai.
		// Seed me version_floor khaali hai (probe).
		if strings.ContainsAny(set.VersionFloor, " \t\r\n") {
			return fmt.Errorf("flow registry: %s version_floor %q must be a single token", set.Tool, set.VersionFloor)
		}
		// NEXT46: version_floor 10000-char aur "latest"
		// float dono load ho jate the (probe) -- journal
		// splice bloat aur floor ka matlab hi khatm.
		// Seed version_floor khaali hai (probe).
		// NEXT53 floor shape parity: "v1..2"/"v1."/
		// "v1-"/"../evil"/"v1/2"/"v1?x=1"/"v1#x"/
		// "v1@x"/"v1:x"/"-v1" validator pass +
		// select selected the (probe sab) --
		// catalog version wala exact-token sach
		// floor par adhoora tha. Bina-digit token
		// policy named baki waisa hi hai.
		if versionFloorInvalid(set.VersionFloor) {
			return fmt.Errorf("flow registry: %s version_floor %q must be an exact version token (<=64 chars, never a float name)", set.Tool, set.VersionFloor)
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
	// NEXT41 superseded cycle: a->b->a pehle pass ho jata
	// tha (sirf self-check tha, probe) -- routing record
	// gol ghumta tha, koi asal successor nahi.
	superseded := map[string]string{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.SupersededBy != "" {
				superseded[f.ID] = f.SupersededBy
			}
		}
	}
	for id := range superseded {
		seenChain := map[string]bool{}
		for cur := id; superseded[cur] != ""; cur = superseded[cur] {
			if seenChain[cur] {
				return fmt.Errorf("flow registry: %s superseded_by cycle via %q", id, cur)
			}
			seenChain[cur] = true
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
	// NEXT45 pairing sach dusra pass: core builder /
	// dedicated parser dusre tool ke flow par validate
	// clean tha (probe dono, runtime BuildFlowArgv/
	// ParseFlowOutput wala hi sach). Seed sach: core
	// builder apne tool par (sirf interactsh.watch
	// interactsh-client par), dedicated parser ek hi
	// tool par, parseLaneN4 multi-tool hai (probe).
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if coreArgvBuilders[f.ArgvBuilder] &&
				!strings.HasPrefix(f.ArgvBuilder, strings.ToLower(set.Tool)+".") &&
				!(f.ArgvBuilder == "interactsh.watch" &&
					strings.ToLower(set.Tool) == "interactsh-client") {
				return fmt.Errorf("flow registry: %s core argv_builder %q is not tool %q's builder", f.ID, f.ArgvBuilder, set.Tool)
			}
			if want, dedicated := dedicatedParserTool[f.Parser]; dedicated &&
				!strings.EqualFold(set.Tool, want) {
				return fmt.Errorf("flow registry: %s dedicated parser %q is tool %q's parser, not %q's", f.ID, f.Parser, want, set.Tool)
			}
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
	// NEXT43 shape/budget sach: flow id suffix me
	// space/newline, title/control me newline,
	// consumer class me "../" aur budget 1e9 sab
	// validate clean the (probe) -- journal splice
	// aur approve "bounded" ka jhooth. Seed sach
	// probe: id suffix sab [a-z0-9_-], title control
	// 0, budget max req 65535/timeout 1800/par 2/
	// targets 5. Ceiling seed se kahin upar hai,
	// sirf unbounded-roop rukta hai.
	if suffix := strings.TrimPrefix(f.ID, tool+"."); suffix == "" ||
		!flowIDSuffixRe.MatchString(suffix) {
		return fmt.Errorf("flow registry: flow id %q suffix must match [a-z0-9][a-z0-9_-]*", f.ID)
	}
	for _, txt := range []struct{ name, val string }{
		{"title", f.Title}, {"manual_reason", f.ManualReason},
		{"evidence control", f.Evidence.Control},
	} {
		for _, r := range txt.val {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("flow registry: %s %s carries a control character", f.ID, txt.name)
			}
		}
	}
	if f.Budget.MaxRequests > 10000000 || f.Budget.MaxTargets > 1000000 ||
		f.Budget.TimeoutS > 604800 || f.Budget.ParallelismCap > 1024 {
		return fmt.Errorf("flow registry: %s budget bound is unbounded in effect (req<=10M targets<=1M timeout<=7d par<=1024)", f.ID)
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
	// NEXT45 pairing sach ValidateFlowRegistry ke
	// dusre pass me hai (neeche), taaki cycle/
	// whitespace/duplicate jaisi specific wajah pehle
	// aaye, pairing uske baad.
	// NEXT45 title/control ceiling validator par bhi
	// hai (flowShapeGap title wala hi sach; seed
	// title max 90, control max 44, probe).
	if len(f.Title) > 512 || len(f.Evidence.Control) > 256 {
		return fmt.Errorf("flow registry: %s title/control exceeds ceiling (title<=512 control<=256, journal splice bloat)", f.ID)
	}
	// NEXT46: manual_reason 10000-char validate clean
	// tha (probe) -- title/control wala hi journal
	// splice sach. Seed manual_reason max 61 hai
	// (probe), ceiling 256 hai.
	if len(f.ManualReason) > 256 {
		return fmt.Errorf("flow registry: %s manual_reason exceeds ceiling (<=256, journal splice bloat)", f.ID)
	}
	// NEXT46 rate-class/consumer-none parity validator
	// par bhi hai (flowShapeGap runtime wala hi sach).
	if kind, detail := flowShapeGap(f, "", false); kind == "gate-invalid" ||
		(kind == "consumer-invalid" && strings.HasPrefix(f.Consumer, "none:")) {
		return fmt.Errorf("flow registry: %s %s", f.ID, detail)
	}
	if f.Phase == "offline" && !f.Budget.Offline {
		return fmt.Errorf("flow registry: %s phase offline requires offline budget (phase/budget ek hi sach)", f.ID)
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
	if !validConsumer(f.Consumer) {
		return fmt.Errorf("flow registry: %s consumer %q kind invalid (asset-store|evidence|candidate:<class>|hunter:<id>|none:<reason>)", f.ID, f.Consumer)
	}
	// NEXT43 consumer class sach: "candidate:../evil"
	// aur "candidate:Bad Class" validate clean the
	// (probe) -- class routing key/path jhooth banta
	// tha. Seed class sab [A-Za-z0-9][A-Za-z0-9_-]*
	// hain (hunter:H01 samet, probe).
	// NEXT44: none: class par shape check hi nahi tha
	// -- "none:../evil"/"none:Bad Class" validate
	// clean the (probe). Seed none class sab
	// [a-z-] tukde hain (manual-only, superseded...),
	// wahi consumer-class shape hai.
	for _, pfx := range []string{"candidate:", "hunter:", "none:"} {
		if strings.HasPrefix(f.Consumer, pfx) &&
			!flowConsumerClassRe.MatchString(strings.TrimPrefix(f.Consumer, pfx)) {
			return fmt.Errorf("flow registry: %s consumer %q class must match [A-Za-z0-9][A-Za-z0-9_-]*", f.ID, f.Consumer)
		}
	}
	// NEXT38: phase manual + gate non-manual shape jhooth
	// validator par bhi reject hai (runtime parity
	// flowShapeGap). Ulta (manual gate, discover phase)
	// sach hai: task card kisi bhi phase ka ho sakta hai.
	if f.Phase == "manual" && f.Gate != FlowGateManual {
		return fmt.Errorf("flow registry: %s phase manual requires manual gate, got %q", f.ID, f.Gate)
	}
	// NEXT38: evidence/rate-class enum typo pehle chupke se
	// pass ho jata tha -- Record "raw-typo" ya
	// SecretHandling "never-record-typo" journal contract
	// ko naam se alag kar deta tha, RateClass typo budget
	// derivation me rate 1 par girta tha par registry sach
	// nahi kehta tha. Closed enum, seed values pin.
	switch f.Evidence.Record {
	case "", "counts", "hash-only", "username-only", "raw":
	default:
		return fmt.Errorf("flow registry: %s evidence record %q invalid", f.ID, f.Evidence.Record)
	}
	switch f.Evidence.SecretHandling {
	case "", "none", "never-record", "hash-only", "vault-only":
	default:
		return fmt.Errorf("flow registry: %s secret_handling %q invalid", f.ID, f.Evidence.SecretHandling)
	}
	switch f.Budget.RateClass {
	case "", "active", "passive", "credential", "bruteforce":
	default:
		return fmt.Errorf("flow registry: %s rate_class %q invalid", f.ID, f.Budget.RateClass)
	}
	// NEXT38: blank/duplicate precondition entry validator
	// par reject hai. Runtime dono side fail-closed tha
	// (blank) ya score double-count karta tha (duplicate
	// signal confidence do baar ginna jata tha).
	for _, group := range []struct {
		name    string
		entries []string
	}{
		{"signals", f.Preconditions.Signals},
		{"tech", f.Preconditions.Tech},
		{"param_class", f.Preconditions.ParamClass},
		{"inputs", f.Preconditions.Inputs},
		{"keys", f.Preconditions.Keys},
	} {
		seen := map[string]bool{}
		for _, e := range group.entries {
			if strings.TrimSpace(e) == "" {
				return fmt.Errorf("flow registry: %s %s has a blank entry", f.ID, group.name)
			}
			// NEXT41: "host.live " (trailing space)
			// producer signal se kabhi match hi nahi
			// hota tha -- flow hamesha signal-absent,
			// wajah naam me dikhti nahi thi (probe).
			if e != strings.TrimSpace(e) || strings.ContainsAny(e, " \t\n\r") {
				return fmt.Errorf("flow registry: %s %s entry %q has whitespace (never matches a producer signal)", f.ID, group.name, e)
			}
			// NEXT42: "Host.Live" uppercase entry bhi
			// producer signal se kabhi match nahi hota
			// (seed precondition entry sab lowercase
			// hain, probe) -- whitespace wala hi sach,
			// flow bina wajah signal-absent dikhta tha.
			if e != strings.ToLower(e) {
				return fmt.Errorf("flow registry: %s %s entry %q has uppercase (never matches a producer signal)", f.ID, group.name, e)
			}
			// NEXT43 signal shape sach: "host..live",
			// ".host.live", "host/live" validate
			// clean the (probe) -- producer signal
			// se kabhi match nahi, flow bina wajah
			// signal-absent. Seed signal sab
			// dot/colon/hyphen/underscore jude
			// lowercase tukde hain (probe:
			// endpoint.param:id, file.staged:apk).
			// NEXT44: tech/param_class/inputs entry par
			// shape check hi nahi tha -- "../evil"
			// validate clean tha (probe dono) aur
			// producer signal (tech:<v>/input:<v>) se
			// kabhi match nahi hota tha. Seed me teeno
			// group khaali hain (probe), signal wala
			// hi shape sach hai.
			if !flowSignalRe.MatchString(e) {
				return fmt.Errorf("flow registry: %s %s entry %q is not a signal shape ([a-z0-9] tukde, dot/colon/hyphen/underscore jude)", f.ID, group.name, e)
			}
			if seen[e] {
				return fmt.Errorf("flow registry: %s %s duplicate entry %q", f.ID, group.name, e)
			}
			seen[e] = true
		}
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
		// NEXT44: control " " (sirf space) validator
		// pass kar deta tha par runtime approveContractGap
		// use no-control kehta tha (probe) -- ek hi sach:
		// blank control control nahi hai.
		if strings.TrimSpace(f.Evidence.Control) == "" {
			return fmt.Errorf("flow registry: %s approve gate requires an evidence control", f.ID)
		}
	default:
		return fmt.Errorf("flow registry: %s gate %q invalid", f.ID, f.Gate)
	}
	if f.Evidence.SecretHandling != "" && f.Evidence.SecretHandling != "none" && f.Evidence.Record == "raw" {
		return fmt.Errorf("flow registry: %s secret-bearing flow may not record raw", f.ID)
	}
	if !validConfidence(f.Preconditions.MinConfidence) {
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
// catalogToolNameSet is the cached lowercase catalog
// tool-name set for select-side pairing parity
// (NEXT49, SelectFlows sach). Catalog load fail par
// khaali set hai -- pairing check nahi lagta, baaki
// select sach waisa hi rehta hai.
var catalogToolNameSet = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	if cat, err := DefaultCatalog(); err == nil {
		for _, tool := range cat.Tools {
			out[strings.ToLower(tool.Name)] = true
			// NEXT51: exact naam bhi set me hai
			// (subEX/getJS mixed-case sach), taaki
			// superseded_by case-variant ("DNSX")
			// validator wala hi reject ho, select
			// lower-set se pass na ho (probe).
			out[tool.Name] = true
		}
	}
	return out
})

// catalogExactToolNameSet is exact-case catalog
// names (NEXT51 superseded/tool parity upar).
var catalogExactToolNameSet = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	if cat, err := DefaultCatalog(); err == nil {
		for _, tool := range cat.Tools {
			out[tool.Name] = true
		}
	}
	return out
})

func SelectFlows(reg *FlowRegistry, signals FlowSignals, opts SelectOptions) []FlowDecision {
	var out []FlowDecision
	// NEXT40 nil/dup parity: nil registry panic karta
	// tha (bridge/audit nil-safe the), duplicate flow
	// id dono select ho jate the (validator reject
	// karta hai, seed code se banta hai). Pehla sach,
	// dusra named skipped.
	if reg == nil {
		return out
	}
	seenID := map[string]bool{}
	// NEXT49 registry runtime parity agla roop:
	// validator-only sach select par fail-open tha
	// (probe sab selected) -- duplicate tool set,
	// version_floor float/whitespace, flow id
	// tool-prefix mismatch, core builder dusre
	// tool ka, dedicated parser dusre tool ka,
	// superseded_by dotted-unresolved aur
	// superseded cycle. Seed sab valid hai
	// (validator pass, census asar 0).
	// NEXT50 registry parity agla roop:
	// superseded_by bare unresolved naam
	// ("nope-tool") aur empty tool set
	// (".f1") select ho jate the (probe
	// dono) -- validator dono reject karta
	// hai. Bare naam ab embedded catalog
	// set se verify hai (seed bare sab
	// catalog tool hain: dnsx/gitleaks/
	// katana/unfurl, probe); native-dedup
	// validator wala hi exempt hai.
	flowIDs := map[string]bool{}
	superseded := map[string]string{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			flowIDs[f.ID] = true
			if f.SupersededBy != "" {
				superseded[f.ID] = f.SupersededBy
			}
		}
	}
	cycleID := map[string]bool{}
	for id := range superseded {
		seenChain := map[string]bool{}
		for cur := id; superseded[cur] != ""; cur = superseded[cur] {
			if seenChain[cur] {
				cycleID[id] = true
				break
			}
			seenChain[cur] = true
		}
	}
	seenTool := map[string]bool{}
	catalogTools := catalogToolNameSet()
	catalogExact := catalogExactToolNameSet()
	for _, set := range reg.Sets {
		dupTool := seenTool[strings.ToLower(set.Tool)]
		seenTool[strings.ToLower(set.Tool)] = true
		floorGap := versionFloorInvalid(set.VersionFloor)
		for _, f := range set.Flows {
			d := FlowDecision{Tool: set.Tool, Flow: f}
			switch {
			case set.Tool == "":
				d.Reason = "skipped:tool-invalid:" + f.ID
			// NEXT51 registry parity agla roop:
			// tool " httpx" (space) aur "HTTPX"
			// (case-variant) validator catalog
			// exact par reject karta tha par
			// select selected kar deta tha
			// (probe dono). Catalog tool ka
			// trim/lower roop catalog me ho par
			// exact naam na ho to named blocked;
			// non-catalog fixture tool ("x")
			// NEXT39 pin waisa hi sach hai.
			case catalogTools[strings.ToLower(strings.TrimSpace(set.Tool))] &&
				!catalogExact[set.Tool]:
				d.Reason = "skipped:tool-invalid:" + f.ID
			case seenID[f.ID]:
				d.Reason = "skipped:duplicate-flow-id:" + f.ID
			case dupTool:
				d.Reason = "skipped:duplicate-tool-set:" + set.Tool
			case floorGap:
				d.Reason = "skipped:version-floor-invalid:" + set.Tool
			case !strings.HasPrefix(f.ID, set.Tool+"."):
				d.Reason = "skipped:id-invalid:" + f.ID
			// Pairing sirf asal catalog tool par
			// hai: minimal fixture tool "x" par
			// httpx builder identity hi sach hai
			// (NEXT39/40 pin), asal registry set
			// catalog tool hi hota hai. Non-
			// catalog tool pairing named baki hai,
			// execution side argv0/parser fail-
			// closed waisa hi hai.
			case catalogTools[strings.ToLower(set.Tool)] &&
				coreArgvBuilders[f.ArgvBuilder] &&
				!strings.HasPrefix(f.ArgvBuilder, strings.ToLower(set.Tool)+".") &&
				!(f.ArgvBuilder == "interactsh.watch" &&
					strings.ToLower(set.Tool) == "interactsh-client"):
				d.Reason = "skipped:builder-invalid:" + f.ID
			case catalogTools[strings.ToLower(set.Tool)] && func() bool {
				want, dedicated := dedicatedParserTool[f.Parser]
				return dedicated && !strings.EqualFold(set.Tool, want)
			}():
				d.Reason = "skipped:parser-invalid:" + f.ID
			case cycleID[f.ID] ||
				(f.SupersededBy != "" &&
					f.SupersededBy != "native-dedup" &&
					!flowIDs[f.SupersededBy] &&
					!catalogExact[f.SupersededBy]):
				d.Reason = "skipped:superseded-invalid:" + f.ID
			default:
				d.Selected, d.Score, d.Reason = decideFlow(f, set.Platform, signals, opts)
			}
			seenID[f.ID] = true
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

func decideFlow(f ToolFlow, platform string, signals FlowSignals, opts SelectOptions) (bool, float64, string) {
	if f.Gate == FlowGateManual {
		// NEXT47: manual_reason 10000-char select
		// reason me splice ho jata tha (probe) --
		// validator ceiling wala hi sach.
		if len(f.ManualReason) > 256 {
			return false, 0, "skipped:manual-reason-invalid:" + f.ID
		}
		// NEXT49: manual_reason enum-bahar
		// ("bogus-reason") select reason me
		// skipped:manual:bogus-reason splice ho
		// jata tha (probe) -- validator closed
		// enum wala hi sach, journal ginna
		// jhooth banta tha.
		if head := strings.SplitN(f.ManualReason, ":", 2)[0]; !ManualReasonEnum[head] {
			return false, 0, "skipped:manual-reason-invalid:" + f.ID
		}
		return false, 0, "skipped:manual:" + f.ManualReason
	}
	// NEXT36 gate fail-closed: auto/approve:<class> ke
	// alawa har gate named blocked hai, auto nahi.
	if f.Gate != FlowGateAuto && !validApproveGate(f.Gate) {
		return false, 0, "skipped:gate-invalid:" + f.Gate
	}
	// NEXT48 select parity: title-empty aur
	// unregistered builder/parser validator reject
	// karta tha par SelectFlows selected kar deta
	// tha (probe teeno) -- run coverage me ginna
	// jata tha, argv/parser kabhi banta hi nahi.
	// Parser side unknown-parser status pin waisa
	// hi hai (no-parser-yet), ye sirf select hai.
	if strings.TrimSpace(f.Title) == "" {
		return false, 0, "skipped:title-invalid:" + f.ID
	}
	if !RegisteredArgvBuilders[f.ArgvBuilder] {
		return false, 0, "skipped:builder-invalid:" + f.ID
	}
	if !RegisteredParsers[f.Parser] {
		return false, 0, "skipped:parser-invalid:" + f.ID
	}
	// NEXT38 shape parity: phase/consumer/platform typo
	// ledger me bhi named blocked hai, selected nahi
	// (output kahin nahi jata tha, coverage ginna jata tha).
	if kind, _ := flowShapeGap(f, platform, true); kind != "" {
		return false, 0, "skipped:" + kind + ":" +
			map[string]string{"phase-invalid": f.Phase,
				"consumer-invalid":   f.Consumer,
				"title-invalid":      f.ID,
				"gate-invalid":       f.Gate,
				"evidence-invalid":   f.ID,
				"auth-invalid":       f.Preconditions.Auth,
				"rate-class-invalid": f.Budget.RateClass,
				"signal-invalid":     f.ID,
				"superseded-invalid": f.ID,
				"id-invalid":         f.ID,
				"platform-invalid":   platform}[kind]
	}
	// NEXT37 approve-contract fail-closed: unbounded ya
	// control-bina approve flow approval ke saath bhi select
	// nahi hota (validator wala contract, runtime parity).
	if gap := approveContractGap(f); gap != "" {
		return false, 0, "skipped:approve-contract:" + gap
	}
	if gap := flowBudgetGap(f); gap != "" {
		return false, 0, "skipped:budget-invalid:" + gap
	}
	// NEXT37: invalid MinConfidence (NaN/negative/>1) named
	// blocked hai, chupke se disabled threshold nahi.
	if !validConfidence(f.Preconditions.MinConfidence) {
		return false, 0, "skipped:signal-low-confidence:invalid-threshold"
	}
	// NEXT36: MinConfidence declared par signal ek bhi
	// nahi -- threshold kabhi verify nahi ho sakta, ledger
	// pehle select kar deta tha jabki bridge confidence
	// kind par blocked rehta tha. Dono side fail-closed.
	if f.Preconditions.MinConfidence > 0 &&
		len(f.Preconditions.Signals) == 0 {
		return false, 0, "skipped:signal-low-confidence:none-declared"
	}
	confSum, confN := 0.0, 0
	seenSig := map[string]bool{}
	for _, sig := range f.Preconditions.Signals {
		// NEXT38: duplicate signal ek hi sach hai; do
		// baar ginne se score/confidence double-count
		// hota tha (validator ab reject bhi karta hai).
		if seenSig[sig] {
			continue
		}
		seenSig[sig] = true
		conf, ok := signals[sig]
		if strings.TrimSpace(sig) == "" || !ok {
			// NEXT114: key:<name> signal absent matlab key
			// missing hai, named block wahi purana sach
			// (cloudlist dohra gate, reason ek hi).
			if strings.HasPrefix(sig, "key:") {
				return false, 0, "blocked:key-missing:" +
					strings.TrimPrefix(sig, "key:")
			}
			return false, 0, "skipped:signal-absent:" + sig
		}
		// NEXT37: NaN/out-of-range signal confidence
		// threshold ko pass nahi karta (conf < min NaN par
		// false hota tha, score bhi inflate hota tha).
		if !validConfidence(conf) {
			return false, 0, "skipped:signal-confidence-invalid:" + sig
		}
		if conf < f.Preconditions.MinConfidence {
			return false, 0, "skipped:signal-low-confidence:" + sig
		}
		confSum += conf
		confN++
	}
	// NEXT38: presence-only precondition (tech/param/
	// input/key/session) ki confidence bhi valid honi
	// chahiye -- NaN confidence wala session.own pehle
	// auth gate pass kar deta tha, jabki Signals side
	// NEXT37 se fail-closed tha. Producer value jhooth
	// hai to precondition sach nahi banta.
	for _, tech := range f.Preconditions.Tech {
		conf, ok := signals["tech:"+tech]
		if strings.TrimSpace(tech) == "" || !ok {
			return false, 0, "skipped:tech-absent:" + tech
		}
		if !validConfidence(conf) {
			return false, 0, "skipped:tech-confidence-invalid:" + tech
		}
	}
	for _, pc := range f.Preconditions.ParamClass {
		conf, ok := signals["endpoint.param:"+pc]
		if strings.TrimSpace(pc) == "" || !ok {
			return false, 0, "skipped:param-class-absent:" + pc
		}
		if !validConfidence(conf) {
			return false, 0, "skipped:param-class-confidence-invalid:" + pc
		}
	}
	// NEXT34: Inputs precondition pehle decideFlow aur bridge
	// dono ignore karte the -- declared input bina flow
	// select ho jata tha. Ab fail-closed: input:<name>
	// signal chahiye (producer abhi koi nahi, seed me
	// Inputs 0 hai, isliye census par asar 0).
	for _, in := range f.Preconditions.Inputs {
		conf, ok := signals["input:"+in]
		if strings.TrimSpace(in) == "" || !ok {
			return false, 0, "skipped:input-absent:" + in
		}
		if !validConfidence(conf) {
			return false, 0, "skipped:input-confidence-invalid:" + in
		}
	}
	// NEXT35 auth parity: pehle har auth value session.own
	// par select ho jata tha, jabki bridge own-account/
	// test-account ko session:own-account/session:test-account
	// ExtraGate deta hai jise koi grant hi nahi karta --
	// ledger selected, bridge hamesha blocked, dono sach
	// ek saath nahi ho sakte. Ab ledger bhi wahi distinct
	// signal maangta hai (producer abhi koi nahi, named
	// blocked sach; seed me auth sirf own-session hai,
	// census asar 0). Own-session reason waisa hi exact.
	switch f.Preconditions.Auth {
	case "", "none":
	case "own-session":
		conf, ok := signals["session.own"]
		if !ok {
			return false, 0, "blocked:no-session"
		}
		if !validConfidence(conf) {
			return false, 0, "blocked:session-confidence-invalid"
		}
	default:
		conf, ok := signals["session."+f.Preconditions.Auth]
		if !ok {
			return false, 0, "blocked:no-session:" + f.Preconditions.Auth
		}
		if !validConfidence(conf) {
			return false, 0, "blocked:session-confidence-invalid:" + f.Preconditions.Auth
		}
	}
	for _, key := range f.Preconditions.Keys {
		conf, ok := signals["key:"+key]
		if strings.TrimSpace(key) == "" || !ok {
			return false, 0, "blocked:key-missing:" + key
		}
		if !validConfidence(conf) {
			return false, 0, "blocked:key-confidence-invalid:" + key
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
	if reg == nil {
		return 0, 0, catalogTotal
	}
	// NEXT40 distinct sach: duplicate set/flow id
	// headline count nahi badhata.
	toolsSeen := map[string]bool{}
	flowsSeen := map[string]bool{}
	for _, set := range reg.Sets {
		toolsSeen[set.Tool] = true
		for _, f := range set.Flows {
			flowsSeen[f.ID] = true
		}
	}
	return len(toolsSeen), len(flowsSeen), catalogTotal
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
// 122-hunter Lane C Appendix A table replaces this placeholder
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
