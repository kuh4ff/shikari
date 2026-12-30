// Package planner is the R7 self-thinking hunt planner
// (DESIGN.md §9): it replaces the fixed hunter order with
// hypotheses — per-endpoint testable claims ranked by payoff,
// cross-hunt memory, two-signal validation, and multi-step
// chaining.
//
// v1 is deterministic: no model calls in the hunt path
// (DESIGN §9.3.1). Ranking is a fixed payoff order
// (authz > injection > business logic > API-surface > race,
// Q-R7-1) plus memory-based reordering. The planner decides
// WHAT to test and in what order; the strategy engine decides
// HOW each engine's tool runs (DESIGN §11). The planner adds
// no new gate and removes none (DESIGN §9.5).
package planner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"shikari/core/flow"
	"shikari/core/intercept"
)

// Payoff ranks (DESIGN §9.3, Q-R7-1 — fixed order; the user
// re-ranks if his experience says otherwise). Lower is tested
// first.
const (
	PayoffAuthz      = 1 // BOLA / BFLA
	PayoffInjection  = 2 // blind / differential injection
	PayoffLogic      = 3 // business logic
	PayoffAPISurface = 4 // API-surface
	PayoffRace       = 5 // race / concurrency
)

// Hypothesis classes. The class names the bug family the
// hypothesis tests; Engine names the R-phase engine that
// runs it.
const (
	ClassAuthz      = "authz"
	ClassInjection  = "injection"
	ClassLogic      = "business-logic"
	ClassAPISurface = "api-surface"
	ClassRace       = "race"
)

// Engines (the R-phase that runs a hypothesis of a class).
const (
	EngineR2 = "r2" // authz (BOLA/BFLA replay)
	EngineR3 = "r3" // flow / business logic
	EngineR4 = "r4" // differential / blind detection
	EngineR5 = "r5" // race
	EngineR8 = "r8" // API-surface
)

// Hypothesis statuses (DESIGN §9.3).
const (
	StatusOpen             = "open"
	StatusConfirmed        = "confirmed"
	StatusFalsified        = "falsified"
	StatusDeferredByMemory = "deferred-by-memory"
)

// Hypothesis is one testable claim about one endpoint
// (DESIGN §9.3). A hypothesis without a falsification
// condition is never generated — an unfalsifiable "maybe"
// is not a plan item.
type Hypothesis struct {
	ID            string `json:"id"`
	Endpoint      string `json:"endpoint"` // METHOD + path, e.g. "GET /api/user/123"
	Class         string `json:"class"`
	Param         string `json:"param,omitempty"` // the param the claim is about ("" for endpoint-level)
	Claim         string `json:"claim"`
	Falsification string `json:"falsification"`
	PayoffRank    int    `json:"payoff_rank"`
	Engine        string `json:"engine"`
	Status        string `json:"status"`
	CloseReason   string `json:"close_reason,omitempty"` // why it left "open" (falsified / deferred-by-memory)
	// ProfileScore/ProfileReasons (NEXT127): offline endpoint
	// profile ka score + named wajah. Payoff band ke andar
	// kram isi se banta hai; band kabhi nahi badalta (authz
	// hamesha injection se pehle). Plan-file hypothesis me 0.
	ProfileScore   int      `json:"profile_score,omitempty"`
	ProfileReasons []string `json:"profile_reasons,omitempty"`
	// Families (NEXT133): paramroute bug families is claim
	// ke liye -- budget allocator runner value isi se
	// naapta hai. Plan-file hypothesis me khaali ho sakta hai.
	Families []string `json:"families,omitempty"`
	// ChainEntry (NEXT142): chain-entry hypothesis reserve
	// demand me ginta hai (floor 77), class injection ho tab bhi.
	ChainEntry bool `json:"chain_entry,omitempty"`
	// PatternID (NEXT136): disclosed-bug root-cause pattern
	// library (core/patterns) se aayi hypothesis ka pattern
	// id. Khaali matlab inventory/chain/plan source hai.
	// Pattern match andaza hai, daava nahi -- claim me
	// root-cause wajah + trap + severity ceiling aata hai.
	PatternID string `json:"pattern_id,omitempty"`
}

// HypothesisID is deterministic and stable across runs: the
// first 12 hex chars of sha256(endpoint|class|param). Never
// random, never map-order dependent — the same inventory
// always yields the same plan.
func HypothesisID(endpoint, class, param string) string {
	sum := sha256.Sum256([]byte(endpoint + "|" + class + "|" + param))
	return "hyp-" + hex.EncodeToString(sum[:])[:12]
}

// sortedParamNames returns the param names of a class map in
// sorted order — Go map iteration is random, and hypothesis
// generation must be deterministic (Blueprints R7 §7).
func sortedParamNames(classes map[string]string) []string {
	names := make([]string, 0, len(classes))
	for name := range classes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// paramsOfClass returns the sorted param names whose class is
// the given one.
func paramsOfClass(classes map[string]string, class string) []string {
	var out []string
	for _, name := range sortedParamNames(classes) {
		if classes[name] == class {
			out = append(out, name)
		}
	}
	return out
}

// Generate builds the ranked hypothesis list from the
// recorded inventory (R1 RecordedRequests) and, optionally,
// learned flows. It is a pure function: the same inventory
// always yields the same list, in the same order.
//
// Rules (one hypothesis per endpoint+class+param):
//   - authz (r2, payoff 1): an id-like param on an
//     authenticated endpoint — account B can reach account
//     A's object.
//   - injection (r4, payoff 2): a free-text param — the
//     param is injectable.
//   - business logic (r3, payoff 3): a state-changing
//     endpoint that is a step of a learned flow.
//   - API-surface (r8, payoff 4): an /api/ or /graphql
//     endpoint, or a request with a JSON body.
//   - race (r5, payoff 5): a state-changing endpoint.
//
// Ranking is explicit (payoff rank, then endpoint, then
// id) — never map order. A hypothesis whose falsification
// cannot be stated is not generated.
func Generate(requests []*intercept.RecordedRequest, flows []flow.Flow) []Hypothesis {
	// Flow membership: path -> in a learned flow.
	inFlow := map[string]bool{}
	for _, f := range flows {
		for _, step := range f.Steps {
			inFlow[step.Path] = true
		}
	}

	// Deterministic input order: sort requests by URL, then
	// method, then id.
	sorted := make([]*intercept.RecordedRequest, 0, len(requests))
	sorted = append(sorted, requests...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].URL != sorted[j].URL {
			return sorted[i].URL < sorted[j].URL
		}
		if sorted[i].Method != sorted[j].Method {
			return sorted[i].Method < sorted[j].Method
		}
		return sorted[i].ID < sorted[j].ID
	})

	byID := map[string]Hypothesis{}
	add := func(h Hypothesis) {
		// A hypothesis without a falsification condition is
		// NOT generated.
		if strings.TrimSpace(h.Falsification) == "" {
			return
		}
		h.ID = HypothesisID(h.Endpoint, h.Class, h.Param)
		h.Status = StatusOpen
		byID[h.ID] = h
	}

	for _, req := range sorted {
		if req == nil {
			continue
		}
		endpoint := req.Method + " " + req.Path
		authed := req.AuthRequired || (req.AuthType != "" && req.AuthType != "none")

		// Authz: id-like param + auth. Ranked ABOVE an
		// injection hypothesis for a free-text param on the
		// same endpoint (payoff 1 < 2).
		for _, param := range paramsOfClass(req.ParamClasses, "id-like") {
			if !authed {
				continue
			}
			add(Hypothesis{
				Endpoint:      endpoint,
				Class:         ClassAuthz,
				Param:         param,
				Claim:         fmt.Sprintf("account B can read or write account A's object via %s on %s", param, endpoint),
				Falsification: fmt.Sprintf("account B receives 401/403, or an empty or differing body, when replaying %s with account A's %s value", endpoint, param),
				PayoffRank:    PayoffAuthz,
				Engine:        EngineR2,
			})
		}

		// Injection: one hypothesis per free-text param.
		for _, param := range paramsOfClass(req.ParamClasses, "free-text") {
			add(Hypothesis{
				Endpoint:      endpoint,
				Class:         ClassInjection,
				Param:         param,
				Claim:         fmt.Sprintf("parameter %s on %s is injectable", param, endpoint),
				Falsification: fmt.Sprintf("the boolean-pair and timing signals both refuse on %s (%s)", endpoint, param),
				PayoffRank:    PayoffInjection,
				Engine:        EngineR4,
			})
		}

		// Business logic: state-changing endpoint that is a
		// step of a learned flow.
		if req.StateChanging && inFlow[req.Path] {
			add(Hypothesis{
				Endpoint:      endpoint,
				Class:         ClassLogic,
				Claim:         fmt.Sprintf("the %s flow step can be abused out of order or with a skipped precondition", endpoint),
				Falsification: fmt.Sprintf("replaying %s out of order, or with its precondition skipped, is rejected or has no effect", endpoint),
				PayoffRank:    PayoffLogic,
				Engine:        EngineR3,
			})
		}

		// API-surface: /api/ or /graphql path, or a JSON body.
		lowerPath := strings.ToLower(req.Path)
		if strings.Contains(lowerPath, "/api/") || strings.Contains(lowerPath, "/graphql") || req.Body.Kind == "json" {
			add(Hypothesis{
				Endpoint:      endpoint,
				Class:         ClassAPISurface,
				Claim:         fmt.Sprintf("the API operation at %s trusts client-supplied identity or fields", endpoint),
				Falsification: fmt.Sprintf("per-field authz and mass-assignment probes on %s are all enforced (401/403 or unpersisted)", endpoint),
				PayoffRank:    PayoffAPISurface,
				Engine:        EngineR8,
			})
		}

		// Race: state-changing endpoint.
		if req.StateChanging {
			add(Hypothesis{
				Endpoint:      endpoint,
				Class:         ClassRace,
				Claim:         fmt.Sprintf("concurrent replays of %s apply more than once (TOCTOU)", endpoint),
				Falsification: fmt.Sprintf("a burst of concurrent replays of %s applies exactly once (pre/post state delta 1)", endpoint),
				PayoffRank:    PayoffRace,
				Engine:        EngineR5,
			})
		}
	}

	out := make([]Hypothesis, 0, len(byID))
	for _, h := range byID {
		out = append(out, h)
	}
	SortHypotheses(out)
	return out
}

// SortHypotheses orders a hypothesis list by the fixed payoff
// order, then profile score (NEXT127: payoff band ke andar
// gehrai pehle majboot profile par), then endpoint, then id.
// Explicit sort — Go map
// iteration is random and un-sorted output flakes tests,
// especially on Windows (Blueprints R7 §7).
func SortHypotheses(hyps []Hypothesis) {
	sort.Slice(hyps, func(i, j int) bool {
		if hyps[i].PayoffRank != hyps[j].PayoffRank {
			return hyps[i].PayoffRank < hyps[j].PayoffRank
		}
		if hyps[i].ProfileScore != hyps[j].ProfileScore {
			return hyps[i].ProfileScore > hyps[j].ProfileScore
		}
		if hyps[i].Endpoint != hyps[j].Endpoint {
			return hyps[i].Endpoint < hyps[j].Endpoint
		}
		return hyps[i].ID < hyps[j].ID
	})
}

// CloseHypothesis moves a hypothesis out of "open" with the
// reason recorded. status must be confirmed, falsified, or
// deferred-by-memory; anything else is refused. The
// falsification condition stays on the hypothesis, so a
// falsified hypothesis always names what falsified it.
func CloseHypothesis(h *Hypothesis, status, reason string) error {
	switch status {
	case StatusConfirmed, StatusFalsified, StatusDeferredByMemory:
	default:
		return fmt.Errorf("planner: cannot close hypothesis %s with status %q (want confirmed, falsified, or deferred-by-memory)", h.ID, status)
	}
	h.Status = status
	h.CloseReason = reason
	return nil
}

// OpenHypotheses returns the hypotheses still open, in rank
// order. A falsified or deferred hypothesis never appears as
// open.
func OpenHypotheses(hyps []Hypothesis) []Hypothesis {
	var out []Hypothesis
	for _, h := range hyps {
		if h.Status == StatusOpen {
			out = append(out, h)
		}
	}
	return out
}
