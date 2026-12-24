package sessions

import (
	"fmt"
)

// Selector: which cookie the tool uses per test (plan/56 §3).
//
// WITHOUT AI the rule engine decides: it tries EACH live cookie
// in turn (every ordered pair, file order) and records the
// per-cookie result — it never silently picks one cookie and
// hides the rest.
//
// WITH AI the planner selects the pair: which session is A
// (owner) and which is B (attacker), and records why. The
// planner is advisory only — it never bypasses scope, never sets
// severity, and any failure or invalid answer falls back to the
// rule engine with the fallback recorded.

// PairSelection is one cookie-pair decision: indices into the
// live-session list, how it was reached, and why.
type PairSelection struct {
	A      int    `json:"a"`   // index of the owner session
	B      int    `json:"b"`   // index of the other session
	Via    string `json:"via"` // "rule-engine" | "ai-planner" | "ai-planner-fallback"
	Reason string `json:"reason"`
}

// RolesOf renders "A=test-a, B=test-b" for a selection.
func (p PairSelection) RolesOf(sessions []Session) string {
	if p.A < 0 || p.A >= len(sessions) || p.B < 0 || p.B >= len(sessions) {
		return "invalid selection"
	}
	return "A=" + sessions[p.A].Role + ", B=" + sessions[p.B].Role
}

// SelectPair is the rule engine: the first two live sessions in
// file order become A and B. The reason names the rule and the
// roles, and states that the deep replay still tries every live
// cookie in turn — the pair is the primary dive, not the only
// test.
func SelectPair(live []Session) (PairSelection, error) {
	if len(live) < 2 {
		return PairSelection{}, fmt.Errorf("need 2 live sessions to select a pair, have %d — add sessions with `shikari auth add --role <role> --paste`", len(live))
	}
	// Prefer test-a (owner) x test-b (peer), then any distinct
	// non-admin pair, then any distinct pair. A same-account
	// pair proves nothing and is never selected; admin is the
	// last resort for B (admin->user is not a BOLA proof).
	rank := func(role string) int {
		switch role {
		case "test-a":
			return 0
		case "test-b":
			return 1
		case "test-c":
			return 2
		case "test-admin":
			return 9
		}
		return 5
	}
	bestA, bestB, bestScore := -1, -1, 1<<30
	for i := range live {
		for j := range live {
			if i == j || SameAccount(live[i], live[j]) {
				continue
			}
			score := rank(live[i].Role)*10 + rank(live[j].Role)
			if live[i].Role == "test-admin" {
				score += 100
			}
			if score < bestScore {
				bestA, bestB, bestScore = i, j, score
			}
		}
	}
	if bestA < 0 {
		return PairSelection{}, fmt.Errorf("no distinct-account pair among %d live session(s) — every pair is the same login captured twice; re-capture test-b as a DIFFERENT test account", len(live))
	}
	return PairSelection{
		A: bestA, B: bestB, Via: "rule-engine",
		Reason: fmt.Sprintf("distinct peer pair by role rank (%s owner, %s peer; same-account and admin pairs excluded)", live[bestA].Role, live[bestB].Role),
	}, nil
}

// AIPlanner is the AI hook: given the live sessions' roles (never
// cookie values) it returns the pair indices and the reason. The
// model sees role names only — no cookie ever reaches a provider.
// Implementations: ModelPlanner in main (live provider), or a
// test stub.
type AIPlanner func(roles []string) (a, b int, reason string, err error)

// SelectPairWithPlanner asks the AI planner first, validates the
// answer, and falls back to the rule engine on any failure — the
// fallback and its cause are part of the recorded reason, never
// silent. An out-of-range or same-index answer is invalid.
func SelectPairWithPlanner(live []Session, planner AIPlanner) (PairSelection, error) {
	rule, ruleErr := SelectPair(live)
	if ruleErr != nil {
		return PairSelection{}, ruleErr
	}
	// Planner output is validated below; a same-account pick
	// is invalid exactly like an out-of-range pick.
	if planner == nil {
		return rule, nil
	}
	roles := Roles(live)
	a, b, reason, err := planner(roles)
	if err != nil {
		rule.Via = "ai-planner-fallback"
		rule.Reason += fmt.Sprintf("; ai-planner failed (%v), fell back to rule engine", err)
		return rule, nil
	}
	if a < 0 || a >= len(live) || b < 0 || b >= len(live) || a == b || SameAccount(live[a], live[b]) {
		rule.Via = "ai-planner-fallback"
		rule.Reason += fmt.Sprintf("; ai-planner returned invalid pair (%d,%d), fell back to rule engine", a, b)
		return rule, nil
	}
	if reason == "" {
		reason = "ai-planner selected this pair (no reason given)"
	}
	return PairSelection{A: a, B: b, Via: "ai-planner", Reason: reason}, nil
}

// AllPairs lists every unordered pair of live sessions, file
// order — the rule engine's "try each cookie in turn" enumeration
// the deep replay runs over.
func AllPairs(live []Session) [][2]int {
	var out [][2]int
	for i := 0; i < len(live); i++ {
		for j := i + 1; j < len(live); j++ {
			out = append(out, [2]int{i, j})
		}
	}
	return out
}
