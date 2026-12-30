// Package h05_flow implements H05 FlowBreaker. It models a
// business flow's state machine from a user-provided HAR trace +
// config/flows.json (allowed transitions). It never drives a live
// flow. An observed transition not in the allowed set is a Low
// lead (model-gap vs bypass unknown from a trace alone).
//
// Remaining-B: model validation (states declared, transitions and
// match targets must be declared states, non-empty - an invalid
// model yields NO candidates instead of manufactured ones),
// longest-pattern match wins (was nondeterministic map order),
// 3xx kept as step evidence, unknown entries are explicit gap
// tokens that BREAK adjacency (the old code skipped unknowns and
// manufactured illegal pairs across them), retries/polling of the
// same state collapse, dedup by (flow, transition), query secrets
// redacted from proof URLs, cap 20.
package h05_flow

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"shikari/core"
)

// FlowDef is one flow from config/flows.json.
type FlowDef struct {
	Name        string            `json:"name"`
	States      []string          `json:"states"`
	Transitions [][2]string       `json:"transitions"` // [from, to]
	Match       map[string]string `json:"match"`       // url substring -> state
}

type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Response struct {
				Status int `json:"status"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

// LoadFlows reads config/flows.json.
func LoadFlows(path string) ([]FlowDef, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var defs []FlowDef
	if err := json.Unmarshal(data, &defs); err != nil {
		return nil, err
	}
	return defs, nil
}

// ValidateDef reports why a flow model is unusable, or "".
func ValidateDef(def FlowDef) string {
	if len(def.States) == 0 {
		return "no states declared"
	}
	if len(def.Match) == 0 {
		return "no match patterns"
	}
	declared := map[string]bool{}
	for _, s := range def.States {
		declared[s] = true
	}
	for _, tr := range def.Transitions {
		if !declared[tr[0]] || !declared[tr[1]] {
			return fmt.Sprintf("transition %s->%s uses undeclared state", tr[0], tr[1])
		}
	}
	for pat, st := range def.Match {
		if pat == "" {
			return "empty match pattern"
		}
		if !declared[st] {
			return fmt.Sprintf("match %q targets undeclared state %q", pat, st)
		}
	}
	return ""
}

// matchState picks the LONGEST matching pattern (deterministic).
func matchState(def FlowDef, rawURL string) string {
	pats := make([]string, 0, len(def.Match))
	for pat := range def.Match {
		pats = append(pats, pat)
	}
	sort.Slice(pats, func(i, j int) bool {
		if len(pats[i]) != len(pats[j]) {
			return len(pats[i]) > len(pats[j])
		}
		return pats[i] < pats[j]
	})
	for _, pat := range pats {
		if strings.Contains(rawURL, pat) {
			return def.Match[pat]
		}
	}
	return ""
}

// redactURL strips query/fragment (secrets never reach proof).
func redactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	return raw
}

// TraceObservation is one DISTINCT state transition seen in
// the trace (NEXT163): the hunt's business-logic cell producer
// consumes these so planner logic hypotheses get real cell
// evidence instead of "producer named baki, saboot 0". Count
// is trace occurrences, never probes sent (this package sends
// nothing). Legal means the transition is in the allowed set:
// a benign-control observation, NOT proof that skipping the
// precondition is rejected.
type TraceObservation struct {
	Flow    string
	From    string
	To      string
	FromURL string // redacted
	URL     string // to-state URL, redacted
	Legal   bool
	Count   int
}

// CheckTrace walks the HAR trace in order and returns Low-lead
// candidates for illegal transitions. Only 2xx/3xx advance the
// machine; unknown entries break adjacency.
func CheckTrace(harPath string, defs []FlowDef) []core.Candidate {
	cands, _ := CheckTraceDetailed(harPath, defs)
	return cands
}

// CheckTraceDetailed is CheckTrace plus the distinct
// transition observations (legal and illegal) behind it, in
// first-appearance order. Candidate behaviour is identical to
// CheckTrace (dedup by flow+transition, cap 20).
func CheckTraceDetailed(harPath string, defs []FlowDef) ([]core.Candidate, []TraceObservation) {
	data, err := os.ReadFile(harPath)
	if err != nil {
		return nil, nil
	}
	var h harFile
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, nil
	}
	var out []core.Candidate
	var obs []TraceObservation
	obsIdx := map[string]int{}
	n := 0
	seenTrans := map[string]bool{}
	for _, def := range defs {
		if ValidateDef(def) != "" {
			continue // invalid model: no manufactured candidates
		}
		allowed := map[string]bool{}
		for _, tr := range def.Transitions {
			allowed[tr[0]+"->"+tr[1]] = true
		}
		type step struct{ state, url string }
		var seq []step // state "" = gap token
		for _, e := range h.Log.Entries {
			if e.Response.Status < 200 || e.Response.Status >= 400 {
				continue
			}
			state := matchState(def, e.Request.URL)
			if state == "" {
				if len(seq) > 0 && seq[len(seq)-1].state != "" {
					seq = append(seq, step{"", ""})
				}
				continue
			}
			if len(seq) > 0 && seq[len(seq)-1].state == state {
				continue // retry/polling collapse
			}
			seq = append(seq, step{state, redactURL(e.Request.URL)})
		}
		for i := 1; i < len(seq); i++ {
			if seq[i-1].state == "" || seq[i].state == "" {
				continue // gap breaks adjacency
			}
			key := seq[i-1].state + "->" + seq[i].state
			// NEXT163: record the distinct transition whether
			// legal or not; repeats only bump Count.
			okey := def.Name + "|" + key
			if idx, ok := obsIdx[okey]; ok {
				obs[idx].Count++
			} else {
				obsIdx[okey] = len(obs)
				obs = append(obs, TraceObservation{
					Flow: def.Name, From: seq[i-1].state, To: seq[i].state,
					FromURL: seq[i-1].url, URL: seq[i].url,
					Legal: allowed[key], Count: 1,
				})
			}
			if allowed[key] || seenTrans[def.Name+"|"+key] {
				continue
			}
			seenTrans[def.Name+"|"+key] = true
			if n >= 20 {
				continue // candidate cap; observations continue
			}
			n++
			out = append(out, core.Candidate{
				ID:         fmt.Sprintf("EV-H05-%03d", n),
				Module:     "h05_flow",
				Title:      fmt.Sprintf("Illegal flow transition %s in %s (candidate)", key, def.Name),
				URL:        seq[i].url,
				Severity:   "Low",
				Confidence: "Low",
				OWASP:      "OWASP:2025 A01",
				CWE:        "CWE-840",
				Proof:      fmt.Sprintf("Trace shows %s (%s) followed by %s (%s); transition %s is not in the allowed set in config/flows.json. Trace mismatch is a lead (model-gap vs bypass unknown); Medium only via approve-gated own-account step-skip replay with invariant check. Query strings redacted.", seq[i-1].state, seq[i-1].url, seq[i].state, seq[i].url, key),
			})
		}
	}
	return out, obs
}
