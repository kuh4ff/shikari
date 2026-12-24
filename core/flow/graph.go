package flow

// graph.go — flow learning (DESIGN.md §5.3, PQ-2/PQ-3).
//
// A flow is an ordered list of recorded requests from one
// session (SessionID), split at boundaries: a gap > 5 min
// between requests, a navigation to a new top-level path
// family, or an explicit operator marker (a request ID in
// the markers set starts a new flow).
//
// Path family (PQ-3, ADOPTED): the FIRST path segment.
// "/checkout/..." vs "/account/..." are different families;
// version prefixes count as families ("/v1/x" vs "/v2/x"
// differ); query strings never create families.
//
// Preconditions (PQ-2, ADOPTED): derived from the REQUEST
// side only. An ID/value that appears in step k+1's request
// and was absent (or differently valued) before step k is
// the observable flow of state. Every precondition carries
// derived_from: "request-side". Response bodies are NOT a
// source: R1's ResponseSummary stores no body, and
// ResponseSummary is a frozen contract — no response-body-
// derived precondition is claimed anywhere in R3.
//
// Session labels: a SessionID with no account suffix
// ("<run-id>" alone) is "unattributed". A flow learned from
// an unattributed session that interleaves two objects of
// the same path template (steps for object 2 of template T
// appear between steps for object 1 of T) is flagged
// "merged-suspect" — the grouping may have merged two real
// flows, and a deviation from it is a candidate, never a
// verdict (PLAN §9 R-5).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core/intercept"
)

// BoundaryGap is the flow-boundary gap (DESIGN §5.3 /
// Q-R3-2): a gap > 5 min between requests splits a flow.
// Tested with fake timestamps, never time.Sleep (PLAN §9
// R-8: Windows timer granularity makes sleep-based tests
// flaky).
const BoundaryGap = 5 * time.Minute

// FirstPathSegment returns the top-level path family of a
// request path (PQ-3): the first segment. "/" has no family.
func FirstPathSegment(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}
	seg := trimmed
	if i := strings.Index(seg, "/"); i >= 0 {
		seg = seg[:i]
	}
	return seg
}

// Precondition is one observable flow of state into a step.
// DerivedFrom is always "request-side" (PQ-2).
type Precondition struct {
	DerivedFrom string `json:"derived_from"` // "request-side", always
	SourceStep  string `json:"source_step"`  // request ID of the step that introduced the value
	Name        string `json:"name"`         // param / path-segment name, e.g. "id", "query[order_id]", "path[2]"
	Kind        string `json:"kind"`         // "id-flow" | "value-flow"
}

// Postcondition is one piece of state a step introduces
// (request-side only): an id-like value first seen in this
// step's request, which later steps may consume.
type Postcondition struct {
	Kind  string `json:"kind"`  // "id-created" | "value-set"
	Name  string `json:"name"`  // param / path-segment name
	Value string `json:"value"` // the value as recorded ("" when redacted/unrecorded)
}

// Step is one recorded request inside a flow.
type Step struct {
	RequestID      string          `json:"request_id"`
	Method         string          `json:"method"`
	Path           string          `json:"path"`
	Preconditions  []Precondition  `json:"preconditions,omitempty"`
	Postconditions []Postcondition `json:"postconditions,omitempty"`
	StateChanging  bool            `json:"state_changing"`
	AuthRequired   bool            `json:"auth_required"`
}

// Flow is one learned or declared flow.
type Flow struct {
	FlowID        string `json:"flow_id"`
	SessionID     string `json:"session_id"`
	SessionLabel  string `json:"session_label"` // "attributed" | "unattributed" | "merged-suspect"
	MergedSuspect bool   `json:"merged_suspect"`
	Steps         []Step `json:"steps"`
	LearnedFrom   string `json:"learned_from"` // "traffic" | "declared"
}

// namedValue is one (name, value) pair carried by a request:
// query params, JSON/form body keys, and path segments
// (named path[<i>]). Redacted values ("[REDACTED:...]") are
// never returned as values — a redacted value cannot prove
// a flow of state, and recording it would copy a
// placeholder into evidence.
func requestValues(req *intercept.RecordedRequest) []namedValue {
	var out []namedValue
	for name, vals := range req.Query {
		for _, v := range vals {
			if strings.Contains(v, "[REDACTED:") {
				continue
			}
			out = append(out, namedValue{name: "query[" + name + "]", value: v, idLike: isIDLikeName(name) || looksIDValue(v)})
		}
	}
	if req.Body.Kind == "json" {
		names := make([]string, 0, len(req.Body.JSON))
		for name := range req.Body.JSON {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			v := fmt.Sprint(req.Body.JSON[name])
			if strings.Contains(v, "[REDACTED:") {
				continue
			}
			out = append(out, namedValue{name: "body[" + name + "]", value: v, idLike: isIDLikeName(name) || looksIDValue(v)})
		}
	}
	if req.Body.Kind == "form" {
		names := make([]string, 0, len(req.Body.Form))
		for name := range req.Body.Form {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, v := range req.Body.Form[name] {
				if strings.Contains(v, "[REDACTED:") {
					continue
				}
				out = append(out, namedValue{name: "body[" + name + "]", value: v, idLike: isIDLikeName(name) || looksIDValue(v)})
			}
		}
	}
	for i, seg := range pathSegments(req.Path) {
		if looksIDValue(seg) {
			out = append(out, namedValue{name: fmt.Sprintf("path[%d]", i), value: seg, idLike: true})
		}
	}
	return out
}

type namedValue struct {
	name   string
	value  string
	idLike bool
}

// isIDLikeName matches the R1 ParamClasses id-like name
// rule (DESIGN §2.2.3): id|uuid|uid|user|account|order|
// invoice|doc|file|object|_id$.
func isIDLikeName(name string) bool {
	lower := strings.ToLower(name)
	for _, sub := range []string{"id", "uuid", "uid", "user", "account", "order", "invoice", "doc", "file", "object"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return strings.HasSuffix(lower, "_id")
}

// looksIDValue reports whether a value looks like an
// object ID: all digits, a UUID, or a 20+ char alphanumeric
// token (DESIGN §2.2.3).
func looksIDValue(v string) bool {
	if v == "" {
		return false
	}
	allDigits := true
	for _, r := range v {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(v) >= 36 && strings.Count(v, "-") == 4 {
		return true
	}
	if len(v) >= 20 {
		alnum := true
		for _, r := range v {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
				alnum = false
				break
			}
		}
		if alnum {
			return true
		}
	}
	return false
}

func pathSegments(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// deriveFlow fills preconditions and postconditions for
// every step of one ordered request list (request-side
// derivation, PQ-2). Two cases, both request-side:
//
//  1. A name seen before at step j < i: step i carries a
//     value for a name introduced by step j — a
//     precondition on step i, source step j ("id-flow" for
//     id-like names/values, else "value-flow").
//  2. An id-like value NEVER seen in any earlier request
//     (the created-ID case): it first appears in step i's
//     request, so it must have been produced by the previous
//     step's response — the only observable producer. Step i
//     gains a precondition with SourceStep = step i-1, and
//     step i-1 gains a postcondition "id-created" for it.
//     (The response body itself is never read: R1 stores
//     none. The attribution is to the previous step as the
//     observable producer, and it is labelled request-side.)
//
// Preconditions are deduped per step by
// (source step, name, kind).
func deriveFlow(reqs []*intercept.RecordedRequest) []Step {
	steps := make([]Step, 0, len(reqs))
	for _, req := range reqs {
		steps = append(steps, Step{
			RequestID: req.ID, Method: req.Method, Path: req.Path,
			StateChanging: req.StateChanging, AuthRequired: req.AuthRequired,
		})
	}
	// firstSeen maps a param name -> step index that first
	// carried it.
	firstSeen := map[string]int{}
	seenPre := map[int]map[string]bool{}
	addPre := func(stepIdx int, p Precondition) {
		if seenPre[stepIdx] == nil {
			seenPre[stepIdx] = map[string]bool{}
		}
		key := p.SourceStep + "|" + p.Name + "|" + p.Kind
		if seenPre[stepIdx][key] {
			return
		}
		seenPre[stepIdx][key] = true
		steps[stepIdx].Preconditions = append(steps[stepIdx].Preconditions, p)
	}
	for i, req := range reqs {
		for _, nv := range requestValues(req) {
			if j, ok := firstSeen[nv.name]; ok {
				if j == i {
					continue
				}
				kind := "value-flow"
				if nv.idLike {
					kind = "id-flow"
				}
				addPre(i, Precondition{
					DerivedFrom: "request-side",
					SourceStep:  reqs[j].ID,
					Name:        nv.name,
					Kind:        kind,
				})
				continue
			}
			firstSeen[nv.name] = i
			if !nv.idLike {
				continue
			}
			// Id-like value first seen in this step's
			// request.
			if i == 0 {
				steps[i].Postconditions = append(steps[i].Postconditions, Postcondition{
					Kind: "id-created", Name: nv.name, Value: nv.value,
				})
				continue
			}
			// Produced by the previous step (observable
			// producer): precondition here, postcondition
			// there.
			addPre(i, Precondition{
				DerivedFrom: "request-side",
				SourceStep:  reqs[i-1].ID,
				Name:        nv.name,
				Kind:        "id-flow",
			})
			steps[i-1].Postconditions = append(steps[i-1].Postconditions, Postcondition{
				Kind: "id-created", Name: nv.name, Value: nv.value,
			})
		}
	}
	return steps
}

// stepIDs returns the id-like values a step carries (used
// for the merged-suspect heuristic).
func stepIDs(req *intercept.RecordedRequest) []string {
	var out []string
	for _, nv := range requestValues(req) {
		if nv.idLike {
			out = append(out, nv.value)
		}
	}
	return out
}

// pathTemplate replaces id-like path segments with
// "{}": /api/objects/42 -> /api/objects/{}.
func pathTemplate(path string) string {
	segs := pathSegments(path)
	for i, seg := range segs {
		if looksIDValue(seg) {
			segs[i] = "{}"
		}
	}
	return "/" + strings.Join(segs, "/")
}

// detectMergedSuspect flags a flow whose steps interleave
// two objects of the same path template: a step for
// template T carrying a different id-like value than the
// last T step, with steps of a different template in
// between. Such a flow may be two real flows merged by
// purely temporal grouping.
func detectMergedSuspect(reqs []*intercept.RecordedRequest) bool {
	lastID := map[string]string{}
	sinceOtherTemplate := map[string]bool{}
	lastTemplate := ""
	for _, req := range reqs {
		tmpl := pathTemplate(req.Path)
		ids := stepIDs(req)
		if tmpl != lastTemplate && lastTemplate != "" {
			// A step of a new template intervened since
			// the last step of every other template.
			for t := range lastID {
				if t != tmpl {
					sinceOtherTemplate[t] = true
				}
			}
		}
		if len(ids) > 0 {
			if prev, ok := lastID[tmpl]; ok && sinceOtherTemplate[tmpl] {
				for _, id := range ids {
					if id != prev {
						return true
					}
				}
			}
			lastID[tmpl] = ids[0]
			sinceOtherTemplate[tmpl] = false
		}
		lastTemplate = tmpl
	}
	return false
}

// LearnFlows groups recorded requests into flows: group by
// SessionID, order by Ts then ID, split at boundaries
// (5-min gap, new top-level path family, operator marker).
// markers maps request IDs that start a new flow. The
// returned flows are in session order, then time order.
func LearnFlows(reqs []*intercept.RecordedRequest, markers map[string]bool) []Flow {
	groups := map[string][]*intercept.RecordedRequest{}
	var sessions []string
	for _, req := range reqs {
		if _, ok := groups[req.SessionID]; !ok {
			sessions = append(sessions, req.SessionID)
		}
		groups[req.SessionID] = append(groups[req.SessionID], req)
	}
	sort.Strings(sessions)
	var flows []Flow
	for _, session := range sessions {
		list := groups[session]
		sort.SliceStable(list, func(i, j int) bool {
			if !list[i].Ts.Equal(list[j].Ts) {
				return list[i].Ts.Before(list[j].Ts)
			}
			return list[i].ID < list[j].ID
		})
		// Split into chunks at boundaries.
		var chunks [][]*intercept.RecordedRequest
		var cur []*intercept.RecordedRequest
		flush := func() {
			if len(cur) > 0 {
				chunks = append(chunks, cur)
				cur = nil
			}
		}
		for i, req := range list {
			boundary := false
			if i == 0 {
				boundary = false
			} else if markers[req.ID] {
				boundary = true
			} else if req.Ts.Sub(list[i-1].Ts) > BoundaryGap {
				boundary = true
			} else if FirstPathSegment(req.Path) != FirstPathSegment(list[i-1].Path) {
				boundary = true
			}
			if boundary {
				flush()
			}
			cur = append(cur, req)
		}
		flush()
		unattributed := !strings.Contains(session, ":")
		for ci, chunk := range chunks {
			label := "attributed"
			suspect := false
			if unattributed {
				label = "unattributed"
				suspect = detectMergedSuspect(chunk)
				if suspect {
					label = "merged-suspect"
				}
			}
			flows = append(flows, Flow{
				FlowID:        fmt.Sprintf("flow-%s-%d", session, ci+1),
				SessionID:     session,
				SessionLabel:  label,
				MergedSuspect: suspect,
				Steps:         deriveFlow(chunk),
				LearnedFrom:   "traffic",
			})
		}
	}
	if flows == nil {
		flows = []Flow{}
	}
	return flows
}

// DeclaredFlow is one operator-declared flow in a --flows
// file: steps as request-ID lists (DESIGN §5.3).
type DeclaredFlow struct {
	FlowID    string   `json:"flow_id"`
	SessionID string   `json:"session_id,omitempty"`
	Steps     []string `json:"steps"` // request IDs, in order
	// Expiry is the operator-declared expiry for the
	// read-after-expiry transition (PQ-11): the field name
	// and value that mark the object expired.
	ExpiryField string `json:"expiry_field,omitempty"`
	ExpiryValue string `json:"expiry_value,omitempty"`
}

// FlowsFile is the --flows file (PQ-13): one file, two
// explicit sections. "flows" declares flows; a flow can be
// declared WITHOUT being authorised for deviation testing.
// "payment_allow_list" authorises payment flows for
// deviation testing — a payment flow named only in "flows"
// is learned and reported but NOT deviation-tested.
type FlowsFile struct {
	Flows            []DeclaredFlow `json:"flows"`
	PaymentAllowList []string       `json:"payment_allow_list"`
}

// ParseFlowsFile parses a --flows file.
func ParseFlowsFile(data []byte) (*FlowsFile, error) {
	var ff FlowsFile
	if err := json.Unmarshal(data, &ff); err != nil {
		return nil, fmt.Errorf("flow: parse --flows file: %w", err)
	}
	return &ff, nil
}

// BuildDeclaredFlows resolves declared flows against the
// recorded requests (by request ID). An unknown request ID
// is an error, never silently skipped.
func BuildDeclaredFlows(reqs []*intercept.RecordedRequest, declared []DeclaredFlow) ([]Flow, error) {
	byID := map[string]*intercept.RecordedRequest{}
	for _, req := range reqs {
		byID[req.ID] = req
	}
	var flows []Flow
	for _, d := range declared {
		if len(d.Steps) == 0 {
			return nil, fmt.Errorf("flow: declared flow %q has no steps", d.FlowID)
		}
		var chunk []*intercept.RecordedRequest
		for _, id := range d.Steps {
			req, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("flow: declared flow %q references unknown request %q", d.FlowID, id)
			}
			chunk = append(chunk, req)
		}
		session := d.SessionID
		if session == "" {
			session = chunk[0].SessionID
		}
		flows = append(flows, Flow{
			FlowID:       d.FlowID,
			SessionID:    session,
			SessionLabel: "attributed",
			Steps:        deriveFlow(chunk),
			LearnedFrom:  "declared",
		})
	}
	if flows == nil {
		flows = []Flow{}
	}
	return flows, nil
}

// IsPaymentFlow reports whether a flow is a payment /
// money-movement flow: any step path or body matching the
// state-hint verbs checkout|payment (DESIGN §5.5). Payment
// flows are learn-only by default (T11).
func IsPaymentFlow(f Flow, byID map[string]*intercept.RecordedRequest) bool {
	for _, st := range f.Steps {
		path := strings.ToLower(st.Path)
		if strings.Contains(path, "checkout") || strings.Contains(path, "payment") ||
			strings.Contains(path, "pay") || strings.Contains(path, "purchase") {
			return true
		}
		if req, ok := byID[st.RequestID]; ok {
			body := strings.ToLower(req.BodyRaw)
			if strings.Contains(body, "checkout") || strings.Contains(body, "payment") {
				return true
			}
		}
	}
	return false
}

// WriteFlowsJSON writes flows.json (DESIGN §5.4) to path.
func WriteFlowsJSON(path string, flows []Flow) error {
	if flows == nil {
		flows = []Flow{}
	}
	data, err := json.MarshalIndent(flows, "", "  ")
	if err != nil {
		return fmt.Errorf("flow: marshal flows.json: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("flow: mkdir for flows.json: %w", err)
	}
	return os.WriteFile(path, data, 0o644)
}

// LoadFlowsJSON reads a flows.json file back.
func LoadFlowsJSON(path string) ([]Flow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("flow: read %s: %w", path, err)
	}
	var flows []Flow
	if err := json.Unmarshal(data, &flows); err != nil {
		return nil, fmt.Errorf("flow: parse %s: %w", path, err)
	}
	return flows, nil
}

// LoadRequests reads requests.jsonl from the run dir (the
// R2 loader is unexported, so R3 reads the same file the
// same way: one RecordedRequest per line, blank lines
// skipped).
func LoadRequests(runDir string) ([]*intercept.RecordedRequest, error) {
	f, err := os.Open(filepath.Join(runDir, "requests.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("flow: open requests.jsonl: %w", err)
	}
	defer f.Close()
	var out []*intercept.RecordedRequest
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req intercept.RecordedRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return nil, fmt.Errorf("flow: parse requests.jsonl: %w", err)
		}
		out = append(out, &req)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("flow: read requests.jsonl: %w", err)
	}
	return out, nil
}

// ByID indexes recorded requests by ID.
func ByID(reqs []*intercept.RecordedRequest) map[string]*intercept.RecordedRequest {
	out := map[string]*intercept.RecordedRequest{}
	for _, req := range reqs {
		out[req.ID] = req
	}
	return out
}
