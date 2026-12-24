package flow

// value.go — value manipulation on flow steps (DESIGN
// §5.6, PQ-10).
//
// Fixed, small, documented value lists — no fuzzing, no
// boundary-scan sweeps. Every change is one exactly-one-
// field intercept.Mutation (R1 invariant, asserted with
// authz.CountSendDiffs == 1).
//
// Field identification (PQ-10, ADOPTED): documented name
// lists, whole-token match on JSON keys / form field names
// (a substring match misreads "discount_code" as a quantity
// field via "count"):
//   price:    price|amount|total|subtotal|grand_total
//   quantity: quantity|qty|count|units
//   currency: currency|cur|ccy
//   coupon:   coupon|promo|promocode|discount_code|voucher
//   role-flag: role|is_admin|isAdmin|admin|verified|
//             is_verified|privilege
//
// Currency swap is skipped with reason
// "single-currency-seen" when no second code exists in
// traffic. Persistence is confirmed by a follow-up GET in
// the same session; echo-only is "needs-review" (mirroring
// R8 §8.3).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// PriceValues / QuantityValues are the fixed value lists
// (DESIGN §5.6).
var PriceValues = []string{"0.01", "0", "-1"}
var QuantityValues = []string{"-1", "0", "999999"}

// ValueKind is the field class a mutation targets.
type ValueKind string

const (
	ValuePrice    ValueKind = "price"
	ValueQuantity ValueKind = "quantity"
	ValueCurrency ValueKind = "currency"
	ValueCoupon   ValueKind = "coupon"
	ValueRoleFlag ValueKind = "role-flag"
)

// valueNameLists maps each kind to its documented
// case-insensitive substring list (PQ-10).
var valueNameLists = map[ValueKind][]string{
	ValuePrice:    {"price", "amount", "total", "subtotal", "grand_total"},
	ValueQuantity: {"quantity", "qty", "count", "units"},
	ValueCurrency: {"currency", "cur", "ccy"},
	ValueCoupon:   {"coupon", "promo", "promocode", "discount_code", "voucher"},
	ValueRoleFlag: {"role", "is_admin", "isadmin", "admin", "verified", "is_verified", "privilege"},
}

// matchValueKind returns the kind a field name belongs to,
// or "" when it belongs to none. The role-flag list is
// checked last so "price" never masks a role field, and
// "admin" matches only as a substring of the field name
// (a field literally named "admin" or containing it).
// matchValueKind classifies a field name by whole-token
// match against the fixed name lists (PQ-10): the name is
// split into tokens (camelCase + non-alphanumeric
// boundaries) and each list entry must match a whole token
// or the whole joined name. A substring match is WRONG
// here — "discount_code" contains "count" and would be
// misread as a quantity field.
func matchValueKind(name string) ValueKind {
	tokens := splitNameTokens(name)
	joined := strings.Join(tokens, "_")
	for _, kind := range []ValueKind{ValuePrice, ValueQuantity, ValueCurrency, ValueCoupon, ValueRoleFlag} {
		for _, sub := range valueNameLists[kind] {
			if sub == joined {
				return kind
			}
			for _, tok := range tokens {
				if sub == tok {
					return kind
				}
			}
		}
	}
	return ""
}

// splitNameTokens splits a field name into lowercase
// tokens: camelCase boundaries and any non-alphanumeric
// run are separators ("discount_code" -> [discount code],
// "isAdmin" -> [is admin], "total-amount" -> [total
// amount]).
func splitNameTokens(name string) []string {
	var b strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) && unicode.IsLower(runes[i-1]) {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	lower := strings.ToLower(b.String())
	fields := strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	return fields
}

// ValueField is one manipulable field in a recorded
// request: its kind, name, location, and recorded value.
type ValueField struct {
	Kind     ValueKind
	Name     string // JSON key / form field / query param name
	Location string // "body-json" | "body-form" | "query"
	Old      string
}

// FindValueFields lists the manipulable value fields of a
// recorded request. Multipart file parts are never targets
// (file content is never stored).
func FindValueFields(req *intercept.RecordedRequest) []ValueField {
	var out []ValueField
	if req.Body.Kind == "json" {
		names := make([]string, 0, len(req.Body.JSON))
		for name := range req.Body.JSON {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if kind := matchValueKind(name); kind != "" {
				out = append(out, ValueField{Kind: kind, Name: name, Location: "body-json", Old: fmt.Sprint(req.Body.JSON[name])})
			}
		}
	}
	if req.Body.Kind == "form" {
		names := make([]string, 0, len(req.Body.Form))
		for name := range req.Body.Form {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if kind := matchValueKind(name); kind != "" {
				for _, v := range req.Body.Form[name] {
					out = append(out, ValueField{Kind: kind, Name: name, Location: "body-form", Old: v})
				}
			}
		}
	}
	qnames := make([]string, 0, len(req.Query))
	for name := range req.Query {
		qnames = append(qnames, name)
	}
	sort.Strings(qnames)
	for _, name := range qnames {
		if kind := matchValueKind(name); kind != "" {
			for _, v := range req.Query[name] {
				out = append(out, ValueField{Kind: kind, Name: name, Location: "query", Old: v})
			}
		}
	}
	return out
}

// ValueMutation is one exactly-one-field value change.
type ValueMutation struct {
	Field    ValueField
	Mutation intercept.Mutation
	// Skipped is set instead of Mutation when the change
	// cannot run (e.g. currency with a single code seen).
	Skipped string
}

// newValuesFor returns the fixed replacement values for a
// field: price/quantity from the DESIGN lists, currency
// from the second code seen in traffic, coupon as the same
// code twice (double-apply, handled by the runner, not a
// value change), role-flag as the admin/verified value.
func newValuesFor(field ValueField, currencies []string) ([]string, string) {
	switch field.Kind {
	case ValuePrice:
		return PriceValues, ""
	case ValueQuantity:
		return QuantityValues, ""
	case ValueCurrency:
		if len(currencies) < 2 {
			return nil, "single-currency-seen"
		}
		for _, c := range currencies {
			if !strings.EqualFold(c, field.Old) {
				return []string{c}, ""
			}
		}
		return nil, "single-currency-seen"
	case ValueRoleFlag:
		return []string{"admin", "true"}, ""
	case ValueCoupon:
		// Double coupon is a second application of the same
		// code in the flow, not a value change — the
		// runner handles it via RunDoubleCoupon.
		return nil, ""
	}
	return nil, ""
}

// BuildValueMutations builds the one-field mutations for a
// recorded request. currencies is the list of currency
// codes seen in traffic (in first-seen order). Coupon
// fields produce no value mutation (double-apply is a
// flow-level test); a currency field with fewer than two
// codes seen produces a Skipped entry with reason
// "single-currency-seen" (PQ-10).
func BuildValueMutations(req *intercept.RecordedRequest, currencies []string) []ValueMutation {
	var out []ValueMutation
	for _, field := range FindValueFields(req) {
		if field.Kind == ValueCoupon {
			continue
		}
		news, skip := newValuesFor(field, currencies)
		if skip != "" {
			out = append(out, ValueMutation{Field: field, Skipped: skip})
			continue
		}
		for _, nv := range news {
			kind := "body-key"
			if field.Location == "query" {
				kind = "query-param"
			}
			out = append(out, ValueMutation{
				Field: field,
				Mutation: intercept.Mutation{
					Kind: kind, Name: field.Name, Old: field.Old, New: nv,
				},
			})
		}
	}
	return out
}

// CurrenciesSeen collects distinct currency-code values
// from recorded traffic (JSON/form/query fields whose name
// matches the currency list), in first-seen order.
func CurrenciesSeen(reqs []*intercept.RecordedRequest) []string {
	var out []string
	seen := map[string]bool{}
	for _, req := range reqs {
		for _, f := range FindValueFields(req) {
			if f.Kind != ValueCurrency || f.Old == "" {
				continue
			}
			if !seen[f.Old] {
				seen[f.Old] = true
				out = append(out, f.Old)
			}
		}
	}
	return out
}

// ApplyValueMutation applies one value mutation to a
// baseline send's params, changing exactly one field:
// a JSON body key (type-preserving: a numeric old value
// stays numeric), a form field, or a query param. The
// caller asserts authz.CountSendDiffs(baseline, mutated)
// == 1 (the R1 invariant in send form).
func ApplyValueMutation(baseline authz.SendParams, req *intercept.RecordedRequest, mut intercept.Mutation) (authz.SendParams, error) {
	out := authz.SendParams{
		Method: baseline.Method, URL: baseline.URL,
		Headers: map[string]string{}, Body: baseline.Body, ContentType: baseline.ContentType,
	}
	for k, v := range baseline.Headers {
		out.Headers[k] = v
	}
	switch mut.Kind {
	case "query-param":
		u, err := url.Parse(baseline.URL)
		if err != nil {
			return out, fmt.Errorf("flow value: parse URL: %w", err)
		}
		q := u.Query()
		q.Set(mut.Name, mut.New)
		u.RawQuery = q.Encode()
		out.URL = u.String()
	case "body-key":
		switch req.Body.Kind {
		case "json":
			var body map[string]any
			if err := json.Unmarshal(baseline.Body, &body); err != nil {
				return out, fmt.Errorf("flow value: parse JSON body: %w", err)
			}
			body[mut.Name] = typedValue(mut.Old, mut.New)
			nb, err := json.Marshal(body)
			if err != nil {
				return out, fmt.Errorf("flow value: marshal JSON body: %w", err)
			}
			out.Body = nb
		case "form":
			vals, err := url.ParseQuery(string(baseline.Body))
			if err != nil {
				return out, fmt.Errorf("flow value: parse form body: %w", err)
			}
			vals.Set(mut.Name, mut.New)
			out.Body = []byte(vals.Encode())
		default:
			return out, fmt.Errorf("flow value: cannot mutate a %s body", req.Body.Kind)
		}
	default:
		return out, fmt.Errorf("flow value: unknown mutation kind %q", mut.Kind)
	}
	return out, nil
}

// typedValue keeps the JSON type of the old value: a
// numeric old value becomes a JSON number, anything else a
// string.
func typedValue(old, newVal string) any {
	if _, err := strconv.ParseFloat(old, 64); err == nil {
		if f, err := strconv.ParseFloat(newVal, 64); err == nil {
			return f
		}
	}
	if old == "true" || old == "false" {
		if newVal == "true" || newVal == "false" {
			return newVal == "true"
		}
	}
	return newVal
}

// bodyContainsValue reports whether a response body
// carries a value as a JSON value, not as a substring of
// a longer value: the quoted form ("0.01") or the unquoted
// form (:0.01 followed by a delimiter). A bare
// strings.Contains would call "0" present in "10.00" —
// the wrong answer for a price check.
func bodyContainsValue(body, value string) bool {
	if value == "" {
		return false
	}
	if strings.Contains(body, `"`+value+`"`) {
		return true
	}
	needle := ":" + value
	for start := 0; start < len(body); {
		idx := strings.Index(body[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx + len(needle)
		if pos >= len(body) {
			return true
		}
		if strings.ContainsRune(",}] \t\r\n", rune(body[pos])) {
			return true
		}
		start = start + idx + 1
	}
	return false
}

// ValueVerdict judges a value mutation: the mutant must
// echo/accept the new value (2xx + body contains it) AND
// the follow-up GET in the same session must still carry
// it ("value-persisted" candidate). Echo-only is
// "needs-review" (R8 §8.3). A 4xx or a body without the new
// value is "value-rejected".
func ValueVerdict(mutant, followup *authz.ArmResult, newValue string) string {
	if mutant == nil {
		return "inconclusive"
	}
	if mutant.Error != "" {
		return "inconclusive"
	}
	if mutant.Stale || mutant.LoginRedirect {
		return "stale-session"
	}
	if mutant.Status < 200 || mutant.Status >= 300 {
		return "value-rejected"
	}
	if !bodyContainsValue(mutant.Body, newValue) {
		return "value-rejected"
	}
	if followup == nil {
		return "needs-review"
	}
	if followup.Error != "" {
		return "needs-review"
	}
	if bodyContainsValue(followup.Body, newValue) {
		return "value-persisted"
	}
	return "needs-review"
}

// runValueTests runs the value manipulations for one flow:
// every fixed-list mutation on every value field of every
// step, each as exactly one field, with a follow-up GET
// persistence check when the step has a GET-able follow-up
// (the next GET step in the flow, same session). Coupon
// fields get the double-apply test instead (same code
// twice in one flow).
func (r *runner) runValueTests(flow Flow) {
	if r.sessionA == nil {
		return
	}
	currencies := CurrenciesSeen(r.allRequests())
	for _, step := range flow.Steps {
		req := r.byID[step.RequestID]
		if req == nil {
			continue
		}
		for _, vm := range BuildValueMutations(req, currencies) {
			if vm.Skipped != "" {
				r.records = append(r.records, &TestRecord{
					FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
					Verdict: "inconclusive",
					Notes:   []string{"value change skipped: " + vm.Skipped},
				})
				continue
			}
			if !r.budgetLeft() {
				r.skipped++
				continue
			}
			if needsApprove(req) && !r.e.Approved {
				r.refuse(flow.FlowID, "value", step.RequestID, 0)
				continue
			}
			baselineParams, note := BuildSendParams(req, r.sessionA)
			if note != "" {
				r.records = append(r.records, &TestRecord{
					FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
					Verdict: "inconclusive", Notes: []string{note},
				})
				r.testsRun++
				continue
			}
			mutated, err := ApplyValueMutation(baselineParams, req, vm.Mutation)
			if err != nil {
				r.records = append(r.records, &TestRecord{
					FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
					Verdict: "inconclusive", Notes: []string{err.Error()},
				})
				r.testsRun++
				continue
			}
			if authz.CountSendDiffs(baselineParams, mutated) != 1 {
				r.records = append(r.records, &TestRecord{
					FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
					Verdict: "inconclusive",
					Notes:   []string{"one-field invariant violated — mutation refused, nothing sent"},
				})
				r.testsRun++
				continue
			}
			mutant, _ := r.sender.SendParams(mutated, "value")
			// Refresh rule (DESIGN §5.3): a stale value
			// send runs the macro once per flow, then the
			// mutated step is retried exactly once.
			if mutant.Stale && r.macro != nil && r.fr != nil && !r.fr.refreshed && r.e.Approved {
				r.fr.refreshed = true
				r.fr.refreshes++
				sessionA := CloneSessionFile(r.sessionA)
				if updated, ok, _ := RunMacro(r.sender, r.macro, r.byID, sessionA); ok && updated != nil {
					mutated2, note2 := BuildSendParams(req, updated)
					if note2 == "" {
						mutated2, err = ApplyValueMutation(mutated2, req, vm.Mutation)
						if err == nil {
							r.sender.SleepThink()
							mutant, _ = r.sender.SendParams(mutated2, "value-retry")
							r.fr.retries++
						}
					}
				}
			}
			// Persistence: follow-up GET in the same
			// session (the next GET step in the flow, if
			// any). Echo-only is needs-review.
			var followup *authz.ArmResult
			if followReq := r.nextGETStep(flow, step.RequestID); followReq != nil {
				r.sender.SleepThink()
				followup = r.sender.Send(followReq, r.sessionA, "value-followup")
			}
			verdict := ValueVerdict(mutant, followup, vm.Mutation.New)
			notes := []string{}
			if followup == nil {
				notes = append(notes, "no follow-up GET in this flow — persistence unmeasured, echo-only is needs-review at best")
			}
			r.records = append(r.records, &TestRecord{
				FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
				Mutant: mutant, Mutation: &vm.Mutation,
				Verdict: verdict, Notes: notes,
			})
			r.testsRun++
		}
		// Double coupon: the same coupon code applied twice
		// in one flow.
		r.runDoubleCoupon(flow, step, req)
	}
}

// nextGETStep returns the next GET step after stepID in the
// flow, for the persistence follow-up.
func (r *runner) nextGETStep(flow Flow, stepID string) *intercept.RecordedRequest {
	seen := false
	for _, st := range flow.Steps {
		if st.RequestID == stepID {
			seen = true
			continue
		}
		if !seen {
			continue
		}
		if req := r.byID[st.RequestID]; req != nil && req.Method == "GET" {
			return req
		}
	}
	return nil
}

// runDoubleCoupon applies the same coupon code twice in one
// flow: the step is replayed a second time in the same
// session, and the second response is judged — a second
// discount applied is a "value-persisted" candidate (the
// coupon field is named, the value unchanged, so the
// mutation is the re-application itself).
func (r *runner) runDoubleCoupon(flow Flow, step Step, req *intercept.RecordedRequest) {
	fields := FindValueFields(req)
	hasCoupon := false
	for _, f := range fields {
		if f.Kind == ValueCoupon {
			hasCoupon = true
			break
		}
	}
	if !hasCoupon {
		return
	}
	if !r.budgetLeft() {
		r.skipped++
		return
	}
	if needsApprove(req) && !r.e.Approved {
		r.refuse(flow.FlowID, "value", step.RequestID, 0)
		return
	}
	sessionA := r.sessionA
	first, _ := r.sendStep(req, &sessionA, "value-coupon-first")
	r.sender.SleepThink()
	second, _ := r.sendStep(req, &sessionA, "value-coupon-second")
	verdict := "value-rejected"
	if first != nil && second != nil && first.Error == "" && second.Error == "" {
		if second.Status >= 200 && second.Status < 300 {
			cmp, _ := authz.CompareBodies(first.Body, second.Body)
			if cmp == "same" && !authz.IsEmptyBody(second.Body) {
				verdict = "value-persisted"
			} else {
				verdict = "needs-review"
			}
		}
	}
	r.records = append(r.records, &TestRecord{
		FlowID: flow.FlowID, Kind: "value", StepRequestID: step.RequestID,
		Baseline: first, Mutant: second,
		Verdict: verdict,
		Notes:   []string{"double coupon: same code applied twice in one flow"},
	})
	r.testsRun++
}

// allRequests returns the run's recorded requests in
// file order (for the currency scan).
func (r *runner) allRequests() []*intercept.RecordedRequest {
	// r.byID is keyed by ID; order does not matter for the
	// currency scan (first-seen order is approximated by
	// sorted IDs, which are monotonic per run).
	ids := make([]string, 0, len(r.byID))
	for id := range r.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []*intercept.RecordedRequest
	for _, id := range ids {
		out = append(out, r.byID[id])
	}
	return out
}
