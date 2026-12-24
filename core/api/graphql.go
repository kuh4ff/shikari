// graphql.go - GraphQL arm (DESIGN.md section 8.3).
//
// Introspection: the standard __schema query; when enabled the
// full schema is dumped to api/graphql-schema.json, when
// disabled the row records introspection: disabled. Per-field
// authz replays each field's query as account B and as
// no-session and verdicts via authz.VerdictFor (R2 - never
// re-implemented here). Alias batching observes per-query vs
// per-request rate limiting. Depth probes use depths 2, 4, 8
// only, stop at the first error/cap, and NEVER send depth 16.
package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/core/intercept"
	"shikari/core/schema"
)

// graphqlDepths is the fixed, bounded depth ladder (Q-R8-1).
// Depth 16 is never sent; the probe stops at the first depth
// that errors or is capped.
var graphqlDepths = []int{2, 4, 8}

// introspectionQuery is the schema-first __schema query
// (lane B): query/mutation roots WITH args+types. The old
// field-names-only query hid the args — the BOLA surface.
const introspectionQuery = schema.IntrospectionQuery

// graphqlRow is one row of api/graphql.jsonl: verdicts, field
// names, statuses and lengths only - never response bodies.
type graphqlRow struct {
	Kind          string `json:"kind"` // introspection | field-authz | batching | depth
	Endpoint      string `json:"endpoint"`
	Field         string `json:"field,omitempty"`
	Status        int    `json:"status,omitempty"`
	Verdict       string `json:"verdict"`
	Introspection string `json:"introspection,omitempty"` // enabled | disabled
	Depth         int    `json:"depth,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

func init() {
	registerArm("graphql", runGraphQL)
}

func runGraphQL(e *Engine, recs []*intercept.RecordedRequest) error {
	ep := graphqlEndpoint(recs)
	if ep == nil {
		e.skipped = append(e.skipped, "graphql: no /graphql endpoint in recorded traffic - arm skipped")
		return nil
	}
	endpoint := ep.Method + " " + ep.Path

	// Introspection (read-only; no --approve per section 8.5).
	queryFields, mutationFields, err := e.graphqlIntrospect(ep, endpoint)
	if err != nil {
		e.skipped = append(e.skipped, fmt.Sprintf("graphql introspection: %s", err.Error()))
		// Introspection failing is not fatal: per-field
		// authz falls back to fields seen in traffic.
		queryFields, mutationFields = graphqlFieldsFromTraffic(recs)
	}
	for _, f := range queryFields {
		e.fields[f] = true
	}
	for _, f := range mutationFields {
		e.fields[f] = true
	}

	// Per-field authz (read-only query replays; no --approve).
	e.graphqlFieldAuthz(ep, endpoint, queryFields)
	// Mutation fields are state-changing: only with --approve.
	if e.opts.Approved {
		e.graphqlFieldAuthz(ep, endpoint, mutationFields)
	} else if len(mutationFields) > 0 {
		e.skipped = append(e.skipped, fmt.Sprintf("graphql: %d mutation fields not replayed without --approve", len(mutationFields)))
	}

	// Alias batching (needs --approve per section 8.5).
	if len(queryFields) > 0 {
		e.graphqlBatching(ep, endpoint, queryFields[0])
	}

	// Depth probes (needs --approve; depths 2/4/8, never 16).
	if len(queryFields) > 0 {
		e.graphqlDepth(ep, endpoint, queryFields[0])
	}
	return nil
}

// graphqlEndpoint returns the first recorded GraphQL request:
// a /graphql path, or an application/graphql content type.
func graphqlEndpoint(recs []*intercept.RecordedRequest) *intercept.RecordedRequest {
	for _, r := range recs {
		if strings.Contains(strings.ToLower(r.Path), "/graphql") {
			return r
		}
		for k, v := range r.Headers {
			if strings.EqualFold(k, "Content-Type") && strings.Contains(strings.ToLower(v), "application/graphql") {
				return r
			}
		}
	}
	return nil
}

// graphqlIntrospect sends the __schema query and dumps the
// schema when enabled. It returns the query-type and
// mutation-type field names.
func (e *Engine) graphqlIntrospect(ep *intercept.RecordedRequest, endpoint string) (queries, mutations []string, err error) {
	payload, _ := json.Marshal(map[string]string{"query": introspectionQuery})
	headers := map[string]string{"Content-Type": "application/json"}
	// Read-only query POST: engine-approved (DESIGN 8.5);
	// see Engine.send.
	res, err := e.send("POST", ep.URL, payload, headers, true)
	if err != nil {
		return nil, nil, err
	}
	row := graphqlRow{Kind: "introspection", Endpoint: endpoint, Status: res.Status}
	ops := schema.ParseGraphQLIntrospection(res.Body)
	if len(ops) > 0 {
		row.Introspection = "enabled"
		row.Verdict = "enforced"
		sum := schema.Summarize(ops)
		row.Detail = fmt.Sprintf("%d distinct operation(s), %d distinct routed arg(s), %d state-changing (mutation) op(s) not replayed without --approve",
			sum.Operations, sum.DistinctParams, sum.StateChanging)
		dir := filepath.Join(e.opts.OutDir, "api")
		if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
			_ = os.WriteFile(filepath.Join(dir, "graphql-schema.json"), []byte(core.Redact(res.Body)), 0o644)
			// Schema-first hunt list: routed args, budget
			// order, no values. This is the denominator the
			// per-field authz arm is measured against.
			hunt := map[string]any{
				"summary": sum,
				"hunt":    schema.HuntList(ops),
			}
			if raw, mErr := json.MarshalIndent(hunt, "", "  "); mErr == nil {
				_ = os.WriteFile(filepath.Join(dir, "schema-hunt.json"), raw, 0o644)
			}
		}
		for _, op := range ops {
			if op.Method == "MUTATION" {
				mutations = append(mutations, op.Path)
			} else {
				queries = append(queries, op.Path)
			}
		}
	} else {
		var doc struct {
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(res.Body), &doc)
		row.Introspection = "disabled"
		row.Verdict = "unmeasured"
		row.Detail = introspectionDisabledReason(doc.Errors)
	}
	_ = e.appendJSONL("graphql.jsonl", row)
	queries = dedupStrings(queries)
	mutations = dedupStrings(mutations)
	return queries, mutations, nil
}

func introspectionDisabledReason(errs []struct {
	Message string `json:"message"`
}) string {
	for _, er := range errs {
		if strings.Contains(strings.ToLower(er.Message), "introspection") {
			return er.Message
		}
	}
	if len(errs) > 0 {
		return errs[0].Message
	}
	return "no schema data returned"
}

// graphqlFieldsFromTraffic extracts top-level field names from
// recorded GraphQL query strings when introspection is off.
func graphqlFieldsFromTraffic(recs []*intercept.RecordedRequest) (queries, mutations []string) {
	for _, r := range recs {
		var payload struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(r.BodyRaw), &payload); err != nil || payload.Query == "" {
			continue
		}
		if strings.Contains(strings.ToLower(payload.Query), "mutation") {
			mutations = append(mutations, extractTopFields(payload.Query)...)
		} else {
			queries = append(queries, extractTopFields(payload.Query)...)
		}
	}
	return dedupStrings(queries), dedupStrings(mutations)
}

// extractTopFields returns the identifiers directly inside
// the outermost braces of a GraphQL operation string.
func extractTopFields(query string) []string {
	start := strings.Index(query, "{")
	if start < 0 {
		return nil
	}
	rest := query[start+1:]
	var out []string
	i := 0
	for i < len(rest) {
		c := rest[i]
		if c == '}' {
			break
		}
		if c == '{' {
			// Nested selection set: skip to its close.
			depth := 1
			i++
			for i < len(rest) && depth > 0 {
				if rest[i] == '{' {
					depth++
				} else if rest[i] == '}' {
					depth--
				}
				i++
			}
			continue
		}
		if c == '(' {
			// Arguments: skip to close paren.
			depth := 1
			i++
			for i < len(rest) && depth > 0 {
				if rest[i] == '(' {
					depth++
				} else if rest[i] == ')' {
					depth--
				}
				i++
			}
			continue
		}
		if isIdentStart(c) {
			j := i + 1
			for j < len(rest) && isIdentChar(rest[j]) {
				j++
			}
			out = append(out, rest[i:j])
			i = j
			continue
		}
		i++
	}
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// graphqlFieldAuthz replays one minimal query per field as
// account A (baseline), account B and no-session, and verdicts
// with authz.VerdictFor. Without any session the field is
// unmeasured, never faked.
func (e *Engine) graphqlFieldAuthz(ep *intercept.RecordedRequest, endpoint string, fields []string) {
	if len(fields) == 0 {
		return
	}
	limit := e.opts.Limit
	if limit > 0 && len(fields) > limit {
		fields = fields[:limit]
	}
	for _, field := range fields {
		rec := graphqlQueryRequest(ep, "{ "+field+" }")
		e.graphqlFieldVerdict(rec, endpoint, field)
	}
}

func (e *Engine) graphqlFieldVerdict(rec *intercept.RecordedRequest, endpoint, field string) {
	row := graphqlRow{Kind: "field-authz", Endpoint: endpoint, Field: field}
	if e.sessionA == nil {
		row.Verdict = "unmeasured"
		row.Detail = "no session A - authz unmeasured"
		_ = e.appendJSONL("graphql.jsonl", row)
		e.recordFinding(Finding{Kind: "graphql-field-authz", Endpoint: endpoint, Field: field, Verdict: "unmeasured", EvidenceRef: "api/graphql.jsonl", Detail: row.Detail})
		return
	}
	baselineRes, err := e.sendAs(rec, e.sessionA)
	if err != nil {
		row.Verdict = "unmeasured"
		row.Detail = "baseline send failed: " + err.Error()
		_ = e.appendJSONL("graphql.jsonl", row)
		e.recordFinding(Finding{Kind: "graphql-field-authz", Endpoint: endpoint, Field: field, Verdict: "unmeasured", EvidenceRef: "api/graphql.jsonl", Detail: row.Detail})
		return
	}
	baseline := toArmResult(baselineRes, "baseline")
	row.Status = baseline.Status
	var bRes *core.Result
	if e.sessionB != nil {
		bRes, _ = e.sendAs(rec, e.sessionB)
	}
	var noRes *core.Result
	noRes, _ = e.sendAs(rec, nil)

	verdict := "unmeasured"
	detail := ""
	if bRes != nil {
		bArm := toArmResult(bRes, "account-b")
		present := fieldDataPresent(bRes.Body, field)
		v := authz.VerdictFor(baseline, bArm, present)
		switch v {
		case "bypassed":
			verdict = "candidate"
			detail = "account B reads field " + field + " with baseline-similar response"
		case "enforced":
			verdict = "enforced"
			detail = "account B denied or differing response for field " + field
		case "needs-review":
			verdict = "needs-review"
			detail = "account B response similar but no object evidence for field " + field
		default:
			verdict = "unmeasured"
			detail = "authz verdict " + v
		}
	} else if noRes != nil {
		// Single-account run: the no-session arm alone can
		// only show whether the field is public.
		noArm := toArmResult(noRes, "no-session")
		if noArm.Status == 200 && !authz.IsEmptyBody(noArm.Body) && fieldDataPresent(noArm.Body, field) {
			verdict = "candidate"
			detail = "field " + field + " readable with no session"
		} else {
			verdict = "needs-review"
			detail = "single account: B arm unavailable, no-session arm inconclusive for field " + field
		}
	}
	row.Verdict = verdict
	row.Detail = detail
	_ = e.appendJSONL("graphql.jsonl", row)
	e.recordFinding(Finding{Kind: "graphql-field-authz", Endpoint: endpoint, Field: field, Verdict: verdict, EvidenceRef: "api/graphql.jsonl", Detail: detail})
}

// graphqlBatching sends N queries in one aliased request and
// observes whether rate limiting applies per-query or
// per-request (needs --approve per section 8.5).
func (e *Engine) graphqlBatching(ep *intercept.RecordedRequest, endpoint, field string) {
	row := graphqlRow{Kind: "batching", Endpoint: endpoint, Field: field}
	if !e.opts.Approved {
		row.Verdict = "unmeasured"
		row.Detail = "alias batching needs --approve (refused, nothing sent)"
		_ = e.appendJSONL("graphql.jsonl", row)
		return
	}
	const aliases = 3
	var parts []string
	for i := 1; i <= aliases; i++ {
		parts = append(parts, fmt.Sprintf("a%d: %s", i, field))
	}
	rec := graphqlQueryRequest(ep, "{ "+strings.Join(parts, " ")+" }")
	res, err := e.sendAs(rec, e.sessionA)
	if err != nil {
		row.Verdict = "unmeasured"
		row.Detail = "batching send failed: " + err.Error()
		_ = e.appendJSONL("graphql.jsonl", row)
		return
	}
	row.Status = res.Status
	detail := fmt.Sprintf("%d aliased queries in one request: status %d", aliases, res.Status)
	if res.Status == 429 {
		detail += " (whole-request rate limit)"
	} else {
		// Count per-alias errors in the response.
		var doc struct {
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(res.Body), &doc)
		if len(doc.Errors) > 0 {
			detail += fmt.Sprintf(" (%d per-query errors)", len(doc.Errors))
		} else {
			detail += " (no rate limiting observed)"
		}
	}
	row.Verdict = "needs-review"
	row.Detail = detail
	_ = e.appendJSONL("graphql.jsonl", row)
}

// graphqlDepth sends nested queries at depths 2, 4, 8 and
// stops at the first error/cap (needs --approve; never 16).
func (e *Engine) graphqlDepth(ep *intercept.RecordedRequest, endpoint, field string) {
	if !e.opts.Approved {
		_ = e.appendJSONL("graphql.jsonl", graphqlRow{Kind: "depth", Endpoint: endpoint, Field: field, Verdict: "unmeasured", Detail: "depth probes need --approve (refused, nothing sent)"})
		return
	}
	for _, depth := range graphqlDepths {
		query := "{ " + nestedField(field, depth) + " }"
		rec := graphqlQueryRequest(ep, query)
		res, err := e.sendAs(rec, e.sessionA)
		row := graphqlRow{Kind: "depth", Endpoint: endpoint, Field: field, Depth: depth}
		if err != nil {
			row.Verdict = "unmeasured"
			row.Detail = "depth send failed: " + err.Error()
			_ = e.appendJSONL("graphql.jsonl", row)
			return
		}
		row.Status = res.Status
		if res.Status >= 400 || graphqlHasErrors(res.Body) {
			row.Verdict = "enforced"
			row.Detail = fmt.Sprintf("depth %d capped (status %d)", depth, res.Status)
			_ = e.appendJSONL("graphql.jsonl", row)
			return
		}
		row.Verdict = "needs-review"
		row.Detail = fmt.Sprintf("depth %d accepted (status %d)", depth, res.Status)
		_ = e.appendJSONL("graphql.jsonl", row)
	}
}

// nestedField builds a nested selection of depth d on one
// field name: depth 1 is "f", depth 2 is "f { f }".
func nestedField(field string, depth int) string {
	if depth <= 1 {
		return field
	}
	return field + " { " + nestedField(field, depth-1) + " }"
}

// graphqlQueryRequest builds a synthetic recorded request for
// one GraphQL query string against the endpoint's URL.
func graphqlQueryRequest(ep *intercept.RecordedRequest, query string) *intercept.RecordedRequest {
	payload, _ := json.Marshal(map[string]string{"query": query})
	rec := &intercept.RecordedRequest{
		Method:  "POST",
		URL:     ep.URL,
		Host:    ep.Host,
		Path:    ep.Path,
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyRaw: string(payload),
	}
	return rec
}

// graphqlHasErrors reports whether a GraphQL response body
// carries a non-empty errors array.
func graphqlHasErrors(body string) bool {
	var doc struct {
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return false
	}
	return len(doc.Errors) > 0
}

// fieldDataPresent reports whether a GraphQL response body
// carries non-empty data for one field. JSON numbers decode
// as float64, so presence is tested on the decoded value,
// never by assuming an int.
func fieldDataPresent(body, field string) bool {
	var doc struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.Data == nil {
		return false
	}
	v, ok := doc.Data[field]
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case bool:
		return true
	case float64:
		return true
	default:
		return true
	}
}

// toArmResult converts a redacted core.Result into an
// authz.ArmResult for verdicting (same staleness and
// login-redirect rules as the R2 driver).
func toArmResult(res *core.Result, arm string) *authz.ArmResult {
	if res == nil {
		return &authz.ArmResult{Arm: arm, Error: "no response"}
	}
	a := &authz.ArmResult{
		Arm:        arm,
		Status:     res.Status,
		BodyLength: res.BodyLength,
		Body:       res.Body,
		Stale:      intercept.IsStaleSession(res),
		DurationMs: res.Duration.Milliseconds(),
	}
	if res.Status >= 300 && res.Status < 400 {
		if loc := res.Headers.Get("Location"); loc != "" && strings.Contains(strings.ToLower(loc), "login") {
			a.LoginRedirect = true
		}
	}
	if res.FinalURL != "" {
		if u, err := url.Parse(res.FinalURL); err == nil && strings.Contains(strings.ToLower(u.Path), "login") {
			a.LoginRedirect = true
		}
	}
	return a
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
