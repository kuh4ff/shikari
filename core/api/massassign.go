// Mass assignment arm (DESIGN.md section 8.3, R8).
//
// Reads the operator's own object with a GET, learns its schema from
// the response, then re-sends the write (POST/PATCH/PUT, or PATCH when
// no write was recorded) with exactly one extra field the UI never
// exposes. Field names are sourced in order: OpenAPI spec (via
// e.specFieldNames), response-body keys, then a small built-in list.
//
// Deviation from DESIGN section 8.3 / Q-R8-2: the JS-bundle source is
// UNAVAILABLE pre-R6, so it is not consulted. The sources actually
// used are recorded per field in mass-assign.jsonl (field_source) and
// per run in the record's field_sources list.
//
// Verdicts (section 8.3, section 8.6): mass-assignment ONLY when a
// follow-up GET shows the field persisted. An echoed value in the
// immediate mutation response is needs-review, never proof. A field
// that is neither echoed nor persisted is enforced (allow-list /
// server-side drop). Mutations need --approve (section 8.5): without
// it the arm still does the read-only GETs but sends no mutation and
// records verdict refused.
//
// JSON numbers decode as float64, so value comparison never assumes
// int (a float-formatted ID mismatch is a false needs-review).
// No raw bodies are ever written out: only verdicts, field names,
// statuses and lengths (section 2.3).
package api

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/core/intercept"
)

// builtinMassAssignFields is the last-resort field source: the small
// built-in list from DESIGN section 8.3. No brute-force field lists.
var builtinMassAssignFields = []string{"role", "is_admin", "isAdmin", "price", "accountBalance", "verified"}

func init() {
	registerArm("massassign", armMassAssign)
}

// massAssignRecord is one row of api/mass-assign.jsonl. No raw bodies,
// no values beyond the field name: only verdicts, statuses, lengths.
type massAssignRecord struct {
	Endpoint           string   `json:"endpoint"`
	Field              string   `json:"field,omitempty"`
	FieldSource        string   `json:"field_source,omitempty"`
	Verdict            string   `json:"verdict"` // candidate | needs-review | enforced | refused | skipped | error
	MutationStatus     int      `json:"mutation_status,omitempty"`
	FollowupStatus     int      `json:"followup_status,omitempty"`
	Echoed             bool     `json:"echoed"`
	Persisted          bool     `json:"persisted"`
	MutationBodyLength int      `json:"mutation_body_length,omitempty"`
	FollowupBodyLength int      `json:"followup_body_length,omitempty"`
	FieldSources       []string `json:"field_sources"`
	Note               string   `json:"note,omitempty"`
}

// fieldCandidate is one extra field to try, with the source that
// supplied its name (spec, response-body, or builtin).
type fieldCandidate struct {
	name   string
	source string
}

// armMassAssign tests each distinct recorded API GET endpoint for mass
// assignment: read own object, then one exactly-one-field mutation
// per candidate extra field, confirmed by a follow-up GET.
func armMassAssign(e *Engine, recs []*intercept.RecordedRequest) error {
	sessA, _, err := e.loadSessions()
	if err != nil {
		return fmt.Errorf("massassign: load sessions: %w", err)
	}
	seen := map[string]bool{}
	var gets []*intercept.RecordedRequest
	for _, rec := range recs {
		if rec == nil || rec.Method != "GET" {
			continue
		}
		key := rec.Method + " " + rec.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		gets = append(gets, rec)
	}
	for _, rec := range gets {
		if err := e.massAssignEndpoint(rec, sessA, recs); err != nil {
			return err
		}
	}
	return nil
}

// massAssignEndpoint runs the mass-assignment probe for one GET
// endpoint: baseline GET, candidate fields, one mutation per field,
// follow-up GET verdict.
func (e *Engine) massAssignEndpoint(getRec *intercept.RecordedRequest, sessA *intercept.SessionFile, recs []*intercept.RecordedRequest) error {
	sources := []string{"spec", "response-body", "builtin"}
	endpoint := "GET " + getRec.Path
	// NEXT141: per-endpoint aggregate cell maujooda record se,
	// extra request 0. Har exit par ek cell.
	var cellRecs []massAssignRecord
	baselineOK := false
	defer func() { e.emitMassAssignCell(getRec, cellRecs, baselineOK) }()
	record := func(rec massAssignRecord) error {
		cellRecs = append(cellRecs, rec)
		return e.appendJSONL("mass-assign.jsonl", rec)
	}

	baseline, err := e.sendAs(getRec, sessA)
	if err != nil {
		return record(massAssignRecord{
			Endpoint: endpoint, Verdict: "error", FieldSources: sources,
			Note: "baseline GET failed: " + redactErr(err),
		})
	}
	if baseline.Status != 200 {
		return record(massAssignRecord{
			Endpoint: endpoint, Verdict: "skipped", FieldSources: sources,
			Note: fmt.Sprintf("baseline GET status %d, not 200", baseline.Status),
		})
	}
	baselineOK = baseline.Status == 200
	baseObj, ok := parseJSONObject(baseline.Body)
	if !ok {
		return record(massAssignRecord{
			Endpoint: endpoint, Verdict: "skipped", FieldSources: sources,
			Note: "baseline GET body is not a JSON object",
		})
	}

	// Write method and base body: prefer a recorded write for the
	// same path (PATCH, then PUT, then POST); otherwise PATCH the
	// baseline object itself. A recorded body carrying a redacted
	// placeholder cannot be replayed, so fall back to the object.
	method := "PATCH"
	baseBody := baseObj
	if writeRec := findWriteRec(recs, getRec.Path); writeRec != nil {
		method = writeRec.Method
		if wb, ok := parseJSONObject(writeRec.BodyRaw); ok && !strings.Contains(writeRec.BodyRaw, "[REDACTED:") {
			baseBody = wb
		}
	}

	fields := candidateFields(e.specOnlyFieldNames(), baseObj, baseBody, e.opts.Limit)
	if len(fields) == 0 {
		return record(massAssignRecord{
			Endpoint: endpoint, Verdict: "skipped", FieldSources: sources,
			Note: "no extra field to try: spec, response body and built-in list add nothing to the write body",
		})
	}

	// Gate (DESIGN section 8.5): the read-only GETs above ran
	// without approval, but no mutation is sent without --approve.
	if !e.opts.Approved {
		names := make([]string, 0, len(fields))
		for _, f := range fields {
			names = append(names, f.name)
		}
		return record(massAssignRecord{
			Endpoint: endpoint, Verdict: "refused", FieldSources: sources,
			Note: fmt.Sprintf("mass-assignment mutations need --approve, nothing sent (%d candidate fields: %s)", len(fields), strings.Join(names, ", ")),
		})
	}

	writeEndpoint := method + " " + getRec.Path
	for _, f := range fields {
		rec, err := e.massAssignField(getRec, sessA, method, writeEndpoint, baseBody, f, sources)
		if rec != nil {
			cellRecs = append(cellRecs, *rec)
		}
		if err != nil {
			return err
		}
		e.think()
	}
	return nil
}

// massAssignField sends one exactly-one-field mutation and verifies
// it with a follow-up GET.
func (e *Engine) massAssignField(getRec *intercept.RecordedRequest, sessA *intercept.SessionFile, method, writeEndpoint string, baseBody map[string]any, f fieldCandidate, sources []string) (*massAssignRecord, error) {
	value := extraFieldValue(f.name)
	mutated := make(map[string]any, len(baseBody)+1)
	for k, v := range baseBody {
		mutated[k] = v
	}
	mutated[f.name] = value
	body, err := json.Marshal(mutated)
	if err != nil {
		return nil, fmt.Errorf("massassign: marshal mutation for field %s: %w", f.name, err)
	}

	headers := apiSessionHeaders(sessA, hostOf(getRec))
	headers["Content-Type"] = "application/json"
	mutRes, err := e.send(method, getRec.URL, body, headers, true)
	if err != nil {
		rec := massAssignRecord{
			Endpoint: writeEndpoint, Field: f.name, FieldSource: f.source,
			Verdict: "error", FieldSources: sources,
			Note: "mutation send failed: " + redactErr(err),
		}
		return &rec, e.appendJSONL("mass-assign.jsonl", rec)
	}
	echoed := false
	if mutObj, ok := parseJSONObject(mutRes.Body); ok {
		if got, present := mutObj[f.name]; present && jsonValueEqual(got, value) {
			echoed = true
		}
	}

	e.think()
	follow, err := e.sendAs(getRec, sessA)
	if err != nil {
		rec := massAssignRecord{
			Endpoint: writeEndpoint, Field: f.name, FieldSource: f.source,
			Verdict: "error", MutationStatus: mutRes.Status, Echoed: echoed,
			MutationBodyLength: mutRes.BodyLength, FieldSources: sources,
			Note: "follow-up GET failed: " + redactErr(err),
		}
		return &rec, e.appendJSONL("mass-assign.jsonl", rec)
	}
	persisted := false
	sameObject := true
	if folObj, ok := parseJSONObject(follow.Body); ok {
		if got, present := folObj[f.name]; present && jsonValueEqual(got, value) {
			persisted = true
		}
		// The persistence claim is only valid for the SAME object:
		// compare ids float-aware (JSON numbers decode as
		// float64, so 123, 123.0 and "123" are the same id).
		// A different object in the follow-up GET downgrades
		// a persisted-looking value to needs-review.
		if baseID, hasBase := baseBody["id"]; hasBase {
			if folID, hasFol := folObj["id"]; hasFol {
				sameObject = jsonValueEqual(folID, baseID)
			} else {
				sameObject = false
			}
		}
	}

	// Revert (phase374 P3): a persisted benign field on the own
	// object is restored by re-sending the original write body.
	// Best-effort and recorded; merge-style APIs may keep the
	// field, which the detail states honestly.
	revertNote := ""
	if persisted && sameObject {
		if rb, merr := json.Marshal(baseBody); merr == nil {
			if _, rerr := e.send(method, getRec.URL, rb, headers, true); rerr == nil {
				revertNote = "; revert attempted (original write body re-sent)"
			} else {
				revertNote = "; revert attempt failed: " + redactErr(rerr)
			}
		}
	}
	verdict := "enforced"
	detail := fmt.Sprintf("field %s: not persisted and not echoed (mutation %d, follow-up GET %d)", f.name, mutRes.Status, follow.Status)
	switch {
	case persisted && sameObject:
		verdict = "candidate"
		detail = fmt.Sprintf("field %s persisted in follow-up GET (mutation %d, follow-up GET %d)%s", f.name, mutRes.Status, follow.Status, revertNote)
	case persisted && !sameObject:
		verdict = "needs-review"
		detail = fmt.Sprintf("field %s present in follow-up GET (%d) but the follow-up object id differs from the baseline: same-object persistence unproven", f.name, follow.Status)
	case echoed:
		verdict = "needs-review"
		detail = fmt.Sprintf("field %s echoed in mutation response (%d) but absent from follow-up GET (%d): echo only, persistence unproven", f.name, mutRes.Status, follow.Status)
	}
	e.recordFinding(Finding{
		Kind: "mass-assignment", Endpoint: writeEndpoint, Field: f.name,
		Verdict: verdict, EvidenceRef: "api/mass-assign.jsonl", Detail: detail,
	})
	rec := massAssignRecord{
		Endpoint: writeEndpoint, Field: f.name, FieldSource: f.source,
		Verdict: verdict, MutationStatus: mutRes.Status, FollowupStatus: follow.Status,
		Echoed: echoed, Persisted: persisted,
		MutationBodyLength: mutRes.BodyLength, FollowupBodyLength: follow.BodyLength,
		FieldSources: sources, Note: detail,
	}
	return &rec, e.appendJSONL("mass-assign.jsonl", rec)
}

// candidateFields builds the ordered, deduped extra-field list:
// spec names first, then response-body keys, then the built-in list.
// A field already present in the write body is not extra and is
// skipped. When limit > 0 it caps the fields tried per endpoint.
func candidateFields(specNames []string, baseObj, baseBody map[string]any, limit int) []fieldCandidate {
	var out []fieldCandidate
	seen := map[string]bool{}
	add := func(name, source string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		if _, present := baseBody[name]; present {
			return
		}
		out = append(out, fieldCandidate{name: name, source: source})
	}
	for _, n := range specNames {
		add(n, "spec")
	}
	for _, k := range sortedKeys(baseObj) {
		add(k, "response-body")
	}
	for _, n := range builtinMassAssignFields {
		add(n, "builtin")
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// extraFieldValue picks an INERT probe value (phase374 BC30 P3:
// the old values role=admin / accountBalance=1000000 / is*=true
// were privilege-shaped and never reverted). Binding is proven by
// persistence of any value, so automation sends only the safe
// direction: a nonsense string, false for booleans, 1 for numbers.
func extraFieldValue(name string) any {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "is") || strings.Contains(lower, "verified") || strings.Contains(lower, "enabled") || strings.Contains(lower, "active") || strings.Contains(lower, "admin"):
		if strings.Contains(lower, "admin") && !strings.HasPrefix(lower, "is") {
			return "shikari-probe"
		}
		return false
	case strings.Contains(lower, "price") || strings.Contains(lower, "balance") || strings.Contains(lower, "amount") || strings.Contains(lower, "credit") || strings.Contains(lower, "discount"):
		return 1
	default:
		return "shikari-probe"
	}
}

// findWriteRec returns the recorded write (PATCH, then PUT, then
// POST) for a path, or nil when no write was recorded.
func findWriteRec(recs []*intercept.RecordedRequest, path string) *intercept.RecordedRequest {
	for _, method := range []string{"PATCH", "PUT", "POST"} {
		for _, rec := range recs {
			if rec != nil && rec.Method == method && rec.Path == path {
				return rec
			}
		}
	}
	return nil
}

// apiSessionHeaders builds Cookie / Authorization headers from a
// loaded session file for one host (R2 primitive, reused not
// re-implemented). Nil session means no auth headers.
func apiSessionHeaders(sf *intercept.SessionFile, host string) map[string]string {
	out := map[string]string{}
	if sf == nil {
		return out
	}
	cookies, auth := authz.SessionHeaders(sf, host)
	if len(cookies) > 0 {
		names := make([]string, 0, len(cookies))
		for name := range cookies {
			names = append(names, name)
		}
		sort.Strings(names)
		var parts []string
		for _, name := range names {
			parts = append(parts, name+"="+cookies[name])
		}
		out["Cookie"] = strings.Join(parts, "; ")
	}
	if auth != "" {
		out["Authorization"] = auth
	}
	return out
}

// hostOf returns the recorded host, falling back to the request URL.
func hostOf(rec *intercept.RecordedRequest) string {
	if rec.Host != "" {
		return rec.Host
	}
	u := rec.URL
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.Index(u, "/"); i >= 0 {
		u = u[:i]
	}
	return u
}

// parseJSONObject decodes a body as a JSON object.
func parseJSONObject(body string) (map[string]any, bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// sortedKeys returns the map keys in sorted order (deterministic
// field order: Go map iteration is random).
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// jsonValueEqual compares two JSON-decoded values. Numbers decode as
// float64, so int/float64/string-number forms compare numerically
// instead of by Go type: 123, 123.0 and "123" are the same value.
func jsonValueEqual(got, want any) bool {
	if gf, ok := toFloat(got); ok {
		if wf, ok := toFloat(want); ok {
			return gf == wf
		}
		return false
	}
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		return ok && g == w
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case nil:
		return got == nil
	default:
		return fmt.Sprintf("%v", got) == fmt.Sprintf("%v", want)
	}
}

// toFloat converts a JSON-decoded number (or a numeric string) to
// float64. The second return is false for non-numeric values.
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// redactErr shortens an error for a JSONL note without leaking
// session material: errors here come from the send path, which
// already redacts, but keep the note short regardless.
func redactErr(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200] + "...(truncated)"
	}
	return msg
}

// emitMassAssignCell per-endpoint aggregate cell (NEXT141):
// field-wise cell nahi. Candidate persisted+sameObject,
// proven-clean saare enforced + baseline 200 control,
// needs-review/error degraded, refused/skipped not-tested
// wajah verbatim. Revert natija signal me named.
func (e *Engine) emitMassAssignCell(getRec *intercept.RecordedRequest, recs []massAssignRecord, baselineOK bool) {
	if e.opts.OnCell == nil || len(recs) == 0 {
		return
	}
	cell := core.CellRecord{
		Endpoint: getRec.URL, Class: "api-surface",
		Method: "mass-assign-extra-field", Runner: "api-massassign",
	}
	if i := strings.Index(cell.Endpoint, "?"); i >= 0 {
		cell.Endpoint = cell.Endpoint[:i]
	}
	var candFields, reviewNotes, errNotes []string
	enforced, mutations := 0, 0
	revert := ""
	for _, r := range recs {
		if r.MutationStatus != 0 {
			mutations++
		}
		switch r.Verdict {
		case "candidate":
			candFields = append(candFields, r.Field)
			if strings.Contains(r.Note, "revert") {
				revert = "; revert attempted (original write body re-sent)"
				if strings.Contains(r.Note, "revert attempt failed") {
					revert = "; revert attempt failed"
				}
			}
		case "enforced":
			enforced++
		case "needs-review":
			reviewNotes = append(reviewNotes, r.Note)
		case "error":
			errNotes = append(errNotes, r.Note)
		}
	}
	switch {
	case len(candFields) > 0:
		cell.Verdict = core.CellCandidate
		cell.Probes = mutations
		cell.ControlOK = baselineOK
		cell.ControlStatus = 200
		cell.Signal = fmt.Sprintf("%d field(s) persisted+sameObject in follow-up GET: %s%s; candidate confirmed nahi, validate decide karega",
			len(candFields), strings.Join(candFields, ","), revert)
	case len(reviewNotes) > 0 || len(errNotes) > 0:
		cell.Verdict = core.CellDegraded
		cell.Probes = mutations
		notes := append(reviewNotes, errNotes...)
		cell.Reason = "needs-review/error: " + strings.Join(notes, "; ")
	case enforced > 0 && baselineOK:
		cell.Verdict = core.CellProvenClean
		cell.Probes = mutations
		cell.ControlOK = true
		cell.ControlStatus = 200
		cell.Signal = fmt.Sprintf("saare %d extra field enforced (allow-list drop), baseline 200 control, mutation+followup dono chale", enforced)
	default:
		// refused / skipped: wajah verbatim pehle record se.
		cell.Verdict = core.CellNotTested
		cell.Reason = recs[0].Note
		if cell.Reason == "" {
			cell.Reason = "mass-assign " + recs[0].Verdict
		}
	}
	if ok, _ := core.ValidCellRecord(cell); ok {
		e.opts.OnCell(cell)
	}
}
