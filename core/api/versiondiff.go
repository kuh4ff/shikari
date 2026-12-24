// Version-diff arm (DESIGN.md section 8.3, R8).
//
// For each API operation found in both v1 and v2, replays the same
// request against both and diffs with R4's differ (detect.Compare,
// reused, never re-implemented). Reports status changes, removed
// fields, latency changes, and authz differences: a v1 endpoint that
// enforces ownership and a v2 that does not is a candidate, decided
// with a session swap via e.sendAs plus authz.VerdictFor when two
// sessions exist. Without sessions authz is recorded as unmeasured,
// never guessed.
//
// Read-only GETs only: no --approve needed (DESIGN section 8.5).
// No raw bodies are ever written out: only verdicts, field names,
// statuses, lengths and diffs (section 2.3).
package api

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"shikari/core/authz"
	"shikari/core/detect"
	"shikari/core/intercept"
)

func init() {
	registerArm("versiondiff", armVersionDiff)
}

// versionDiffRecord is one row of api/version-diff.jsonl. No raw
// bodies: only verdicts, field names, statuses, similarity,
// durations and the authz verdicts.
type versionDiffRecord struct {
	EndpointV1     string   `json:"endpoint_v1"`
	EndpointV2     string   `json:"endpoint_v2"`
	Verdict        string   `json:"verdict"` // differs | same | candidate | error
	StatusV1       int      `json:"status_v1,omitempty"`
	StatusV2       int      `json:"status_v2,omitempty"`
	StatusChanged  bool     `json:"status_changed"`
	Similarity     float64  `json:"similarity"`
	DifferingWords []string `json:"differing_words,omitempty"`
	RemovedFields  []string `json:"removed_fields,omitempty"`
	HeaderDiff     []string `json:"header_diff,omitempty"`
	LatencyMsV1    int64    `json:"latency_ms_v1"`
	LatencyMsV2    int64    `json:"latency_ms_v2"`
	LatencyChanged bool     `json:"latency_changed"`
	Authz          string   `json:"authz"` // measured | unmeasured
	AuthzV1        string   `json:"authz_v1,omitempty"`
	AuthzV2        string   `json:"authz_v2,omitempty"`
	Note           string   `json:"note,omitempty"`
}

var versionSegmentRe = regexp.MustCompile(`^v[0-9]+$`)

// versionPair groups the v1 and v2 recordings of one operation.
type versionPair struct {
	key    string // method + " " + path with the version segment normalised
	method string
	v1     *intercept.RecordedRequest
	v2     *intercept.RecordedRequest
}

// armVersionDiff replays each v1/v2 operation pair against both
// versions and diffs the responses with R4's differ.
func armVersionDiff(e *Engine, recs []*intercept.RecordedRequest) error {
	sessA, sessB, err := e.loadSessions()
	if err != nil {
		return fmt.Errorf("versiondiff: load sessions: %w", err)
	}
	pairs := versionPairs(recs)
	for _, p := range pairs {
		if err := e.versionDiffPair(p, sessA, sessB); err != nil {
			return err
		}
	}
	return nil
}

// versionPairs groups recorded GETs by operation with the version
// segment normalised, keeping only operations found in BOTH v1 and
// v2 (DESIGN section 8.3). Sorted by key for a deterministic run.
func versionPairs(recs []*intercept.RecordedRequest) []versionPair {
	byKey := map[string]*versionPair{}
	for _, rec := range recs {
		if rec == nil || rec.Method != "GET" {
			continue
		}
		version, norm, ok := splitVersion(rec.Path)
		if !ok || (version != "v1" && version != "v2") {
			continue
		}
		key := rec.Method + " " + norm
		p, exists := byKey[key]
		if !exists {
			p = &versionPair{key: key, method: rec.Method}
			byKey[key] = p
		}
		if version == "v1" && p.v1 == nil {
			p.v1 = rec
		}
		if version == "v2" && p.v2 == nil {
			p.v2 = rec
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []versionPair
	for _, k := range keys {
		p := byKey[k]
		if p.v1 != nil && p.v2 != nil {
			out = append(out, *p)
		}
	}
	return out
}

// splitVersion finds the first path segment shaped v<digits> and
// returns it plus the path with that segment replaced by
// "{version}". Later segments (for example /v1/users/v2) are left
// alone: only the API version prefix counts.
func splitVersion(path string) (version, normalised string, ok bool) {
	parts := strings.Split(path, "/")
	for i, seg := range parts {
		if versionSegmentRe.MatchString(seg) {
			parts[i] = "{version}"
			return seg, strings.Join(parts, "/"), true
		}
	}
	return "", "", false
}

// versionDiffPair replays one v1/v2 pair, diffs with detect.Compare,
// and decides the verdict.
func (e *Engine) versionDiffPair(p versionPair, sessA, sessB *intercept.SessionFile) error {
	v1ep := p.method + " " + p.v1.Path
	v2ep := p.method + " " + p.v2.Path

	r1, err := e.sendAs(p.v1, sessA)
	if err != nil {
		return e.appendJSONL("version-diff.jsonl", versionDiffRecord{
			EndpointV1: v1ep, EndpointV2: v2ep, Verdict: "error", Authz: authzState(sessA, sessB),
			Note: "v1 replay failed: " + redactErr(err),
		})
	}
	e.think()
	r2, err := e.sendAs(p.v2, sessA)
	if err != nil {
		return e.appendJSONL("version-diff.jsonl", versionDiffRecord{
			EndpointV1: v1ep, EndpointV2: v2ep, Verdict: "error",
			StatusV1: r1.Status, Authz: authzState(sessA, sessB),
			Note: "v2 replay failed: " + redactErr(err),
		})
	}

	diff := detect.Compare(r1, r2)
	removed := removedTopLevelFields(r1.Body, r2.Body)
	lat1, lat2 := r1.Duration.Milliseconds(), r2.Duration.Milliseconds()
	latChanged := latencyChanged(lat1, lat2)

	authzMeasured := sessA != nil && sessB != nil
	authzV1, authzV2 := "", ""
	authzDrop := false
	if authzMeasured {
		e.think()
		b1, b1err := e.sendAs(p.v1, sessB)
		e.think()
		b2, b2err := e.sendAs(p.v2, sessB)
		if b1err == nil && b2err == nil {
			authzV1 = authz.VerdictFor(toArmResult(r1, "baseline"), toArmResult(b1, "account-b"), objectIDPresent(r1.Body, b1.Body))
			authzV2 = authz.VerdictFor(toArmResult(r2, "baseline"), toArmResult(b2, "account-b"), objectIDPresent(r2.Body, b2.Body))
			authzDrop = authzV1 == "enforced" && authzV2 == "bypassed"
		} else {
			authzV1, authzV2 = "error", "error"
		}
	}

	verdict := diff.Verdict
	switch {
	case authzDrop:
		verdict = "candidate"
	case diff.Verdict == "differs":
		verdict = "differs"
	default:
		verdict = "same"
	}

	field := ""
	if len(removed) > 0 {
		field = strings.Join(removed, ",")
	} else if len(diff.DifferingWords) > 0 {
		words := diff.DifferingWords
		if len(words) > 3 {
			words = words[:3]
		}
		field = strings.Join(words, ",")
	}

	detail := fmt.Sprintf("v1 %d vs v2 %d, similarity %.3f", r1.Status, r2.Status, diff.Similarity)
	if diff.StatusChanged {
		detail += fmt.Sprintf("; status changed %d -> %d", r1.Status, r2.Status)
	}
	if len(removed) > 0 {
		detail += "; removed fields: " + strings.Join(removed, ", ")
	}
	if len(diff.DifferingWords) > 0 {
		detail += "; differing words: " + strings.Join(diff.DifferingWords, ", ")
	}
	if latChanged {
		detail += fmt.Sprintf("; latency changed %dms -> %dms", lat1, lat2)
	}
	if authzMeasured {
		detail += fmt.Sprintf("; authz v1 %s, v2 %s", authzV1, authzV2)
		if authzDrop {
			detail += " (authz drop: v1 enforces ownership, v2 does not)"
		}
	} else {
		detail += "; authz unmeasured (no second session)"
	}

	e.recordFinding(Finding{
		Kind: "version-diff", Endpoint: v1ep + " vs " + v2ep, Field: field,
		Verdict: verdict, EvidenceRef: "api/version-diff.jsonl", Detail: detail,
	})
	return e.appendJSONL("version-diff.jsonl", versionDiffRecord{
		EndpointV1: v1ep, EndpointV2: v2ep, Verdict: verdict,
		StatusV1: r1.Status, StatusV2: r2.Status, StatusChanged: diff.StatusChanged,
		Similarity: diff.Similarity, DifferingWords: diff.DifferingWords,
		RemovedFields: removed, HeaderDiff: diff.HeaderDiff,
		LatencyMsV1: lat1, LatencyMsV2: lat2, LatencyChanged: latChanged,
		Authz: authzState(sessA, sessB), AuthzV1: authzV1, AuthzV2: authzV2,
		Note: detail,
	})
}

// authzState names whether the authz comparison could run.
func authzState(sessA, sessB *intercept.SessionFile) string {
	if sessA != nil && sessB != nil {
		return "measured"
	}
	return "unmeasured"
}

// removedTopLevelFields lists top-level JSON keys present in the v1
// body but absent from the v2 body, sorted. Unparseable bodies yield
// no removed fields (the R4 differ still names word diffs).
func removedTopLevelFields(v1Body, v2Body string) []string {
	v1, ok1 := parseJSONObject(v1Body)
	v2, ok2 := parseJSONObject(v2Body)
	if !ok1 || !ok2 {
		return nil
	}
	var out []string
	for k := range v1 {
		if _, present := v2[k]; !present {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// latencyChanged reports a material latency change: an absolute gap
// of at least 50ms AND at least a 2x ratio. Small absolute jitters
// on fast endpoints are noise, not a finding.
func latencyChanged(d1, d2 int64) bool {
	delta := d1 - d2
	if delta < 0 {
		delta = -delta
	}
	if delta < 50 {
		return false
	}
	if d1 == 0 || d2 == 0 {
		return true
	}
	hi, lo := d1, d2
	if lo > hi {
		hi, lo = lo, hi
	}
	return hi >= 2*lo
}

// toArmResult lives in graphql.go (2-arg form, shared by both
// arms — it returns a non-nil error arm for a nil result and
// records the arm name; the 1-arg duplicate that was here was
// removed at merge, its call sites updated to pass the arm name).

// objectIDPresent reports whether the B-arm body carries the object
// from the A-arm body, matched on its "id" field. Numeric ids match
// on the `"id":<n>` form (a bare "1" matches everywhere and proves
// nothing); string ids match on the quoted form.
func objectIDPresent(aBody, bBody string) bool {
	aObj, ok := parseJSONObject(aBody)
	if !ok {
		return false
	}
	id, present := aObj["id"]
	if !present || id == nil {
		return false
	}
	canon := canonicalJSONValue(id)
	if canon == "" {
		return false
	}
	if strings.Contains(bBody, `"id":`+canon) || strings.Contains(bBody, `"id": `+canon) {
		return true
	}
	if _, isStr := id.(string); isStr {
		return strings.Contains(bBody, canon)
	}
	return false
}

// canonicalJSONValue renders a JSON-decoded value the way it
// appears in a compact body: numbers without a decimal point when
// integral (123, not 123.0), strings quoted.
func canonicalJSONValue(v any) string {
	switch n := v.(type) {
	case float64:
		return strconv.FormatFloat(n, 'f', -1, 64)
	case string:
		return strconv.Quote(n)
	case bool:
		if n {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}
