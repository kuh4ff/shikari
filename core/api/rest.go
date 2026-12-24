// rest.go - REST arm (DESIGN.md section 8.3).
//
// Header-based identity: replay a recorded API GET with one
// trust-confusion header at a time (X-Forwarded-For,
// X-Original-URL, X-Rewrite-URL, loopback/RFC1918 values),
// read-only GETs first, diffed against the plain baseline
// with detect.Compare. Verb tampering mutates exactly one
// field - the method - GET to POST/PUT/DELETE, and needs
// --approve per section 8.5.
package api

import (
	"fmt"

	"shikari/core/detect"
	"shikari/core/intercept"
)

// headerProbe is one trust-confusion header + value.
type headerProbe struct {
	name  string
	value string
}

// restRow is one row of api/rest.jsonl: verdicts, header
// names, statuses and diff summaries only - never bodies.
type restRow struct {
	Kind           string   `json:"kind"` // header-identity | verb-tamper
	Endpoint       string   `json:"endpoint"`
	Header         string   `json:"header,omitempty"`
	Method         string   `json:"method,omitempty"`
	BaselineStatus int      `json:"baseline_status,omitempty"`
	Status         int      `json:"status,omitempty"`
	Verdict        string   `json:"verdict"`
	DifferingWords []string `json:"differing_words,omitempty"`
	Detail         string   `json:"detail,omitempty"`
}

func init() {
	registerArm("rest", runREST)
}

func runREST(e *Engine, recs []*intercept.RecordedRequest) error {
	gets := restGETEndpoints(recs)
	if e.opts.Limit > 0 && len(gets) > e.opts.Limit {
		gets = gets[:e.opts.Limit]
	}
	for _, rec := range gets {
		e.restHeaderIdentity(rec)
		e.restVerbTamper(rec)
	}
	return nil
}

// restGETEndpoints returns the distinct recorded API GET
// requests, in recorded order.
func restGETEndpoints(recs []*intercept.RecordedRequest) []*intercept.RecordedRequest {
	seen := map[string]bool{}
	var out []*intercept.RecordedRequest
	for _, r := range recs {
		if r.Method != "GET" {
			continue
		}
		key := r.Method + " " + r.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out
}

// headerProbesFor builds the trust-confusion probes for one
// recorded GET: loopback/RFC1918 identity values, one header
// per probe (exactly one field mutated per send).
func headerProbesFor(rec *intercept.RecordedRequest) []headerProbe {
	return []headerProbe{
		{"X-Forwarded-For", "127.0.0.1"},
		{"X-Forwarded-For", "10.0.0.1"},
		{"X-Original-URL", rec.Path},
		{"X-Rewrite-URL", rec.Path},
	}
}

// restHeaderIdentity replays one GET with each confusion
// header and diffs it against the plain baseline.
func (e *Engine) restHeaderIdentity(rec *intercept.RecordedRequest) {
	endpoint := rec.Method + " " + rec.Path
	baseline, err := e.send("GET", rec.URL, nil, nil, false)
	if err != nil {
		e.skipped = append(e.skipped, fmt.Sprintf("rest %s: baseline GET failed: %s", endpoint, err.Error()))
		return
	}
	for _, probe := range headerProbesFor(rec) {
		headers := map[string]string{probe.name: probe.value}
		mutated, err := e.send("GET", rec.URL, nil, headers, false)
		row := restRow{Kind: "header-identity", Endpoint: endpoint, Header: probe.name, BaselineStatus: baseline.Status}
		if err != nil {
			row.Verdict = "unmeasured"
			row.Detail = "probe send failed: " + err.Error()
			_ = e.appendJSONL("rest.jsonl", row)
			continue
		}
		row.Status = mutated.Status
		diff := detect.Compare(baseline, mutated)
		row.DifferingWords = diff.DifferingWords
		switch {
		case (baseline.Status == 401 || baseline.Status == 403) && mutated.Status == 200:
			row.Verdict = "candidate"
			row.Detail = fmt.Sprintf("header %s=%s turned %d into 200", probe.name, probe.value, baseline.Status)
		case diff.Verdict == "differs":
			row.Verdict = "needs-review"
			row.Detail = fmt.Sprintf("header %s=%s changed the response (status %d to %d)", probe.name, probe.value, baseline.Status, mutated.Status)
		default:
			row.Verdict = "enforced"
			row.Detail = fmt.Sprintf("header %s=%s had no effect (status %d)", probe.name, probe.value, mutated.Status)
		}
		_ = e.appendJSONL("rest.jsonl", row)
		e.recordFinding(Finding{Kind: "rest-header-identity", Endpoint: endpoint, Field: probe.name, Verdict: row.Verdict, EvidenceRef: "api/rest.jsonl", Detail: row.Detail})
	}
}

// restVerbTamper mutates exactly one field - the method -
// from GET to POST, PUT and DELETE on the same path. Needs
// --approve per section 8.5; without it the probes are
// refused with a note and nothing is sent.
func (e *Engine) restVerbTamper(rec *intercept.RecordedRequest) {
	endpoint := rec.Method + " " + rec.Path
	if !e.opts.Approved {
		_ = e.appendJSONL("rest.jsonl", restRow{Kind: "verb-tamper", Endpoint: endpoint, Verdict: "unmeasured", Detail: "verb tampering needs --approve (refused, nothing sent)"})
		return
	}
	baseline, err := e.send("GET", rec.URL, nil, nil, false)
	if err != nil {
		e.skipped = append(e.skipped, fmt.Sprintf("rest %s: verb-tamper baseline GET failed: %s", endpoint, err.Error()))
		return
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		res, err := e.send(method, rec.URL, nil, nil, true)
		row := restRow{Kind: "verb-tamper", Endpoint: endpoint, Method: method, BaselineStatus: baseline.Status}
		if err != nil {
			row.Verdict = "unmeasured"
			row.Detail = "probe send failed: " + err.Error()
			_ = e.appendJSONL("rest.jsonl", row)
			continue
		}
		row.Status = res.Status
		switch {
		case res.Status >= 200 && res.Status < 300:
			diff := detect.Compare(baseline, res)
			row.DifferingWords = diff.DifferingWords
			row.Verdict = "candidate"
			row.Detail = fmt.Sprintf("%s on a GET path returned %d", method, res.Status)
		case res.Status == 405 || res.Status == 404 || res.Status == 401 || res.Status == 403:
			row.Verdict = "enforced"
			row.Detail = fmt.Sprintf("%s refused with %d", method, res.Status)
		default:
			row.Verdict = "needs-review"
			row.Detail = fmt.Sprintf("%s returned %d", method, res.Status)
		}
		_ = e.appendJSONL("rest.jsonl", row)
		e.recordFinding(Finding{Kind: "rest-verb-tampering", Endpoint: endpoint, Field: method, Verdict: row.Verdict, EvidenceRef: "api/rest.jsonl", Detail: row.Detail})
	}
}
