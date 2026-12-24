package authz

// objects.go — object-ID harvester + substitution engine
// (DESIGN.md §4.3).
//
// Harvest sources (DESIGN §4.3 says "responses.jsonl bodies +
// recorded URLs"; deviation recorded in REPORT.md §4: R1's
// ResponseSummary carries no body — status/length/timing/
// redacted headers only — so there is no response body to scan
// in responses.jsonl. The harvester scans the recorded request
// URLs + redacted request bodies, and the live replay response
// bodies the driver holds in memory. The dedup rule is
// distinct by (kind, value)).
//
// Substitution is an exactly-one-field mutation (R1 invariant,
// reused): every generated replay differs from its baseline in
// exactly one field, counted before send; len != 1 is refused.
// Neighbour-ID enumeration (N±1, ±2, ±10) was REMOVED
// 2026-12-17 (P0-1, standing rule: never enumerate a
// neighbour's object IDs — a01 deleted it in phase374 H01 and
// R2 kept it). Substitutions now use only object IDs actually
// harvested from the operator's own recorded traffic /
// baseline bodies (the other test account's known objects).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"shikari/core/intercept"
)

// HarvestedObject is one row of objects.jsonl.
type HarvestedObject struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"` // numeric | uuid | slug | base64 | email | username
	SourceRequestID string `json:"source_request_id"`
	OwnerAccount    string `json:"owner_account"`
	FirstSeen       string `json:"first_seen"` // RFC 3339, capture time of the source request
	// Location/Field: where the id was harvested
	// (path|query|body-json|graphql-variables|body-form|header).
	Location string `json:"location,omitempty"`
	Field    string `json:"field,omitempty"`
}

// Object kinds.
const (
	KindNumeric  = "numeric"
	KindUUID     = "uuid"
	KindSlug     = "slug"
	KindBase64   = "base64"
	KindEmail    = "email"
	KindUsername = "username"
)

// DefaultEnumBound / HardEnumCap bound the harvested-object
// substitution count per endpoint (field names kept for
// summary/config compatibility; neighbour enumeration itself
// is deleted — see the package note above).
const (
	DefaultEnumBound = 10
	HardEnumCap      = 30
)

var (
	uuidRe     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	emailRe    = regexp.MustCompile(`(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	idKeyRe    = regexp.MustCompile(`(?i)"(id|uuid|uid|user_?id|account_?id|order_?id|invoice_?id|doc_?id|file_?id|object_?id|[a-z0-9_]*_id|slug|ref|token)"\s*:\s*"?([^",}\s]+)"?`)
	numericVal = regexp.MustCompile(`^\d+$`)
	// base64-ish: 20+ chars, mixed case/digits with +/= or -_
	// (URL-safe), in an id-like value position.
	base64Val = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{20,}$`)
	slugVal   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{5,63}$`)
)

// idLikeName reports whether a parameter name is id-like
// (DESIGN §2.2.3).
func idLikeName(name string) bool {
	n := strings.ToLower(name)
	switch {
	case n == "id" || n == "uuid" || n == "uid" || n == "slug" || n == "ref":
		return true
	case strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id"):
		return true
	case strings.Contains(n, "user") || strings.Contains(n, "account") ||
		strings.Contains(n, "order") || strings.Contains(n, "invoice") ||
		strings.Contains(n, "doc") || strings.Contains(n, "file") ||
		strings.Contains(n, "object"):
		return true
	}
	return false
}

// HarvestFromText scans one text (a recorded URL, a redacted
// request body, or a live replay response body) for id-like
// values. owner is the account label that owns the values
// ("" when unknown); sourceReqID / firstSeen identify the
// source. Values are deduped by (kind, value) by the caller
// (see DedupObjects); this function returns one row per hit.
func HarvestFromText(text, sourceReqID, owner, firstSeen string) []HarvestedObject {
	if text == "" {
		return nil
	}
	var out []HarvestedObject
	add := func(id, kind string) {
		if id == "" {
			return
		}
		out = append(out, HarvestedObject{ID: id, Kind: kind,
			SourceRequestID: sourceReqID, OwnerAccount: owner, FirstSeen: firstSeen})
	}
	// UUIDs anywhere in the text.
	for _, m := range uuidRe.FindAllString(text, -1) {
		add(strings.ToLower(m), KindUUID)
	}
	// Emails anywhere in the text.
	for _, m := range emailRe.FindAllString(text, -1) {
		add(strings.ToLower(m), KindEmail)
	}
	// JSON "key": value pairs with id-like keys.
	for _, m := range idKeyRe.FindAllStringSubmatch(text, -1) {
		key, val := m[1], m[2]
		lk := strings.ToLower(key)
		switch {
		case lk == "slug":
			if slugVal.MatchString(val) {
				add(val, KindSlug)
			}
		case numericVal.MatchString(val):
			add(val, KindNumeric)
		case uuidRe.MatchString(val):
			add(strings.ToLower(val), KindUUID)
		case base64Val.MatchString(val):
			add(val, KindBase64)
		case lk == "email" || strings.Contains(lk, "email"):
			if emailRe.MatchString(val) {
				add(strings.ToLower(val), KindEmail)
			}
		case lk == "username" || lk == "user" || lk == "login":
			add(val, KindUsername)
		}
	}
	// URL query params with id-like names.
	if u, err := url.Parse(text); err == nil && u.RawQuery != "" {
		for name, vals := range u.Query() {
			if !idLikeName(name) {
				continue
			}
			for _, v := range vals {
				switch {
				case numericVal.MatchString(v):
					add(v, KindNumeric)
				case uuidRe.MatchString(v):
					add(strings.ToLower(v), KindUUID)
				case base64Val.MatchString(v):
					add(v, KindBase64)
				case slugVal.MatchString(v) && strings.Contains(v, "-"):
					add(v, KindSlug)
				}
			}
		}
		// Numeric path segments: /users/123, /orders/456/edit.
		// Year (2026) and version (v2) segments are not objects.
		for _, seg := range strings.Split(u.Path, "/") {
			if numericVal.MatchString(seg) && !isYearSegment(seg) {
				add(seg, KindNumeric)
			}
		}
	}
	return out
}

// HarvestFromRequest harvests object IDs from one recorded
// request: its URL (path + query) and its redacted body
// (BodyRaw + parsed JSON/form values). The recorded body is
// redacted, so secret-named fields never yield values here —
// IDs are not secret-named, so they survive redaction.
func HarvestFromRequest(req *intercept.RecordedRequest) []HarvestedObject {
	if req == nil {
		return nil
	}
	firstSeen := req.Ts.Format("2006-01-02T15:04:05Z07:00")
	owner := ""
	if parts := strings.SplitN(req.SessionID, ":", 2); len(parts) == 2 {
		owner = parts[1]
	}
	out := HarvestFromText(req.URL, req.ID, owner, firstSeen)
	out = append(out, HarvestFromText(req.BodyRaw, req.ID, owner, firstSeen)...)
	out = append(out, HarvestBodyObjects(req.BodyRaw, req.ID, owner, firstSeen)...)
	out = append(out, HarvestHeaderObjects(req.Headers, req.ID, owner, firstSeen)...)
	return out
}

// DedupObjects drops duplicate (kind, value) pairs, keeping
// the first occurrence (earliest source). The dedup rule is
// stated in every summary that quotes an object count.
func DedupObjects(in []HarvestedObject) []HarvestedObject {
	seen := map[string]int{}
	var out []HarvestedObject
	for _, o := range in {
		key := o.Kind + "|" + o.ID
		if idx, dup := seen[key]; dup {
			// Owner-labelled copy wins: swap cells require it.
			if out[idx].OwnerAccount == "" && o.OwnerAccount != "" {
				out[idx] = o
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, o)
	}
	return out
}

// SortObjects orders objects deterministically (kind, then id)
// so objects.jsonl is stable across runs.
func SortObjects(in []HarvestedObject) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Kind != in[j].Kind {
			return in[i].Kind < in[j].Kind
		}
		return in[i].ID < in[j].ID
	})
}

// Substitution is one exactly-one-field mutation of a recorded
// request, described with the shared intercept.Mutation type
// so the R1 invariant vocabulary carries over. Field is the
// human-readable location ("query[id]", "path[2]",
// "body[user_id]"); the Mutation carries Kind/Name/Old/New.
type Substitution struct {
	Field    string
	Mutation intercept.Mutation
	// Apply builds the mutated send params from the baseline
	// send params. Exactly one field changes.
	Apply func(baseline SendParams) SendParams
}

// SendParams is one sendable request: what DoRaw receives.
// CountSendDiffs counts differing fields between two sends
// (method, URL, each header name, body) — the R1 invariant
// in send form.
type SendParams struct {
	Method      string
	URL         string
	Headers     map[string]string
	Body        []byte
	ContentType string
}

// CountSendDiffs counts the fields that differ between two
// sends. A substitution must score exactly 1.
func CountSendDiffs(a, b SendParams) int {
	n := 0
	if a.Method != b.Method {
		n++
	}
	if a.URL != b.URL {
		n++
	}
	if string(a.Body) != string(b.Body) {
		n++
	}
	for name, av := range a.Headers {
		if bv, ok := b.Headers[name]; !ok || bv != av {
			n++
		}
	}
	for name := range b.Headers {
		if _, ok := a.Headers[name]; !ok {
			n++
		}
	}
	return n
}

// SubstitutionsForRequest builds the substitution set for one
// recorded request from HARVESTED object IDs only: numeric,
// UUID and username/email values seen in the operator's own
// recorded traffic / baseline bodies. Neighbour-ID guessing
// is deleted (P0-1). Each substitution mutates exactly one
// field; enumBound caps the numeric set per endpoint.
func SubstitutionsForRequest(req *intercept.RecordedRequest, pool []HarvestedObject, enumBound int) []Substitution {
	if req == nil {
		return nil
	}
	// Owner label mandatory: an unlabelled id has no
	// expected-deny claim, so it never becomes a cell.
	pool = OwnerLabelled(pool)
	if enumBound <= 0 {
		enumBound = DefaultEnumBound
	}
	if enumBound > HardEnumCap {
		enumBound = HardEnumCap
	}
	var out []Substitution
	u, err := url.Parse(req.URL)
	if err != nil {
		return nil
	}
	// Harvested numeric-ID substitution: swap a numeric ID in
	// the URL (query or path) only for a numeric ID actually
	// harvested from recorded traffic / baseline bodies —
	// never a neighbour guess (N±1/±2/±10 deleted, P0-1).
	// Bounded by enumBound substitutions per endpoint.
	numericCount := 0
	var reqNumeric []string
	seenNum := map[string]bool{}
	for _, vals := range req.Query {
		if len(vals) > 0 && numericVal.MatchString(vals[0]) && !seenNum[vals[0]] {
			seenNum[vals[0]] = true
			reqNumeric = append(reqNumeric, vals[0])
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if numericVal.MatchString(seg) && !seenNum[seg] {
			seenNum[seg] = true
			reqNumeric = append(reqNumeric, seg)
		}
	}
	sort.Strings(reqNumeric)
	for _, have := range reqNumeric {
		for _, o := range pool {
			if o.Kind != KindNumeric || o.ID == have || numericCount >= enumBound {
				continue
			}
			numericCount++
			oldVal, newVal := have, o.ID
			mut := intercept.Mutation{Kind: "query-param", Name: "object-id", Old: oldVal, New: newVal}
			out = append(out, Substitution{
				Field:    "object-id",
				Mutation: mut,
				Apply: func(base SendParams) SendParams {
					cp := cloneSendParams(base)
					nu, _ := url.Parse(base.URL)
					q := nu.Query()
					replaced := false
					for name, vals := range q {
						for i, v := range vals {
							if v == oldVal && !replaced {
								vals[i] = newVal
								replaced = true
							}
						}
						q[name] = vals
					}
					if replaced {
						nu.RawQuery = q.Encode()
						cp.URL = nu.String()
						return cp
					}
					parts := strings.Split(nu.Path, "/")
					for i, seg := range parts {
						if seg == oldVal {
							parts[i] = newVal
							break
						}
					}
					nu.Path = strings.Join(parts, "/")
					cp.URL = nu.String()
					return cp
				},
			})
		}
	}
	// Harvested-UUID substitution: swap the request's UUID (in
	// URL or body) for a harvested UUID of another object.
	var reqUUIDs []string
	for _, m := range uuidRe.FindAllString(req.URL, -1) {
		reqUUIDs = append(reqUUIDs, strings.ToLower(m))
	}
	for _, m := range uuidRe.FindAllString(req.BodyRaw, -1) {
		reqUUIDs = append(reqUUIDs, strings.ToLower(m))
	}
	for _, have := range reqUUIDs {
		for _, o := range pool {
			if o.Kind != KindUUID || o.ID == have {
				continue
			}
			oldVal, newVal := have, o.ID
			mut := intercept.Mutation{Kind: "query-param", Name: "uuid", Old: oldVal, New: newVal}
			out = append(out, Substitution{
				Field:    "uuid",
				Mutation: mut,
				Apply: func(base SendParams) SendParams {
					cp := cloneSendParams(base)
					// Exactly one location: the URL when the
					// UUID is in it, else the body — never both.
					if strings.Contains(base.URL, oldVal) {
						cp.URL = strings.Replace(base.URL, oldVal, newVal, 1)
					} else {
						cp.Body = []byte(strings.Replace(string(base.Body), oldVal, newVal, 1))
					}
					return cp
				},
			})
		}
	}
	// Username/email substitution in paths and bodies: swap a
	// harvested username/email value wherever it appears in
	// the URL or the body (exactly one location per replay —
	// the Apply replaces the first occurrence in the URL, else
	// the first in the body, never both).
	for _, o := range pool {
		if o.Kind != KindEmail && o.Kind != KindUsername {
			continue
		}
		if !strings.Contains(req.URL, o.ID) && !strings.Contains(req.BodyRaw, o.ID) {
			continue
		}
		oldVal := o.ID
		// The substitution needs a DIFFERENT value of the
		// same kind; pair each harvested value with the next
		// distinct harvested value of the same kind.
		var peer string
		for _, p := range pool {
			if p.Kind == o.Kind && p.ID != o.ID {
				peer = p.ID
				break
			}
		}
		if peer == "" {
			continue
		}
		mut := intercept.Mutation{Kind: "body-key", Name: o.Kind, Old: oldVal, New: peer}
		out = append(out, Substitution{
			Field:    o.Kind,
			Mutation: mut,
			Apply: func(base SendParams) SendParams {
				cp := cloneSendParams(base)
				if strings.Contains(base.URL, oldVal) {
					cp.URL = strings.Replace(base.URL, oldVal, peer, 1)
				} else {
					cp.Body = []byte(strings.Replace(string(base.Body), oldVal, peer, 1))
				}
				return cp
			},
		})
	}
	return out
}

func cloneSendParams(p SendParams) SendParams {
	cp := p
	cp.Headers = map[string]string{}
	for k, v := range p.Headers {
		cp.Headers[k] = v
	}
	cp.Body = append([]byte(nil), p.Body...)
	return cp
}

// WriteObjectsJSONL writes the harvested pool to objects.jsonl
// (one JSON object per line, sorted, deduped).
func WriteObjectsJSONL(path string, pool []HarvestedObject) error {
	pool = DedupObjects(pool)
	SortObjects(pool)
	var b strings.Builder
	enc := json.NewEncoder(&b)
	for _, o := range pool {
		if err := enc.Encode(o); err != nil {
			return fmt.Errorf("authz objects: encode: %w", err)
		}
	}
	return writeFileAtomic(path, []byte(b.String()))
}
