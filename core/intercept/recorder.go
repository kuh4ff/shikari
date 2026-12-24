// Package intercept is the R1 Live Interception + Replay Engine
// ("Repeater core"): a stdlib-only MITM proxy that records the
// user's own browser traffic with full session context, classifies
// each request, and replays it with exactly one field mutated.
//
// Contract: r-program DESIGN.md §2 (shared contracts) + §3 (R1).
// The RecordedRequest / ResponseDiff shapes in this package are
// FROZEN by that design — R2–R8 consume them as specified.
//
// Out-of-scope hosts are forwarded untouched and NEVER recorded.
// In-scope hosts are intercepted and recorded. Live cookie/token
// values NEVER land in requests.jsonl: they live only in the
// in-memory raw material and, when the operator passes
// --account, in the 0600 session file written on proxy shutdown
// (sessions/<account>.json). Every recorded header, cookie and
// body passes through core.Redact plus the name-based rule of
// DESIGN.md §2.4 before it is written.
package intercept

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/core/events"
)

// MaxRecordedBody is the cap on the stored raw body (DESIGN.md
// §2.2 / Q-R1-2: 256 KiB, truncate flag is the record itself
// being shorter than the request body — the recorder does not
// keep a separate truncated flag in v1; the raw body in the
// JSONL is at most this long).
const MaxRecordedBody = 256 * 1024

// MaxForwardBody is the cap on a request body read for
// recording + forwarding (1 MiB). Larger bodies are forwarded
// untouched but recorded truncated: the proxy must never OOM on
// a file upload, and the record is evidence, not a copy.
const MaxForwardBody = 1 * 1024 * 1024

// RecordedRequest is one intercepted request (DESIGN.md §2.2 —
// field names and semantics FROZEN). Response data is NOT part
// of this struct: the paired response summary lives in
// responses.jsonl (see ResponseSummary) and in the recorder's
// in-memory entry.
type RecordedRequest struct {
	ID            string              `json:"id"` // "req-<run-id>-<seq>"
	Ts            time.Time           `json:"ts"`
	SessionID     string              `json:"session_id"` // <run-id>, or <run-id>:<account>
	Method        string              `json:"method"`
	URL           string              `json:"url"`
	Host          string              `json:"host"`
	Path          string              `json:"path"`
	Query         map[string][]string `json:"query"`
	Headers       map[string]string   `json:"headers"`  // REDACTED values (§2.4)
	Cookies       map[string]string   `json:"cookies"`  // names + REDACTED values (never live values)
	BodyRaw       string              `json:"body_raw"` // REDACTED, capped at MaxRecordedBody
	Body          ParsedBody          `json:"body"`
	AuthType      string              `json:"auth_type"` // cookie|bearer|basic|none (other = unrecognised scheme, R1 extension)
	StateChanging bool                `json:"state_changing"`
	AuthRequired  bool                `json:"auth_required"`
	ParamClasses  map[string]string   `json:"param_classes"` // param name -> id-like|free-text|enum|file|other
}

// ParsedBody is the parsed view of a request body (DESIGN.md
// §2.2). JSON/form values are REDACTED (§2.4 name rule +
// core.Redact); multipart file CONTENT is never stored — only
// part name, filename, content-type and size.
type ParsedBody struct {
	Kind    string              `json:"kind"` // json|form|multipart|raw|empty
	JSON    map[string]any      `json:"json,omitempty"`
	Form    map[string][]string `json:"form,omitempty"`
	Parts   []MultipartPart     `json:"parts,omitempty"`
	RawNote string              `json:"raw_note,omitempty"` // when Kind == "raw": content-type + length only
}

// MultipartPart is one multipart part's metadata. Content is
// never stored.
type MultipartPart struct {
	Name        string `json:"name"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size"`
}

// ResponseSummary is one paired response summary (DESIGN.md
// §2.1: responses.jsonl holds status/length/timing/redacted
// headers). No response BODY is stored here — the bodies stay
// with the target; the differ works from the fresh baseline
// replay, not from a stored body.
type ResponseSummary struct {
	RequestID   string            `json:"request_id"`
	Status      int               `json:"status"`
	LengthBytes int64             `json:"length_bytes"`
	DurationMs  int64             `json:"duration_ms"`
	Headers     map[string]string `json:"headers,omitempty"` // REDACTED values
}

// RawRequest is the in-memory, unredacted request material the
// proxy holds for the current run only. It is NEVER written to
// disk, never logged, and never leaves the process — except for
// the 0600 session file (§4.3), which carries the live cookie /
// Authorization values per host when the operator passes
// --account. The JSONL holds the redacted RecordedRequest, and
// this is what an in-run replay sends from.
//
// Consequence, stated honestly: a replay from a PREVIOUS run's
// JSONL (Raw == nil) rebuilds the request from the redacted
// record, so secret fields go out as "[REDACTED:...]"
// placeholders and the replay usually comes back stale-session
// unless the session is re-supplied — via a TokenSwapRule built
// from the session file (R2's primitive) or by replaying live,
// in-run, from Raw.
type RawRequest struct {
	Method      string
	URL         string
	Headers     http.Header // raw values, as received
	Cookies     []*http.Cookie
	Body        []byte
	ContentType string
}

// ParamLocation says where a parameter was found (used only for
// classification precedence inside this package — the frozen
// RecordedRequest carries locations implicitly via Query /
// Body.JSON / Body.Form / Headers / Cookies).
type ParamLocation string

const (
	LocQuery  ParamLocation = "query"
	LocBody   ParamLocation = "body"
	LocPath   ParamLocation = "path"
	LocHeader ParamLocation = "header"
	LocCookie ParamLocation = "cookie"
)

// ParamClass is the best-effort classification of one parameter
// (DESIGN.md §2.2.3). Misclassification is a recorded field
// value, not a silent failure: phases that reclassify write the
// corrected class in their own output, never by mutating the
// recorded line.
type ParamClass string

const (
	ClassIDLike   ParamClass = "id-like"
	ClassFreeText ParamClass = "free-text"
	ClassEnum     ParamClass = "enum"
	ClassFile     ParamClass = "file"
	ClassOther    ParamClass = "other"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
	// tokenValRe matches a 20+ char alphanumeric token value
	// (DESIGN.md §2.2.3 id-like value rule).
	tokenValRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
	// secretNameRe is the DESIGN.md §2.4 name rule: any
	// header/param/cookie/JSON key whose lowercased name
	// matches one of these has its value replaced with
	// [REDACTED:<kind>]. The card alternatives are an R1
	// extension (safe direction — the design sanctions
	// over-redaction): a key named card_number holds a card
	// number, and core.Redact does not mask bare card
	// numbers, so the name rule must.
	secretNameRe = regexp.MustCompile(`token|secret|password|passwd|pwd|auth|session|csrf|api[_-]?key|private|card[_-]?number|credit[_-]?card`)
	// stateHintRe is the DESIGN.md §2.2.2 state-change hint
	// list (fixed, not learned): a path containing one of
	// these verbs is state-changing even on a safe method.
	stateHintRe = regexp.MustCompile(`(?i)delete|update|create|transfer|redeem|verify|confirm|checkout|payment`)
)

// secretKind maps a matched name to its [REDACTED:<kind>] tag.
func secretKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "password") || strings.Contains(lower, "passwd") || strings.Contains(lower, "pwd"):
		return "password"
	case strings.Contains(lower, "csrf"):
		return "csrf"
	case strings.Contains(lower, "session"):
		return "session"
	case strings.Contains(lower, "api") && strings.Contains(lower, "key"):
		return "api-key"
	case strings.Contains(lower, "auth"):
		return "auth"
	case strings.Contains(lower, "secret"):
		return "secret"
	case strings.Contains(lower, "private"):
		return "private"
	case strings.Contains(lower, "card"):
		return "card"
	default:
		return "token"
	}
}

// redactByName applies the §2.4 name rule: a secret-looking name
// gets its value replaced with [REDACTED:<kind>]. The second
// return reports whether the rule fired.
func redactByName(name, value string) (string, bool) {
	if secretNameRe.MatchString(strings.ToLower(name)) {
		return "[REDACTED:" + secretKind(name) + "]", true
	}
	return value, false
}

// redactHeaderValue redacts one header value for storage: the
// name rule first, then core.Redact. Cookie/Set-Cookie values
// are replaced outright — core.Redact alone does not mask a raw
// session-cookie value (its cookie pattern needs a "cookie:"
// prefix), so the name-based replacement is the backstop.
func redactHeaderValue(name, value string) string {
	lower := strings.ToLower(name)
	if lower == "cookie" || lower == "set-cookie" {
		return "[REDACTED:cookie]"
	}
	if v, fired := redactByName(name, value); fired {
		return v
	}
	return core.Redact(value)
}

// redactParamValue redacts one parameter value for storage:
// secret-looking names are replaced outright (name rule),
// everything else goes through core.Redact.
func redactParamValue(name, value string) string {
	if v, fired := redactByName(name, value); fired {
		return v
	}
	return core.Redact(value)
}

// redactCookieValue redacts one cookie value for storage.
// DESIGN.md §2.4: cookie values are NEVER stored in
// requests.jsonl — every value becomes a kind-tagged
// placeholder. The name is the evidence; the live value lives
// only in the 0600 session file.
func redactCookieValue(name string) string {
	if v, fired := redactByName(name, ""); fired {
		return v
	}
	return "[REDACTED:cookie]"
}

// idNameSegments are the DESIGN.md §2.2.3 id-like name tokens.
// A param name is id-like when one of its segments (split on
// _/- and camelCase humps) is one of these. Segment matching —
// not substring matching — so "username" (one segment) is not
// id-like while "user_id" and "orderId" are, and "valid" (one
// segment, ends in "id") is not id-like either.
var idNameSegments = map[string]bool{
	"id": true, "uuid": true, "uid": true, "user": true,
	"account": true, "order": true, "invoice": true, "doc": true,
	"file": true, "object": true,
}

// splitNameSegments splits a param name into lowercased segments
// on underscores, hyphens, digits and camelCase humps.
func splitNameSegments(name string) []string {
	var segs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || (r >= '0' && r <= '9'):
			flush()
		case r >= 'A' && r <= 'Z':
			// Camel hump: split before an upper letter that
			// follows a lower letter (orderId -> order|Id).
			if i > 0 && runes[i-1] >= 'a' && runes[i-1] <= 'z' {
				flush()
			}
			cur.WriteRune(r + ('a' - 'A'))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return segs
}

// isIDLikeName reports whether a param name is id-like per the
// §2.2.3 name rule.
func isIDLikeName(name string) bool {
	for _, seg := range splitNameSegments(name) {
		if idNameSegments[seg] {
			return true
		}
	}
	return false
}

// isIDLikeValue reports whether a param value is id-like:
// numeric, UUID-shaped, or a 20+ char alphanumeric token.
func isIDLikeValue(value string) bool {
	return numericRe.MatchString(value) || uuidRe.MatchString(value) || tokenValRe.MatchString(value)
}

// classifyParam assigns the best-effort class for one parameter
// (DESIGN.md §2.2.3, precedence: file, id-like, free-text,
// enum, other). distinctSoFar is how many distinct values have
// been seen for this name across the run including the current
// one — the enum rule needs run context, so classification is
// run-stateful (see Recorder): a name seen with <=8 distinct
// values so far is enum. The run-final enum set is re-derivable
// from summary.json's param_value_counts.
func classifyParam(name, value string, isFile bool, distinctSoFar int) ParamClass {
	if isFile {
		return ClassFile
	}
	if isIDLikeName(name) || isIDLikeValue(value) {
		return ClassIDLike
	}
	// Sentence-like: contains a space or is long.
	if strings.Contains(value, " ") || len(value) > 32 {
		return ClassFreeText
	}
	if distinctSoFar > 0 && distinctSoFar <= 8 {
		return ClassEnum
	}
	return ClassOther
}

// valueKind names the JSON-ish kind of a value for the parsed model.
func valueKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "string"
	}
}

// redactJSONValue redacts one JSON value by its key name: the
// name rule first, else core.Redact for strings; numbers and
// bools pass through unchanged (they are not secrets in the
// shapes core.Redact recognises, and a numeric token is caught
// by the id-like value rule, not by redaction).
func redactJSONValue(key string, v any) any {
	if red, fired := redactByName(key, ""); fired {
		return red
	}
	if s, ok := v.(string); ok {
		return core.Redact(s)
	}
	return v
}

// parseBody builds the parsed body model (DESIGN.md §2.2).
// JSON bodies contribute redacted values (not just kinds);
// form bodies contribute redacted field values; multipart
// bodies contribute part metadata only (file CONTENT never
// stored); anything else is "raw" with a content-type + length
// note. record is the run registry hook: it receives each raw
// (pre-redaction) string value so the enum rule (§2.2.3) can
// count distinct values per name. record may be nil.
func parseBody(contentType string, raw []byte, record func(name, value string)) ParsedBody {
	if len(raw) == 0 {
		return ParsedBody{Kind: "empty"}
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	switch mt {
	case "application/json":
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return ParsedBody{Kind: "raw", RawNote: contentType + " len=" + strconv.Itoa(len(raw))}
		}
		m, ok := v.(map[string]any)
		if !ok {
			return ParsedBody{Kind: "json"}
		}
		out := map[string]any{}
		for k, val := range m {
			if record != nil {
				if s, ok := val.(string); ok {
					record(k, s)
				}
			}
			out[k] = redactJSONValue(k, val)
		}
		return ParsedBody{Kind: "json", JSON: out}
	case "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(raw))
		if err != nil {
			return ParsedBody{Kind: "raw", RawNote: contentType + " len=" + strconv.Itoa(len(raw))}
		}
		out := map[string][]string{}
		for k, vs := range vals {
			red := make([]string, len(vs))
			for i, s := range vs {
				if record != nil {
					record(k, s)
				}
				red[i] = redactParamValue(k, s)
			}
			out[k] = red
		}
		return ParsedBody{Kind: "form", Form: out}
	case "multipart/form-data":
		mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		bm := ParsedBody{Kind: "multipart"}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			name := part.FormName()
			if name == "" {
				continue
			}
			// File CONTENT is never stored: read only to
			// measure the size, then discard.
			n, _ := io.Copy(io.Discard, part)
			bm.Parts = append(bm.Parts, MultipartPart{
				Name:        name,
				Filename:    part.FileName(),
				ContentType: part.Header.Get("Content-Type"),
				Size:        n,
			})
		}
		return bm
	default:
		return ParsedBody{Kind: "raw", RawNote: contentType + " len=" + strconv.Itoa(len(raw))}
	}
}

// redactRawBody redacts the stored raw body. JSON/form bodies
// are re-encoded from their name-redacted parsed model —
// Redact() alone cannot mask a JSON {"password": "..."} value,
// because the secret sits in a string value, not in a pattern
// Redact recognises. Re-encoding changes whitespace, not
// meaning; the field is redacted evidence, not a byte-exact
// copy. All other bodies get Redact() on the raw bytes.
func redactRawBody(contentType string, raw []byte) string {
	if len(raw) > MaxRecordedBody {
		raw = raw[:MaxRecordedBody]
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	switch mt {
	case "application/json":
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return core.Redact(string(raw))
		}
		m, ok := v.(map[string]any)
		if !ok {
			return core.Redact(string(raw))
		}
		out := map[string]any{}
		for k, val := range m {
			out[k] = redactJSONValue(k, val)
		}
		nb, err := json.Marshal(out)
		if err != nil {
			return core.Redact(string(raw))
		}
		return string(nb)
	case "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(raw))
		if err != nil {
			return core.Redact(string(raw))
		}
		out := url.Values{}
		for k, vs := range vals {
			for _, s := range vs {
				out.Add(k, redactParamValue(k, s))
			}
		}
		return out.Encode()
	case "multipart/form-data":
		// Multipart bodies are rebuilt from part metadata
		// only — the default Redact() branch below would
		// store the raw bytes, including file CONTENT. The
		// design (§2.2) forbids storing file content, so the
		// reconstruction keeps part headers + redacted text
		// values and replaces each file part with a size
		// placeholder.
		return redactMultipartBody(raw, contentType)
	default:
		return core.Redact(string(raw))
	}
}

// redactMultipartBody rebuilds a multipart body from part
// metadata only: each part's headers are kept, text-field
// values are name-redacted, and file CONTENT is replaced with
// a "[file content not stored: N bytes]" placeholder. The raw
// bytes (which may hold file content, including secrets or
// PII) are never stored.
func redactMultipartBody(raw []byte, contentType string) string {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return "[multipart body not stored: unparseable]"
	}
	boundary := params["boundary"]
	mr := multipart.NewReader(bytes.NewReader(raw), boundary)
	var b strings.Builder
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		name := part.FormName()
		if name == "" {
			continue
		}
		b.WriteString("--" + boundary + "\r\n")
		cd := `Content-Disposition: form-data; name="` + name + `"`
		if fn := part.FileName(); fn != "" {
			cd += `; filename="` + fn + `"`
		}
		b.WriteString(cd + "\r\n")
		if ct := part.Header.Get("Content-Type"); ct != "" {
			b.WriteString("Content-Type: " + ct + "\r\n")
		}
		b.WriteString("\r\n")
		if part.FileName() != "" {
			n, _ := io.Copy(io.Discard, part)
			fmt.Fprintf(&b, "[file content not stored: %d bytes]\r\n", n)
		} else {
			val, _ := io.ReadAll(io.LimitReader(part, MaxRecordedBody))
			b.WriteString(redactParamValue(name, string(val)) + "\r\n")
		}
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String()
}

// authTypeOf derives the auth type from the request headers:
// Bearer/Basic from Authorization, else cookie when any Cookie
// header is present, else none. An unrecognised Authorization
// scheme is "other" (R1 extension — the design's enum has four
// values, and mislabelling a Digest credential as bearer or
// basic would be worse than naming it unknown).
func authTypeOf(h http.Header) string {
	if auth := h.Get("Authorization"); auth != "" {
		lower := strings.ToLower(auth)
		switch {
		case strings.HasPrefix(lower, "bearer "):
			return "bearer"
		case strings.HasPrefix(lower, "basic "):
			return "basic"
		default:
			return "other"
		}
	}
	if h.Get("Cookie") != "" {
		return "cookie"
	}
	return "none"
}

// isStateChangingMethod reports whether the method alone makes a
// request state-changing (DESIGN.md §2.2.2: any method except
// GET/HEAD/OPTIONS).
func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// bodyActionVerbs are the fixed body-key names whose presence
// (with a non-empty value) marks a request state-changing even
// on a safe method (DESIGN.md §2.2.2 "action verb" hint).
var bodyActionVerbs = map[string]bool{
	"action": true, "operation": true, "op": true, "cmd": true, "_method": true,
}

// Classify builds a RecordedRequest from a live *http.Request and
// its raw body. ID, Ts and SessionID are left empty — the
// Recorder assigns them. The request URL must be absolute (the
// proxy sets it from the CONNECT host / absolute-form URI before
// calling Classify). distinct is the run registry hook: it
// records a pre-redaction value for a name and returns how many
// distinct values have been seen for that name (capped at 9 by
// the Recorder — the enum threshold is 8). distinct may be nil
// (no run context: the enum rule never fires). Classification
// never fails: an unparsable part degrades to "other"/"raw"
// instead of dropping the request.
//
// The recorded URL is REBUILT from the redacted query map, never
// copied from the request: a raw "?token=..." in the URL string
// would leak past core.Redact (which does not mask a bare
// token= value). Userinfo is dropped for the same reason.
//
// AuthRequired here is the carries-auth clause only
// (AuthType != "none"). The Recorder upgrades it with the
// paired-response clauses (401/403, login-redirect memory)
// once the response is known.
func Classify(req *http.Request, rawBody []byte, distinct func(name, value string) int) *RecordedRequest {
	u := req.URL
	rec := &RecordedRequest{
		Method:       req.Method,
		Host:         strings.ToLower(u.Hostname()),
		Path:         u.Path,
		Query:        map[string][]string{},
		Headers:      map[string]string{},
		Cookies:      map[string]string{},
		AuthType:     authTypeOf(req.Header),
		ParamClasses: map[string]string{},
	}
	rec.AuthRequired = rec.AuthType != "none"
	rec.StateChanging = isStateChangingMethod(req.Method)
	if !rec.StateChanging && stateHintRe.MatchString(u.Path) {
		rec.StateChanging = true
	}

	// Query params, parsed by location. Path segments that look
	// like IDs are classified as path[<i>] (R1 key convention —
	// the design's ParamClasses map is keyed by param name, and
	// a path segment has no name; the index key keeps it
	// addressable for R2's ID substitution).
	classify := func(name, value string, isFile bool) {
		d := 0
		if distinct != nil {
			d = distinct(name, value)
		}
		rec.ParamClasses[name] = string(classifyParam(name, value, isFile, d))
	}
	for name, vals := range u.Query() {
		red := make([]string, len(vals))
		for i, v := range vals {
			red[i] = redactParamValue(name, v)
			classify(name, v, false)
		}
		rec.Query[name] = red
	}
	// Rebuilt redacted URL (see the doc comment above): no
	// userinfo, no raw query values.
	rec.URL = u.Scheme + "://" + u.Host + u.Path
	if len(rec.Query) > 0 {
		q := url.Values(rec.Query)
		rec.URL += "?" + q.Encode()
	}
	for i, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		if uuidRe.MatchString(seg) || numericRe.MatchString(seg) {
			classify("path["+strconv.Itoa(i)+"]", seg, false)
		}
	}

	// Headers (redacted values). Hop-by-hop headers are not
	// recorded — they describe the proxy hop, not the request.
	for name, vals := range req.Header {
		if isHopByHop(name) {
			continue
		}
		rec.Headers[http.CanonicalHeaderKey(name)] = redactHeaderValue(name, strings.Join(vals, ", "))
	}

	// Cookies: names + redacted values (never live values).
	for _, c := range req.Cookies() {
		rec.Cookies[c.Name] = redactCookieValue(c.Name)
		classify(c.Name, "", false)
	}
	// Header names are classifiable params too (e.g. an
	// X-User-Id header is id-like for R2).
	for name := range rec.Headers {
		classify(name, "", false)
	}

	// Body: raw (redacted, capped) + parsed model. The parsed
	// model records pre-redaction values into the run registry
	// (for the enum rule) through the same distinct hook.
	if len(rawBody) > 0 {
		rec.BodyRaw = redactRawBody(req.Header.Get("Content-Type"), rawBody)
	}
	var record func(name, value string)
	if distinct != nil {
		record = func(name, value string) { distinct(name, value) }
	}
	rec.Body = parseBody(req.Header.Get("Content-Type"), rawBody, record)
	// Body keys feed ParamClasses (JSON keys, form fields,
	// multipart part names). First writer wins per name:
	// query params were classified first, so a body key that
	// collides with a query param keeps the query class.
	for k := range rec.Body.JSON {
		if _, ok := rec.ParamClasses[k]; !ok {
			classify(k, "", false)
		}
	}
	for k, vs := range rec.Body.Form {
		if _, ok := rec.ParamClasses[k]; !ok {
			v := ""
			if len(vs) > 0 {
				v = vs[0]
			}
			classify(k, v, false)
		}
		if bodyActionVerbs[strings.ToLower(k)] {
			for _, v := range vs {
				if v != "" {
					rec.StateChanging = true
				}
			}
		}
	}
	for k, v := range rec.Body.JSON {
		if bodyActionVerbs[strings.ToLower(k)] {
			if s, ok := v.(string); ok && s != "" {
				rec.StateChanging = true
			}
		}
	}
	for _, p := range rec.Body.Parts {
		if _, ok := rec.ParamClasses[p.Name]; !ok {
			classify(p.Name, "", p.Filename != "")
		}
	}
	return rec
}

// Clone returns a deep copy of the record. Mutations and rule
// applications always work on a clone — the recorded original
// is never modified in place.
func (r *RecordedRequest) Clone() *RecordedRequest {
	out := *r
	out.Query = map[string][]string{}
	for k, v := range r.Query {
		out.Query[k] = append([]string(nil), v...)
	}
	out.Headers = map[string]string{}
	for k, v := range r.Headers {
		out.Headers[k] = v
	}
	out.Cookies = map[string]string{}
	for k, v := range r.Cookies {
		out.Cookies[k] = v
	}
	out.ParamClasses = map[string]string{}
	for k, v := range r.ParamClasses {
		out.ParamClasses[k] = v
	}
	out.Body.JSON = map[string]any{}
	for k, v := range r.Body.JSON {
		out.Body.JSON[k] = v
	}
	out.Body.Form = map[string][]string{}
	for k, v := range r.Body.Form {
		out.Body.Form[k] = append([]string(nil), v...)
	}
	out.Body.Parts = append([]MultipartPart(nil), r.Body.Parts...)
	return &out
}

// hopHeaders are hop-by-hop: they describe one proxy hop, never
// the end-to-end request, so they are neither recorded nor
// forwarded.
var hopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Proxy-Authorization": true,
	"Proxy-Authenticate":  true,
}

func isHopByHop(name string) bool {
	return hopHeaders[http.CanonicalHeaderKey(name)]
}

// RecordedEntry is one recorder entry: the redacted record plus
// the paired response summary. Only the Record is written to
// requests.jsonl (and the summary to responses.jsonl); the entry
// itself feeds the run summary.
type RecordedEntry struct {
	Request    *RecordedRequest `json:"request"`
	Response   *ResponseSummary `json:"response,omitempty"`
	RulesFired []string         `json:"rules_fired,omitempty"`
}

// SessionFile is the 0600 session file (DESIGN.md §4.3): the live
// cookie / Authorization values per host, written by the proxy on
// shutdown when the operator passes --account. It is a credential
// and is treated like one: 0600, never copied into evidence
// packs, never printed. If the operator runs the proxy without
// --account, no session file is written and R2 reports
// "sessions: 0, authz not run" rather than guessing.
type SessionFile struct {
	Account    string                 `json:"account"`
	SessionID  string                 `json:"session_id"`
	CapturedAt time.Time              `json:"captured_at"`
	Source     string                 `json:"source"` // "shikari-proxy-r1"
	Hosts      map[string]SessionHost `json:"hosts"`
	// Markers: seeded-marker strings planted in artefacts
	// only this account owns. IdentityHash: /me fingerprint
	// hash at capture (hash only, never the body).
	Markers      []string `json:"markers,omitempty"`
	IdentityHash string   `json:"identity_hash,omitempty"`
}

// SessionHost is one host's live session material: the latest
// cookie values per name + the Authorization header, last-seen
// wins. Only hosts actually recorded in this run appear.
type SessionHost struct {
	Cookies map[string]string `json:"cookies,omitempty"`
	Headers map[string]string `json:"headers,omitempty"` // Authorization + CSRF, live values
}

// valueSet is the bounded distinct-value registry for one param
// name (DESIGN.md §2.2.3 enum rule: <=8 distinct values). Values
// are stored only while the count is <=8; once a 9th distinct
// value arrives the stored values are dropped and the set only
// remembers "9+" — the enum answer is already fixed (not enum),
// and the process stops holding raw values it no longer needs.
// Counts in summary.json are capped at 9 for the same reason.
type valueSet struct {
	vals     map[string]bool
	overflow bool
}

func (s *valueSet) add(value string) int {
	if value == "" {
		return s.count()
	}
	if s.overflow {
		return 9
	}
	if s.vals == nil {
		s.vals = map[string]bool{}
	}
	s.vals[value] = true
	if len(s.vals) > 8 {
		s.vals = nil
		s.overflow = true
		return 9
	}
	return len(s.vals)
}

func (s *valueSet) count() int {
	if s.overflow {
		return 9
	}
	return len(s.vals)
}

// Recorder holds one proxy run's records: the redacted records
// for the JSONL files, the raw request material for in-run
// replays (never persisted), the response summaries, and the
// counters for the summary. All methods are safe for concurrent
// use. Writers flush per record (wave3c: a force-killed
// proxy keeps its capture); fsync happens on Close only.
type Recorder struct {
	mu         sync.Mutex
	runID      string
	sessionID  string
	outDir     string
	reqFile    *os.File
	reqBuf     *bufio.Writer
	respFile   *os.File
	respBuf    *bufio.Writer
	entries    []*RecordedEntry
	raw        map[string]*RawRequest
	responses  map[string]*ResponseSummary
	registry   map[string]*valueSet
	hosts      map[string]bool
	loginPaths map[string]bool // host\x00path seen returning a login redirect while unauthenticated
	nextID     int
	outOfScope int // forwarded untouched, never recorded — count only
}

// NewRecorder opens requests.jsonl + responses.jsonl in outDir
// (created 0600: they hold redacted records only, but defence
// in depth) and returns a Recorder for runID/sessionID.
func NewRecorder(outDir, runID, sessionID string) (*Recorder, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("intercept recorder: mkdir %s: %w", outDir, err)
	}
	reqFile, err := os.OpenFile(filepath.Join(outDir, "requests.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("intercept recorder: open requests.jsonl: %w", err)
	}
	respFile, err := os.OpenFile(filepath.Join(outDir, "responses.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = reqFile.Close()
		return nil, fmt.Errorf("intercept recorder: open responses.jsonl: %w", err)
	}
	return &Recorder{
		runID:      runID,
		sessionID:  sessionID,
		outDir:     outDir,
		reqFile:    reqFile,
		reqBuf:     bufio.NewWriter(reqFile),
		respFile:   respFile,
		respBuf:    bufio.NewWriter(respFile),
		raw:        map[string]*RawRequest{},
		responses:  map[string]*ResponseSummary{},
		registry:   map[string]*valueSet{},
		hosts:      map[string]bool{},
		loginPaths: map[string]bool{},
	}, nil
}

// distinct records one pre-redaction value for the enum registry
// and returns the distinct count for the name (capped at 9).
// Empty values are never recorded (a missing value is not a
// distinct value). Must be called with the lock held.
func (r *Recorder) distinct(name, value string) int {
	set, ok := r.registry[name]
	if !ok {
		set = &valueSet{}
		r.registry[name] = set
	}
	return set.add(value)
}

// Record classifies + stores one request and appends its
// redacted record (and, when resp is non-nil, its response
// summary) to the JSONL files. raw is the unredacted request
// material, kept in memory only for in-run replays (nil when
// the request came from a source with no raw material). resp
// describes the forwarded response (nil when the forward failed
// before a response). AuthRequired is upgraded here with the
// paired-response clauses (§2.2.2): 401/403, or a login
// redirect, or a (host, path) previously seen returning a login
// redirect while unauthenticated. Every 25th record emits one
// intercept_recorded aggregate event (count + in-scope host
// set) — never one event per request (§2.5).
func (r *Recorder) Record(req *http.Request, rawBody []byte, raw *RawRequest, resp *ResponseSummary, rulesFired []string) *RecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	rec := Classify(req, rawBody, r.distinct)
	rec.ID = fmt.Sprintf("req-%s-%06d", r.runID, r.nextID)
	rec.Ts = time.Now()
	rec.SessionID = r.sessionID
	if resp != nil {
		resp.RequestID = rec.ID
		r.responses[rec.ID] = resp
		if resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden {
			rec.AuthRequired = true
		}
		if isLoginRedirect(resp) {
			rec.AuthRequired = true
			if rec.AuthType == "none" {
				r.loginPaths[rec.Host+"\x00"+rec.Path] = true
			}
		}
	}
	if r.loginPaths[rec.Host+"\x00"+rec.Path] {
		rec.AuthRequired = true
	}
	r.hosts[rec.Host] = true
	entry := &RecordedEntry{Request: rec, Response: resp, RulesFired: rulesFired}
	if raw != nil {
		r.raw[rec.ID] = raw
	}
	r.entries = append(r.entries, entry)
	// The JSONL holds the redacted record only — never the
	// entry wrapper and never raw material.
	line, _ := json.Marshal(rec)
	_, _ = r.reqBuf.Write(append(line, '\n'))
	if resp != nil {
		rline, _ := json.Marshal(resp)
		_, _ = r.respBuf.Write(append(rline, '\n'))
	}
	// Flush per record (wave3c): a force-killed proxy must not
	// lose the capture. Flush pushes to the OS (readable by any
	// other process, survives process kill); fsync stays on
	// Close so browsing never stalls on disk sync.
	_ = r.reqBuf.Flush()
	_ = r.respBuf.Flush()
	if r.nextID%25 == 0 {
		hosts := make([]string, 0, len(r.hosts))
		for h := range r.hosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		events.Emit(events.InterceptRecorded(r.nextID, hosts))
	}
	return rec
}

// isLoginRedirect reports whether a response summary is a
// redirect to a login page: 3xx with a Location header whose
// value contains "login" (case-insensitive).
func isLoginRedirect(resp *ResponseSummary) bool {
	if resp == nil || resp.Status < 300 || resp.Status >= 400 {
		return false
	}
	for name, v := range resp.Headers {
		if strings.EqualFold(name, "Location") && strings.Contains(strings.ToLower(v), "login") {
			return true
		}
	}
	return false
}

// IsStaleResponse reports whether a recorded response says the
// session was already dead when the request was recorded
// (401/403 or a login redirect). The repeater uses the same
// predicate on fresh replays (§3.5).
func IsStaleResponse(resp *ResponseSummary) bool {
	if resp == nil {
		return false
	}
	return resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden || isLoginRedirect(resp)
}

// CountForwardedUnrecorded records one out-of-scope forward:
// the request was forwarded untouched and NOT recorded. Only
// the count is kept — no host, no URL, no headers.
func (r *Recorder) CountForwardedUnrecorded() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outOfScope++
}

// Raw returns the in-memory raw material for a recorded id, or
// nil when the id is unknown or the replay is from disk.
func (r *Recorder) Raw(id string) *RawRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.raw[id]
}

// Response returns the recorded response summary for an id, or
// nil when unknown.
func (r *Recorder) Response(id string) *ResponseSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.responses[id]
}

// Count returns the number of recorded requests.
func (r *Recorder) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// Entries returns a copy of the recorded entries (for the run
// summary; the records themselves are already in the JSONL).
func (r *Recorder) Entries() []*RecordedEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*RecordedEntry, len(r.entries))
	copy(out, r.entries)
	return out
}

// OutOfScopeForwarded returns how many out-of-scope requests
// were forwarded untouched without recording.
func (r *Recorder) OutOfScopeForwarded() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outOfScope
}

// DistinctHosts returns the sorted in-scope hosts recorded.
func (r *Recorder) DistinctHosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.hosts))
	for h := range r.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ParamValueCounts returns the distinct-value count per param
// name (capped at 9 — the enum threshold is 8), so consumers
// can re-derive the run-final enum classification.
func (r *Recorder) ParamValueCounts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int{}
	for name, set := range r.registry {
		out[name] = set.count()
	}
	return out
}

// Flush flushes both buffered writers (no fsync). Record
// already flushes per record; this stays for explicit callers.
func (r *Recorder) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.reqBuf.Flush(); err != nil {
		return err
	}
	return r.respBuf.Flush()
}

// Close flushes both writers, fsyncs, and closes both files.
// Further Records after Close are dropped silently (the
// recorder is shut down — callers must not record after it).
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var firstErr error
	if r.reqBuf != nil {
		if err := r.reqBuf.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.respBuf != nil {
		if err := r.respBuf.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.reqFile != nil {
		if err := r.reqFile.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := r.reqFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.reqFile = nil
	}
	if r.respFile != nil {
		if err := r.respFile.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := r.respFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.respFile = nil
	}
	return firstErr
}

// WriteSessionFile writes sessions/<account>.json (0600) from
// the in-memory raw material: the latest live cookie values per
// host + the Authorization header per host, last-seen wins.
// Only callers that pass --account call this, on clean shutdown
// (a killed proxy writes nothing — the operator stops with
// Ctrl-C / SIGTERM). The file is a credential: 0600, never
// copied into evidence packs, never printed.
func (r *Recorder) WriteSessionFile(account string) error {
	if account == "" {
		return fmt.Errorf("intercept session file: no account given — refusing to write an unattributed session file")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	dir := filepath.Join(r.outDir, "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("intercept session file: mkdir sessions: %w", err)
	}
	sf := SessionFile{
		Account:    account,
		SessionID:  r.sessionID,
		CapturedAt: time.Now(),
		Source:     "shikari-proxy-r1",
		Hosts:      map[string]SessionHost{},
	}
	for _, rec := range r.entries {
		raw := r.raw[rec.Request.ID]
		if raw == nil {
			continue
		}
		host := rec.Request.Host
		sh := sf.Hosts[host]
		if sh.Cookies == nil {
			sh.Cookies = map[string]string{}
		}
		if sh.Headers == nil {
			sh.Headers = map[string]string{}
		}
		for _, c := range raw.Cookies {
			sh.Cookies[c.Name] = c.Value
		}
		if auth := raw.Headers.Get("Authorization"); auth != "" {
			sh.Headers["Authorization"] = auth
		}
		// CSRF carry: the arm's own token, last-seen wins.
		for _, hn := range []string{"X-Csrf-Token", "X-Xsrf-Token", "X-CSRFToken"} {
			if v := raw.Headers.Get(hn); v != "" {
				sh.Headers[hn] = v
			}
		}
		sf.Hosts[host] = sh
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return fmt.Errorf("intercept session file: marshal: %w", err)
	}
	path := filepath.Join(dir, account+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("intercept session file: write %s: %w", path, err)
	}
	return nil
}
