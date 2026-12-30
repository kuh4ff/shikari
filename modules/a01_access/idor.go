// Deep IDOR testing (plan/56 §4): the IDOR flow runs in order —
// extract all IDOR-candidate endpoints FIRST (parameterized
// object routes), then test every one of them with both cookies,
// never a blind generic pass.
//
// Extraction kinds:
//   - path-numeric: a numeric path segment (/api/deal/123)
//   - path-uuid: a UUID path segment (/api/order/550e8400-...)
//   - query-id: an id-like query param (?id=1, ?deal_id=...)
//   - gated: an auth-gated path with no visible id (field-level
//     BOLA only — the object id lives in the body/query the
//     inventory recorded, so it is tested, not skipped)
//   - list: the /api/idor-candidates list endpoint itself — it
//     NAMES candidates, it is not an object route, so it is
//     extracted and recorded but never probed as an object.
//
// Deep replay, per endpoint, per ordered cookie pair (the rule
// engine tries EACH live cookie in turn):
//  1. baseline: URL with session A.
//  2. same URL with session B — B must NOT see A's object.
//  3. guest control — a public endpoint's identical body kills it.
//  4. (removed phase374/P0-1: bumped-id and guessed-id 999999999
//     checks read ids that were never harvested — never probed;
//     bumped-id check read a neighbour id,
//     which may be a stranger's object — never probed.)
//
// When a pair leaks an endpoint, the deep variants run once with
// that pair and are recorded in the report (never as extra
// candidates — one candidate per endpoint, deduped by URL):
//   - (removed phase374: neighbour enumeration — strangers' ids.)
//   - field-level BOLA: ?fields= / ?include= with B's cookie.
//   - encoded id: the numeric segment URL-encoded with B's cookie.
//
// All probes are safe read-only GETs through core.Client
// (scope-guarded, paced at the scope rate — 5/sec). Own test
// accounts only. No destructive calls, no auto-exploitation.
package a01_access

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

var uuidSegmentRe = regexp.MustCompile(`(?i)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(/|$)`)

// IDORCandidate is one extracted endpoint with its kind: why the
// extractor believes it addresses an object.
type IDORCandidate struct {
	Endpoint discovery.Endpoint `json:"endpoint"`
	Kind     string             `json:"kind"` // path-numeric|path-uuid|query-id|gated|list
	Param    string             `json:"param,omitempty"`
	Note     string             `json:"note,omitempty"`
}

// ExtractCandidates extracts every IDOR-candidate endpoint from
// the inventory FIRST, before any test runs. An endpoint with no
// id signal at all is not a candidate; a gated path with no id is
// kept as kind "gated" (field-level only) so it is still listed
// and its reason recorded.
func ExtractCandidates(inv discovery.Inventory) []IDORCandidate {
	var out []IDORCandidate
	for _, ep := range inv.Endpoints {
		kind, param, note := classifyIDOR(ep)
		if kind == "" {
			continue
		}
		out = append(out, IDORCandidate{Endpoint: ep, Kind: kind, Param: param, Note: note})
	}
	return out
}

func classifyIDOR(ep discovery.Endpoint) (kind, param, note string) {
	if strings.HasSuffix(ep.Path, "/idor-candidates") {
		return "list", "", "lists IDOR candidates — named, not probed as an object"
	}
	if strings.Contains(ep.Path, "/{id}") {
		// NEXT27: SPA JS extraction now preserves {id} slots
		// (/api/chats/{id}/messages). Without this kind the row
		// was invisible to IDOR extraction and chat-object BOLA
		// was never tested. Expansion harvests OWN ids only.
		return "path-template", "{id}", "template object slot from JS bundle - needs own-id harvest"
	}
	if numSegmentRe.MatchString(ep.Path) {
		return "path-numeric", idSegmentValue(ep.Path), "numeric object id in path"
	}
	if uuidSegmentRe.MatchString(ep.Path) {
		return "path-uuid", uuidSegmentValue(ep.Path), "UUID object id in path"
	}
	for _, p := range ep.Params {
		if idParamRe.MatchString(p) {
			return "query-id", p, "id-like query param"
		}
	}
	if strings.EqualFold(ep.Method, "POST") {
		for _, f := range ep.JSONFields {
			if idParamRe.MatchString(f) {
				return "body-id", f, "object id in JSON body field " + f + " (approve-gated POST arm)"
			}
		}
	}
	if looksGated(ep.Path) {
		return "gated", "", "auth-gated path, no visible id — field-level BOLA only"
	}
	return "", "", ""
}

func idSegmentValue(path string) string {
	if loc := numSegmentRe.FindStringIndex(path); loc != nil {
		return strings.Trim(path[loc[0]:loc[1]], "/")
	}
	return ""
}

func uuidSegmentValue(path string) string {
	m := uuidSegmentRe.FindString(path)
	return strings.Trim(m, "/")
}

// PairResult is one ordered pair's result on one endpoint: what
// each cookie saw. No cookie values — roles only.
type PairResult struct {
	A       string `json:"a_role"`
	B       string `json:"b_role"`
	Leak    bool   `json:"leak"`
	ABase   int    `json:"a_baseline_status"`
	BCross  int    `json:"b_cross_status"`
	Control string `json:"control"` // passed|generic-200|no-baseline|...
	Note    string `json:"note,omitempty"`
	PairID  string `json:"pair_id,omitempty"`
	// Verdict: leak|enforced|uncertain (semantic diff).
	Verdict    string  `json:"verdict,omitempty"`
	Similarity float64 `json:"similarity,omitempty"`
	MarkerHit  bool    `json:"marker_hit,omitempty"`
	// Advanced lane: two-signal accounting. Signals names each
	// independent signal/control that carried the verdict;
	// Reconfirmed is true only after signal-2 repeat + benign
	// controls passed. ObjectID is the harvested own id used
	// (body-id arm) - an own-object id, never a stranger's.
	Signals     []string `json:"signals,omitempty"`
	Reconfirmed bool     `json:"reconfirmed,omitempty"`
	// NEXT34: EffectConfirmed is true only when a 204/empty
	// state-changing cross probe was proven by owner effect
	// re-read (two-signal delta + guest clean control,
	// effect_next34.go). Status alone never sets it.
	EffectConfirmed bool   `json:"effect_confirmed,omitempty"`
	ObjectID        string `json:"object_id,omitempty"`
	// NEXT141: guest arm ka status (0 = guest arm na chala /
	// blocked). Proven-clean ki guest shart isi se banti hai.
	GuestStatus int `json:"guest_status,omitempty"`
}

// VariantResult is one deep variant's outcome on an endpoint that
// already leaked with the primary pair.
type VariantResult struct {
	Name    string `json:"name"` // enumeration|field-level|encoded-id
	URL     string `json:"url"`
	BStatus int    `json:"b_status"`
	Leaked  bool   `json:"leaked"`
	Note    string `json:"note,omitempty"`
}

// EndpointResult is the full per-endpoint record: extraction kind,
// every pair's result, and the deep variants when it leaked.
type EndpointResult struct {
	URL      string          `json:"url"`
	Method   string          `json:"method,omitempty"` // NEXT32: GET and POST rows on one URL are distinct records
	Kind     string          `json:"kind"`
	Pairs    []PairResult    `json:"pairs"`
	Variants []VariantResult `json:"variants,omitempty"`
	Leaked   bool            `json:"leaked"`
	Skipped  string          `json:"skipped,omitempty"`
}

// DeepReport is the whole deep-IDOR run: extraction first, then
// per-endpoint results. It holds roles, statuses and URLs only —
// never cookie values.
type DeepReport struct {
	Extracted int              `json:"extracted"`
	Tested    int              `json:"tested"`
	Leaked    int              `json:"leaked"`
	Endpoints []EndpointResult `json:"endpoints"`
	Selection string           `json:"selection"` // primary pair + how it was chosen
	// SentinelState: ok|invalid-same-principal|unknown-route
	SentinelState string `json:"sentinel_state,omitempty"`
	SentinelNote  string `json:"sentinel_note,omitempty"`
	// Advanced lane: object discovery account + swap matrix.
	// NEXT33: named uncertain accounting. Uncertain counts
	// distinct method+URL rows with an uncertain pair and no
	// leak; UncertainRows names each pair + reason. Uncertain
	// is never a candidate.
	Uncertain     int                `json:"uncertain_distinct,omitempty"`
	UncertainRows []UncertainRecord  `json:"uncertain_rows,omitempty"`
	Discovered    int                `json:"discovered_candidates,omitempty"`
	Discovery     []DiscoveryRecord  `json:"discovery,omitempty"`
	Matrix        []MatrixCellRecord `json:"swap_matrix,omitempty"`
	MatrixCounts  map[string]int     `json:"swap_matrix_counts,omitempty"`
	// NEXT141: invalid authz cell drop gin-ti named.
	InvalidCells       int      `json:"invalid_cells,omitempty"`
	InvalidCellReasons []string `json:"invalid_cell_reasons,omitempty"`
}

// bumpIDBy returns the URL with its numeric id shifted by delta
// (query param first, else first numeric path segment).
func bumpIDBy(rawURL string, delta int) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	for key, vals := range q {
		if idParamRe.MatchString(key) && len(vals) > 0 {
			if n, err := strconv.Atoi(vals[0]); err == nil && n+delta >= 0 {
				q.Set(key, strconv.Itoa(n+delta))
				u.RawQuery = q.Encode()
				return u.String()
			}
		}
	}
	if loc := numSegmentRe.FindStringIndex(u.Path); loc != nil {
		num := strings.Trim(u.Path[loc[0]:loc[1]], "/")
		if n, err := strconv.Atoi(num); err == nil && n+delta >= 0 {
			u.Path = u.Path[:loc[0]] + "/" + strconv.Itoa(n+delta) + segmentTail(u.Path, loc)
			return u.String()
		}
	}
	return ""
}

// fieldLevelURL returns the URL with a field-selection param
// appended — the field-level BOLA probe.
func fieldLevelURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("fields", "id,owner,amount")
	u.RawQuery = q.Encode()
	return u.String()
}

// encodedIDURL returns the URL with its numeric path segment
// percent-encoded (e.g. 123 -> %31%32%33) — the encoded-id probe.
// Query-id endpoints have no path segment to encode.
func encodedIDURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	loc := numSegmentRe.FindStringIndex(u.Path)
	if loc == nil {
		return ""
	}
	num := strings.Trim(u.Path[loc[0]:loc[1]], "/")
	var b strings.Builder
	for _, ch := range num {
		fmt.Fprintf(&b, "%%%02X", ch)
	}
	// Path stays the DECODED path; the encoded form goes in
	// RawPath, which String() uses verbatim. Writing the % form
	// into Path would make String() escape the % itself (%25).
	// The tail is the segment's trailing "/" only (see
	// segmentTail in replay.go — the old u.Path[loc[1]-1:]
	// spelling returned the id's last digit for a trailing id).
	u.RawPath = u.Path[:loc[0]] + "/" + b.String() + segmentTail(u.Path, loc)
	return u.String()
}

// probeOne runs the cross-account check for one pair on one
// URL. Verdict comes from the shared semantic diff
// (improvement 3): normalised similarity + seeded-marker
// oracle + guest control. Status alone never leaks;
// identical-empty and unconfirmed-ownership are UNCERTAIN.
func probeOne(c *core.Client, rawURL string, a, b core.Session) (PairResult, string) {
	return probeOneKind(c, IDORCandidate{Endpoint: discovery.Endpoint{Method: "GET", URL: rawURL}},
		DeepReplayOpts{}, a, b)
}

func probeOneKind(c *core.Client, cand IDORCandidate, opts DeepReplayOpts, a, b core.Session) (PairResult, string) {
	rawURL, kind := cand.Endpoint.URL, cand.Kind
	pairID := pairIDFor(rawURL, a.Role, b.Role)
	pr := PairResult{A: a.Role, B: b.Role, Control: "no-baseline", PairID: pairID}
	base, err := getAs(c, rawURL, a, pairID, "baseline-a")
	// NEXT141: baseline fail par bhi emit — denied shape saboot.
	emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", base)
	if err != nil || !isSuccessStatus(base.Status) || core.IsBlocked(base) {
		if err == nil {
			pr.ABase = base.Status
		}
		pr.Note = fmt.Sprintf("A baseline HTTP %d not a success - endpoint not readable by owner, named uncertain (no-baseline), never clean", pr.ABase)
		pr.Verdict = "uncertain"
		return pr, ""
	}
	pr.ABase = base.Status
	other, err := getAs(c, rawURL, b, pairID, "swapped-b")
	emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
	if err != nil {
		pr.Note = "B probe errored"
		pr.Verdict = "uncertain"
		return pr, ""
	}
	pr.BCross = other.Status
	guestStatus, guestBody := 0, ""
	if guest, gerr := getGuest(c, rawURL, pairID); gerr == nil {
		emitSwapObservation(opts, cand, "anon", "baseline", guest)
		if !core.IsBlocked(guest) {
			guestStatus, guestBody = guest.Status, guest.Body
		}
	}
	pr.GuestStatus = guestStatus
	if isEmptySuccess(base) {
		// NEXT33: 204/empty-body baseline still probes cross +
		// guest and classifies by differential; status alone
		// never leaks (uncertain_next33.go).
		classifyEmptyBaseline(&pr, "GET", base, other, guestStatus, guestBody, a.Markers)
		return pr, base.Body
	}
	// Object ownership known only for harvested id routes;
	// gated routes need a marker to rise above uncertain.
	objectKnown := kind == "path-numeric" || kind == "path-uuid" || kind == "query-id"
	sem := authz.SemanticVerdict(authz.SemanticInput{
		BaselineStatus: base.Status, BaselineBody: base.Body,
		CrossStatus: other.Status, CrossBody: other.Body,
		GuestStatus: guestStatus, GuestBody: guestBody,
		SeededMarkers: a.Markers, ObjectKnown: objectKnown,
	})
	pr.Verdict, pr.Similarity, pr.MarkerHit = sem.Verdict, sem.Similarity, sem.MarkerHit
	switch sem.Verdict {
	case "leak":
		pr.Control = "passed"
		pr.Leak = true
		pr.Note = sem.Reason + "; guest control passes; no guessed/neighbour id probed"
		return pr, base.Body
	case "enforced":
		pr.Control = "b-refused"
		pr.Note = sem.Reason
	default:
		if sem.Public {
			pr.Control = "public-endpoint"
		} else {
			pr.Control = "uncertain"
		}
		pr.Note = sem.Reason
	}
	// Baseline body always returns (advanced lane: readable-
	// bodies pool for the benign own-object control).
	return pr, base.Body
}

// SkippedReport builds the deep-report shape for a run that
// could not test at all (no sessions / too few live): every
// extracted endpoint is recorded with its kind and the skip
// reason, so "skipped — no session" is a durable record in
// idor-report.json, not just a stdout line.
func SkippedReport(cands []IDORCandidate, selection, reason string) *DeepReport {
	rep := &DeepReport{Extracted: len(cands), Selection: selection, Endpoints: []EndpointResult{}}
	for _, c := range cands {
		rep.Endpoints = append(rep.Endpoints, EndpointResult{
			URL: c.Endpoint.URL, Kind: c.Kind, Pairs: []PairResult{}, Skipped: reason,
		})
	}
	return rep
}

// DeepReplay runs the full deep-IDOR flow: extract candidates,
// then test every testable one with every ordered pair of live
// sessions. It returns the candidates (one per leaking endpoint,
// same title/module/CWE as Replay so validate's replay rule still
// matches) and the full per-endpoint report.
//
// selection is the recorded primary-pair decision ("rule-engine:
// ..." / "ai-planner: ...") — it names the primary dive only;
// the pair loop below is what tries each cookie in turn.
func DeepReplay(c *core.Client, inv discovery.Inventory, sessions []core.Session, selection string) ([]core.Candidate, *DeepReport) {
	return DeepReplayWithOpts(c, inv, sessions, selection, DeepReplayOpts{})
}

// DeepReplayWithOpts is DeepReplay with the approve gates for
// the stateful arms (body-id POST, write method-swap). The
// advanced lane (discovery, swap matrix, two-signal reconfirm,
// benign controls) always runs; only state-changing arms gate.
func DeepReplayWithOpts(c *core.Client, inv discovery.Inventory, sessions []core.Session, selection string, opts DeepReplayOpts) ([]core.Candidate, *DeepReport) {
	sessions = bindSessionsForClient(c, sessions)
	rep := &DeepReport{Selection: selection}
	if len(sessions) < 2 {
		// Lane E: never a silent empty report. With fewer than
		// two own-account sessions IDOR cannot run (own-objects
		// only, never strangers) -- say so per extracted
		// candidate so the hunt/report shows BLOCKED, not clean.
		cands := ExtractCandidates(inv)
		rep.Extracted = len(cands)
		reason := fmt.Sprintf("idor BLOCKED: %d own-account session(s) bound to this target, need test-a + test-b (2) - capture both own accounts; no stranger object is ever probed", len(sessions))
		rep.SentinelState = "blocked-sessions"
		rep.SentinelNote = reason
		for _, cand := range cands {
			rep.Endpoints = append(rep.Endpoints, EndpointResult{
				URL: cand.Endpoint.URL, Kind: cand.Kind, Pairs: []PairResult{}, Skipped: reason,
			})
		}
		// NEXT141: har extracted candidate par not-tested cell.
		EmitAuthzBlockedCells(cands, reason, opts)
		return nil, rep
	}
	cands := ExtractCandidates(inv)
	// Advanced lane: object discovery from own sessions'
	// authenticated list/gated responses. Discovered object
	// surfaces merge into the candidate set (deduped by URL);
	// Extracted counts distinct inventory+discovered.
	var idPool []string
	cands, rep.Discovery, idPool = discoverObjects(c, cands, sessions)
	cands = expandTemplateCandidates(c, cands, sessions)
	// NEXT34: inventoried GET object rows for effect re-reads
	// on 204/empty state-changing arms (effect_next34.go).
	readback := buildReadbackIndex(cands, inv.Endpoints) // NEXT37: + inventoried list rows
	for _, d := range rep.Discovery {
		rep.Discovered += d.NewCandidates
	}
	rep.Extracted = len(cands)
	// Readable-bodies pool (benign own-object control): one
	// baseline read per id candidate per session, bounded.
	readable := readableBodies{}
	{
		n := 0
		for _, cand := range cands {
			if cand.Kind != "path-numeric" && cand.Kind != "path-uuid" && cand.Kind != "query-id" {
				continue
			}
			if n >= 60 {
				break
			}
			n++
			for _, sess := range sessions {
				if res, err := getAs(c, cand.Endpoint.URL, sess, "", ""); err == nil && res.Status == 200 && !core.IsBlocked(res) {
					readable.add(cand.Endpoint.URL, sess.Role, res.Body)
				}
			}
		}
	}
	// Identity sentinel bracket (improvement 1).
	base := ""
	if len(cands) > 0 {
		base = baseOf(cands[0].Endpoint.URL)
	}
	sentinelStart := identityFingerprints(c, base, sessions)
	rep.SentinelState = "unknown-route"
	rep.SentinelNote = "identity route did not differentiate accounts - same-principal capture cannot be ruled out by sentinel"
	for i := 0; i < len(sessions); i++ {
		for j := 0; j < len(sessions); j++ {
			if i != j && sentinelStart[sessions[i].Role] != "" &&
				sentinelStart[sessions[i].Role] != sentinelStart[sessions[j].Role] {
				rep.SentinelState = "ok"
				rep.SentinelNote = "identity sentinel: account fingerprints differ (hashes only)"
			}
		}
	}
	var out []core.Candidate
	seenURL := map[string]bool{}
	n := 0
	// NEXT141: authz cell sentinel-downgrade ke BAAD emit hoga,
	// warna identity-died downgrade ke baad bhi candidate cell
	// ledger me jhooth bolega. Pending me matrix range band hai.
	type pendingCell struct {
		cand                 IDORCandidate
		erIndex              int
		matrixFrom, matrixTo int
	}
	var pending []pendingCell
	for _, cand := range cands {
		matrixFrom := len(rep.Matrix)
		er := EndpointResult{URL: cand.Endpoint.URL, Method: methodOf(cand.Endpoint), Kind: cand.Kind, Pairs: []PairResult{}}
		finishCand := func() {
			rep.Endpoints = append(rep.Endpoints, er)
			pending = append(pending, pendingCell{cand, len(rep.Endpoints) - 1, matrixFrom, len(rep.Matrix)})
		}
		if cand.Kind == "list" {
			// List/search scan (improvement 7): not probed
			// as an object, but B's list response is scanned
			// for A's seeded markers.
			scanned := false
			for i := 0; i < len(sessions) && !scanned; i++ {
				if len(sessions[i].Markers) == 0 {
					continue
				}
				for j := 0; j < len(sessions); j++ {
					if i == j || samePrincipalPair(sentinelStart, sessions[i], sessions[j]) {
						continue
					}
					res, err := getAs(c, cand.Endpoint.URL, sessions[j], pairIDFor(cand.Endpoint.URL, sessions[i].Role, sessions[j].Role), "swapped-b")
					if err == nil && res.Status == 200 {
						if hit := authz.ScanListBody(res.Body, sessions[i].Markers); hit != "" {
							er.Leaked = true
							er.Pairs = append(er.Pairs, PairResult{A: sessions[i].Role, B: sessions[j].Role, Leak: true,
								Control: "passed", Verdict: "leak", MarkerHit: true,
								Note: "list/search response under " + sessions[j].Role + " contains " + sessions[i].Role + " seeded marker"})
							rep.Leaked++
						}
					}
					scanned = true
					break
				}
			}
			if !er.Leaked {
				er.Skipped = "list endpoint - names candidates, not an object route (marker scan clean or no markers recorded)"
			}
			finishCand()
			continue
		}
		if cand.Kind == "path-template" {
			er.Skipped = methodOf(cand.Endpoint) + " path-template: no own object id harvested from sibling list - slot never probed literally, named not clean"
			finishCand()
			continue
		}
		// NEXT32 template-write arm: an expanded state-changing
		// template row (or concrete write object row) runs only
		// behind --approve idor-write. Without it: named
		// gated-not-run, ran 0. DELETE is refused by design
		// even approved (destructive; POST/PUT/PATCH carry the
		// write-authz signal), same as write method-swap.
		if cand.Kind != "body-id" && isStateChangingMethod(methodOf(cand.Endpoint)) &&
			(!opts.ApproveWrite || methodOf(cand.Endpoint) == "DELETE") {
			if methodOf(cand.Endpoint) == "DELETE" && opts.ApproveWrite {
				er.Skipped = "DELETE template-write refused by design (destructive, even approved) - planned, not run, named"
			} else {
				er.Skipped = methodOf(cand.Endpoint) + " template-write arm gated: state-changing method on own harvested object may mutate state - needs --approve idor-write (planned, not run, named)"
			}
			rep.Matrix = append(rep.Matrix, MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "template-write",
				Actor: "test-a/test-b", Expected: "gated", Actual: er.Skipped, Verdict: "gated-not-run"})
			finishCand()
			continue
		}
		if cand.Kind == "body-id" && !opts.ApproveBodyID {
			er.Skipped = "body-id arm gated: POST with object id in " + cand.Param + " may mutate state - needs --approve idor-body (planned, not run, named)"
			rep.Matrix = append(rep.Matrix, MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "body-id",
				Actor: "test-a/test-b", Expected: "gated", Actual: er.Skipped, Verdict: "gated-not-run"})
			finishCand()
			continue
		}
		rep.Tested++
		var leakPair *PairResult
		var leakBody string
		for i := 0; i < len(sessions); i++ {
			for j := 0; j < len(sessions); j++ {
				if i == j {
					continue
				}
				if samePrincipalPair(sentinelStart, sessions[i], sessions[j]) {
					rep.SentinelState = "invalid-same-principal"
					rep.SentinelNote = "INVALID RUN for pair " + sessions[i].Role + "/" + sessions[j].Role + ": same /me identity fingerprint (same principal captured twice)"
					er.Pairs = append(er.Pairs, PairResult{A: sessions[i].Role, B: sessions[j].Role,
						Control: "invalid-same-principal", Verdict: "uncertain",
						Note: "same identity fingerprint - pair invalid, nothing probed for this pair"})
					continue
				}
				var pr PairResult
				var body string
				var effectCells []MatrixCellRecord
				if cand.Kind == "body-id" {
					pr, body, effectCells = probeBodyID(c, cand, opts, sessions[i], sessions[j], idPool, readback)
				} else if isStateChangingMethod(methodOf(cand.Endpoint)) {
					// NEXT32: approved write row probes with its
					// recorded method, never a substituted GET.
					pr, body, effectCells = probeMethodWrite(c, cand, opts, sessions[i], sessions[j], readback)
				} else {
					pr, body = probeOneKind(c, cand, opts, sessions[i], sessions[j])
				}
				rep.Matrix = append(rep.Matrix, effectCells...)
				if body != "" && !isStateChangingMethod(methodOf(cand.Endpoint)) {
					readable.add(cand.Endpoint.URL, sessions[i].Role, body)
				}
				if pr.Leak && !pr.EffectConfirmed {
					// Two-signal gate: signal-1 alone never
					// becomes a candidate. NEXT34 effect-confirmed
					// leaks already carry signal-1 delta +
					// signal-2 repeat delta + guest clean control
					// from judgeEffect; reconfirmLeak's body-repeat
					// would only re-ask a question the empty body
					// cannot answer.
					rep.Matrix = append(rep.Matrix, reconfirmLeak(c, cand, sessions[i], sessions[j], &pr, body, readable, idPool, opts)...)
				}
				rep.Matrix = append(rep.Matrix, matrixCellsForPair(cand, pr)...)
				er.Pairs = append(er.Pairs, pr)
				if pr.Leak && leakPair == nil {
					p := pr
					leakPair = &p
					leakBody = body
				}
			}
		}
		if leakPair == nil {
			finishCand()
			continue
		}
		er.Leaked = true
		rep.Leaked++
		// Deep variants, once, with the leaking pair.
		a, b := sessions[0], sessions[1]
		for _, s := range sessions {
			if s.Role == leakPair.A {
				a = s
			}
			if s.Role == leakPair.B {
				b = s
			}
		}
		if isStateChangingMethod(methodOf(cand.Endpoint)) {
			// GET variants / method-swap on a write row would
			// probe a different surface than the one that
			// leaked; the two-signal write record stands alone.
			rep.Matrix = append(rep.Matrix, MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "template-write",
				Actor: b.Role, Expected: "deny", Verdict: "leak",
				Actual: methodOf(cand.Endpoint) + " cross-account write accepted with owner object body (two-signal; GET variants not run on a write row, named)"})
		} else {
			er.Variants = runVariants(c, cand.Endpoint.URL, a, b, leakBody)
			rep.Matrix = append(rep.Matrix, writeMethodCells(c, cand, a, b, leakBody, opts)...)
		}
		finishCand()
		if seenURL[methodOf(cand.Endpoint)+" "+cand.Endpoint.URL] {
			continue
		}
		seenURL[methodOf(cand.Endpoint)+" "+cand.Endpoint.URL] = true
		n++
		title := "Cross-account replay: session B receives session A's object (candidate)"
		proof := fmt.Sprintf("%s %s with session %s -> %d; "+
			"same method+URL with session %s -> %d with identical body; "+
			"two-signal confirmed (repeat cross-request reproduced, guest + own-object benign controls passed - see swap_matrix in idor-report.json); guessed/neighbour ids never probed, literal {id} never probed. "+
			"Requires L8 validation + Burp Repeater confirm.",
			methodOf(cand.Endpoint), cand.Endpoint.URL, leakPair.A, leakPair.ABase, leakPair.B, leakPair.BCross)
		if leakPair.EffectConfirmed {
			// NEXT34: empty-body write proven by effect re-read,
			// not by an identical body (there was no body).
			title = "Cross-account replay: session B write changes session A's object state, effect re-read confirmed (candidate)"
			proof = fmt.Sprintf("%s %s with session %s -> %d empty; "+
				"same method+URL with session %s -> %d empty, guest denied; "+
				"effect re-read two-signal confirmed (owner object state delta after cross, guest clean control changed nothing, repeat cross write further delta - field names in swap_matrix in idor-report.json, values never recorded); status alone never leaks, guessed/neighbour ids never probed, literal {id} never probed. "+
				"Requires L8 validation + Burp Repeater confirm.",
				methodOf(cand.Endpoint), cand.Endpoint.URL, leakPair.A, leakPair.ABase, leakPair.B, leakPair.BCross)
		}
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-A01-R%03d", n),
			Module:     "a01_access",
			Title:      title,
			URL:        cand.Endpoint.URL,
			Severity:   "High",
			Confidence: "Low",
			OWASP:      "OWASP:2025 A01",
			CWE:        "CWE-639",
			Proof:      proof,
		})
	}
	// Sentinel end bracket (NEXT32-human, HUMAN16228-C
	// section 3): a leak already two-signal-confirmed while
	// identity was verified is NOT retroactively invalidated
	// by one sentinel failure. On a died arm: re-verify
	// identity once; if the same identity is live again, the
	// endpoint is re-run once and the candidate stands only
	// when the leak reconfirms under that live identity with
	// the guest control denied (probeOneKind's verdict
	// carries the guest control; the benign own-object
	// control already passed in reconfirmLeak). If identity
	// truly died/swapped, reconfirm is impossible and the
	// verdict stays uncertain/identity-died — never leak,
	// never clean. Write/body-id rows are never re-run here
	// (a re-send could mutate state); they downgrade named.
	if base != "" {
		end := identityFingerprintsLive(c, base, sessions, true)
		diedArms := []string{}
		for _, died := range authz.SentinelDiedArms(sentinelStart, end) {
			if died != "no-session" {
				diedArms = append(diedArms, died)
			}
		}
		if len(diedArms) > 0 {
			reverify := identityFingerprintsLive(c, base, sessions, true)
			stillDied := map[string]bool{}
			for _, died := range authz.SentinelDiedArms(sentinelStart, reverify) {
				if died != "no-session" {
					stillDied[died] = true
				}
			}
			byRole := map[string]core.Session{}
			for _, s := range sessions {
				byRole[s.Role] = s
			}
			for _, died := range diedArms {
				if stillDied[died] {
					rep.SentinelNote += "; arm " + died + " identity died/changed mid-run and re-verify failed - its leaks downgraded to uncertain"
				} else {
					rep.SentinelNote += "; arm " + died + " identity sentinel failed once then re-verified live (same identity) - leaks reconfirmed by endpoint re-run or downgraded"
				}
			}
			for ei := range rep.Endpoints {
				er := &rep.Endpoints[ei]
				for pi := range er.Pairs {
					p := &er.Pairs[pi]
					if !p.Leak {
						continue
					}
					touched := false
					for _, died := range diedArms {
						if p.A == died || p.B == died {
							touched = true
						}
					}
					if !touched {
						continue
					}
					if stillDied[p.A] || stillDied[p.B] {
						p.Leak = false
						p.Verdict = "uncertain"
						p.Control = "identity-died"
						p.Note += "; identity sentinel died mid-run and re-verify failed - verdict uncertain (not leak, not clean)"
						continue
					}
					// Identity live again: re-run the endpoint
					// once, read-only rows only.
					a, aok := byRole[p.A]
					b, bok := byRole[p.B]
					method := er.Method
					if method == "" {
						method = "GET"
					}
					if !aok || !bok || er.Kind == "body-id" || er.Kind == "list" || isStateChangingMethod(method) {
						p.Leak = false
						p.Verdict = "uncertain"
						p.Control = "identity-died"
						p.Note += "; identity sentinel failed once, re-verified live, but this row is not re-runnable read-only - verdict uncertain (named)"
						continue
					}
					again, _ := probeOneKind(c, IDORCandidate{Endpoint: discovery.Endpoint{Method: method, URL: er.URL}, Kind: er.Kind}, opts, a, b)
					if again.Leak && again.Verdict == "leak" {
						p.Note += "; identity sentinel failed once, re-verified live (same identity), endpoint re-run reconfirmed leak with guest control denied - candidate stands"
						p.Signals = append(p.Signals, "reconfirm:sentinel re-verify + endpoint re-run")
					} else {
						p.Leak = false
						p.Verdict = "uncertain"
						p.Control = "identity-died"
						p.Note += "; identity sentinel failed once, re-verified live, but endpoint re-run did not reconfirm the leak - verdict uncertain"
					}
				}
			}
		}
		// Recount leaked endpoints/candidates honestly
		// (endpoint flag too: a downgraded pair must not leave
		// er.Leaked true behind it).
		rep.Leaked = 0
		for ei := range rep.Endpoints {
			leak := false
			for _, p := range rep.Endpoints[ei].Pairs {
				if p.Leak {
					leak = true
				}
			}
			rep.Endpoints[ei].Leaked = leak
			if leak {
				rep.Leaked++
			}
		}
		leakedURLs := map[string]bool{}
		for _, er := range rep.Endpoints {
			for _, p := range er.Pairs {
				if p.Leak {
					m := er.Method
					if m == "" {
						m = "GET"
					}
					leakedURLs[m+" "+er.URL] = true
				}
			}
		}
		var kept []core.Candidate
		for _, cand := range out {
			// Candidates carry no method field; keep one whose
			// URL leaked under any method (dedup above is
			// method+URL, this filter only drops dead arms).
			keep := false
			for k := range leakedURLs {
				if strings.HasSuffix(k, " "+cand.URL) {
					keep = true
				}
			}
			if keep {
				kept = append(kept, cand)
			}
		}
		out = kept
	}
	// NEXT141 authz cells: final pair verdicts se aggregate.
	for _, pc := range pending {
		er := rep.Endpoints[pc.erIndex]
		emitAuthzCells(opts, rep, authzCellsForCandidate(pc.cand, er.Pairs,
			rep.Matrix[pc.matrixFrom:pc.matrixTo], er.Skipped))
	}
	summarizeUncertain(rep)
	rep.MatrixCounts = map[string]int{}
	for _, cell := range rep.Matrix {
		rep.MatrixCounts[cell.Verdict]++
		rep.MatrixCounts["cells"]++
	}
	return out, rep
}

// runVariants runs the deep variant probes for an endpoint that
// already leaked with (a, b): enumeration, field-level BOLA and
// the encoded id. Each variant is recorded; a variant "leak"
// means B also received A's object through that variant.
func runVariants(c *core.Client, rawURL string, a, b core.Session, leakBody string) []VariantResult {
	var out []VariantResult
	// phase374 H01: neighbour enumeration DELETED (id-1/+1/+2 may
	// be strangers' objects). Field-level BOLA below stays: it
	// re-reads A's own known object only.
	// Field-level BOLA.
	if u := fieldLevelURL(rawURL); u != "" && u != rawURL {
		res, err := getAs(c, u, b, pairIDFor(rawURL, a.Role, b.Role), "swapped-b")
		vr := VariantResult{Name: "field-level", URL: u}
		if err != nil {
			vr.Note = "probe errored"
		} else {
			vr.BStatus = res.Status
			if res.Status == 200 && !core.IsBlocked(res) && authz.Similarity(leakBody, res.Body) >= authz.SimilarityThreshold && !authz.IsEmptyBody(res.Body) {
				vr.Leaked = true
				vr.Note = "B receives A's object with ?fields= (semantic match) - field selection does not gate the object"
			} else if res.Status == 200 {
				vr.Note = "B gets 200 but a different body with ?fields="
			} else {
				vr.Note = "B refused with ?fields="
			}
		}
		out = append(out, vr)
	}
	// Encoded id.
	if u := encodedIDURL(rawURL); u != "" && u != rawURL {
		res, err := getAs(c, u, b, pairIDFor(rawURL, a.Role, b.Role), "swapped-b")
		vr := VariantResult{Name: "encoded-id", URL: u}
		if err != nil {
			vr.Note = "probe errored"
		} else {
			vr.BStatus = res.Status
			if res.Status == 200 && !core.IsBlocked(res) && authz.Similarity(leakBody, res.Body) >= authz.SimilarityThreshold && !authz.IsEmptyBody(res.Body) {
				vr.Leaked = true
				vr.Note = "B receives A's object with a percent-encoded id (semantic match)"
			} else if res.Status == 200 {
				vr.Note = "B gets 200 but a different body with an encoded id"
			} else {
				vr.Note = "B refused with an encoded id"
			}
		}
		out = append(out, vr)
	}
	// Variant expansion (improvement 7): export/download/
	// print/share + API version, same own object, B session.
	for _, v := range authz.VariantURLs(rawURL) {
		res, err := getAs(c, v.URL, b, pairIDFor(rawURL, a.Role, b.Role), "swapped-b")
		vr := VariantResult{Name: "variant:" + v.Name, URL: v.URL}
		if err != nil {
			vr.Note = "probe errored"
		} else {
			vr.BStatus = res.Status
			marker := authz.ScanListBody(res.Body, a.Markers)
			if res.Status == 200 && !core.IsBlocked(res) && (marker != "" ||
				(authz.Similarity(leakBody, res.Body) >= authz.SimilarityThreshold && !authz.IsEmptyBody(res.Body))) {
				vr.Leaked = true
				vr.Note = "B receives A's object via " + v.Name + " variant"
			} else if res.Status == 200 {
				vr.Note = "B gets 200 but a different body via " + v.Name
			} else {
				vr.Note = "B refused via " + v.Name
			}
		}
		out = append(out, vr)
	}
	return out
}
