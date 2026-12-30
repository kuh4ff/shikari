package a01_access

// idor_advanced_lane.go — master-wave IDOR/AUTH lane (25 Dec 2026).
//
// User complaint: "IDOR enter-enter bekar" — capture loop ran, but
// the hunt-side IDOR was a single-shot pair loop over inventory
// URLs only: no object discovery, no swap-matrix record, no
// second signal, no benign control. The staged SwapEngine
// (core/authz/swap.go) only ever ran on the R2 recorded-request
// path (`shikari idor --run-dir`), never in hunt DeepReplay.
//
// This file wires the advanced design INTO DeepReplay (hunt +
// `shikari idor` two-account path share it):
//
//  1. Object discovery: authenticated GET of list/gated
//     candidates per own session; object paths + id fields in
//     the bodies become NEW candidates (own accounts' surfaces
//     only — every discovered URL is one an own session was
//     shown; neighbour/guessed ids are still never probed).
//  2. Swap matrix record: every tested endpoint x arm
//     (owner-allow, cross-deny-expected, anon-deny,
//     own-object-control, reconfirm-repeat, write-method
//     gated) with expected vs actual, in idor-report.json.
//  3. Two-signal confirm: a candidate needs signal-1
//     (semantic/marker leak) AND signal-2 (independent repeat
//     cross-request still leaks) AND benign controls pass
//     (guest does not get the object; a same-family object the
//     cross account can read has a DIFFERENT body — a catch-all
//     authenticated shell returns the same body for every id
//     and is downgraded to uncertain, never a candidate).
//  4. Body-id templates: POST routes whose JSON body carries
//     an id field are classified and probed with harvested own
//     ids — only behind the approve gate (POST may mutate).
//  5. Write method-swap (PUT/PATCH/DELETE) cells are planned
//     and recorded gated-not-run; they execute only with the
//     write approve gate, on an endpoint that already leaked
//     on GET, and a 200 alone is "write-accepted-uncertain",
//     never a confirmed write-BOLA without a state re-read.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

// DeepReplayOpts carries the approve gates for the stateful
// arms. Zero value = read-only GET matrix only (the hunt
// default); body-id POST and write method-swap stay
// gated-not-run and are named in the report, never silent.
type DeepReplayOpts struct {
	ApproveBodyID bool // --approve idor-body
	// ApproveWrite (--approve idor-write) gates every
	// state-changing arm: write method-swap AND the NEXT32
	// template-write probe (expanded POST/PUT/PATCH template
	// rows). DELETE stays refused by design even approved.
	ApproveWrite bool
	// NEXT141 sinks: hunt wire wahi collector/sink deta hai jo
	// pack runner istemal karte hain. Nil = no-op: standalone
	// `shikari idor` aur validate replay purana vyavhaar,
	// jhootha ledger nahi.
	OnProfileObservation func(core.ProfileObservation)
	OnCell               func(core.CellRecord)
}

// MatrixCellRecord is one swap-matrix cell: what was expected
// for this arm, what actually happened. Roles/statuses only —
// never cookie values, never bodies.
type MatrixCellRecord struct {
	Endpoint string `json:"endpoint"`
	Arm      string `json:"arm"` // owner|cross|anon|own-object-control|reconfirm|write-put|write-patch|write-delete|body-id
	Actor    string `json:"actor"`
	Expected string `json:"expected"` // allow|deny|different-body|gated
	Actual   string `json:"actual"`
	Status   int    `json:"status,omitempty"`
	Verdict  string `json:"verdict"` // as-expected|leak|uncertain|gated-not-run
}

// DiscoveryRecord is the per-session object-discovery account:
// which own session was shown how many object surfaces.
type DiscoveryRecord struct {
	Role          string `json:"role"`
	Sources       int    `json:"sources_fetched"`
	ObjectsSeen   int    `json:"objects_seen"`
	NewCandidates int    `json:"new_candidates"`
	Note          string `json:"note,omitempty"`
}

// familyOf templates an object path: /api/deal/123 -> /api/deal/{id}.
func familyOf(path string) string {
	if loc := numSegmentRe.FindStringIndex(path); loc != nil {
		return path[:loc[0]] + "/{id}" + segmentTail(path, loc)
	}
	if loc := uuidSegmentRe.FindStringIndex(path); loc != nil {
		tail := ""
		if loc[1] > loc[0] && path[loc[1]-1] == '/' {
			tail = "/"
		}
		return path[:loc[0]] + "/{id}" + tail
	}
	return path
}

func objectIDOf(path string) string {
	if v := idSegmentValue(path); v != "" {
		return v
	}
	return uuidSegmentValue(path)
}

var quotedPathRe = regexp.MustCompile(`"(/[^"\s]{1,200})"`)

// discoverObjects fetches list/gated candidates as each own
// session (bounded) and harvests object surfaces from the
// bodies: quoted object paths, plus id fields substituted
// into known inventory families. Returns merged candidates
// (inventory + discovered, deduped by URL), per-role records,
// and the harvested own id pool (for body-id probes).
func discoverObjects(c *core.Client, cands []IDORCandidate, sessions []core.Session) ([]IDORCandidate, []DiscoveryRecord, []string) {
	known := map[string]bool{}
	families := map[string]string{} // family -> sample URL
	for _, cand := range cands {
		known[methodOf(cand.Endpoint)+" "+cand.Endpoint.URL] = true // NEXT32 method-aware dedup
		if cand.Kind == "path-numeric" || cand.Kind == "path-uuid" {
			families[familyOf(cand.Endpoint.Path)] = cand.Endpoint.URL
		}
	}
	var sources []IDORCandidate
	for _, cand := range cands {
		if cand.Kind == "list" || cand.Kind == "gated" {
			sources = append(sources, cand)
		}
	}
	if len(sources) > 12 {
		sources = sources[:12]
	}
	idPool := map[string]bool{}
	for _, cand := range cands {
		if id := objectIDOf(cand.Endpoint.Path); id != "" {
			idPool[id] = true
		}
	}
	out := append([]IDORCandidate{}, cands...)
	var records []DiscoveryRecord
	const maxNew = 50
	for _, sess := range sessions {
		rec := DiscoveryRecord{Role: sess.Role}
		seenHere := map[string]bool{}
		for _, src := range sources {
			res, err := getAs(c, src.Endpoint.URL, sess, "", "")
			if err != nil || res.Status != 200 || core.IsBlocked(res) {
				continue
			}
			rec.Sources++
			base := baseOf(src.Endpoint.URL)
			addPath := func(path string) {
				kind, param, _ := classifyIDOR(discovery.Endpoint{Path: path})
				if kind != "path-numeric" && kind != "path-uuid" {
					return
				}
				u := base + path
				if id := objectIDOf(path); id != "" {
					idPool[id] = true
				}
				if seenHere[u] {
					return
				}
				seenHere[u] = true
				rec.ObjectsSeen++
				if known["GET "+u] || rec.NewCandidates >= maxNew {
					return
				}
				known["GET "+u] = true
				rec.NewCandidates++
				out = append(out, IDORCandidate{
					Endpoint: discovery.Endpoint{Method: "GET", Path: path, URL: u, Source: "idor-discovery:" + sess.Role},
					Kind:     kind, Param: param,
					Note: "discovered in " + sess.Role + " authenticated response from " + src.Endpoint.Path,
				})
			}
			for _, m := range quotedPathRe.FindAllStringSubmatch(res.Body, -1) {
				addPath(m[1])
			}
			// Id fields -> known families whose resource token
			// the field names (deal_id -> /api/deal/{id}).
			for _, obj := range authz.HarvestBodyObjects(res.Body, "", sess.Role, "") {
				idPool[obj.ID] = true
				field := strings.ToLower(obj.Field)
				for fam, sample := range families {
					segs := strings.Split(strings.Trim(fam, "/"), "/")
					res := ""
					for i, s := range segs {
						if s == "{id}" && i > 0 {
							res = strings.TrimSuffix(segs[i-1], "s")
						}
					}
					if res == "" || !strings.Contains(field, res) {
						continue
					}
					u := substituteID(sample, obj.ID)
					if u == "" {
						continue
					}
					if p, err := url.Parse(u); err == nil {
						addPath(p.Path)
					}
				}
			}
		}
		if rec.Sources == 0 {
			rec.Note = "no list/gated source readable as " + sess.Role + " - discovery contributed nothing for this role (named, not faked)"
		}
		records = append(records, rec)
	}
	ids := make([]string, 0, len(idPool))
	for id := range idPool {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return out, records, ids
}

// substituteID replaces the object id segment of a sample URL.
func substituteID(sampleURL, newID string) string {
	u, err := url.Parse(sampleURL)
	if err != nil {
		return ""
	}
	if loc := numSegmentRe.FindStringIndex(u.Path); loc != nil {
		u.Path = u.Path[:loc[0]] + "/" + newID + segmentTail(u.Path, loc)
		return u.String()
	}
	if loc := uuidSegmentRe.FindStringIndex(u.Path); loc != nil {
		tail := ""
		if loc[1] > loc[0] && u.Path[loc[1]-1] == '/' {
			tail = "/"
		}
		u.Path = u.Path[:loc[0]] + "/" + newID + tail
		return u.String()
	}
	return ""
}

// readableBodies: family -> url -> role -> body (baseline reads
// only). The benign own-object control reads from here: a
// same-family object the cross account CAN read must have a
// different body than the leaked object, else the endpoint is
// a catch-all shell answering every id identically.
type readableBodies map[string]map[string]map[string]string

func (r readableBodies) add(rawURL, role, body string) {
	if body == "" {
		return
	}
	p, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	fam := familyOf(p.Path)
	if r[fam] == nil {
		r[fam] = map[string]map[string]string{}
	}
	if r[fam][rawURL] == nil {
		r[fam][rawURL] = map[string]string{}
	}
	r[fam][rawURL][role] = body
}

// controlBody finds a same-family, different-URL body readable
// by role. "" = no control object exists in this run.
func (r readableBodies) controlBody(rawURL, role string) (string, string) {
	p, err := url.Parse(rawURL)
	if err != nil {
		return "", ""
	}
	urls := make([]string, 0)
	for u := range r[familyOf(p.Path)] {
		if u != rawURL {
			urls = append(urls, u)
		}
	}
	sort.Strings(urls)
	for _, u := range urls {
		if body := r[familyOf(p.Path)][u][role]; body != "" {
			return u, body
		}
	}
	return "", ""
}

// reconfirmLeak is signal-2 + benign controls for a signal-1
// leak. It mutates pr: only a reconfirmed leak stays Leak.
// Returns matrix cells for the arms it ran.
func reconfirmLeak(c *core.Client, cand IDORCandidate, a, b core.Session, pr *PairResult, baseBody string, readable readableBodies, idPool []string, opts DeepReplayOpts) []MatrixCellRecord {
	var cells []MatrixCellRecord
	pairID := pairIDFor(cand.Endpoint.URL, a.Role, b.Role)
	pr.Signals = []string{"signal-1:semantic/marker leak under " + b.Role}

	// Signal-2: independent repeat of the cross request.
	var repeat *core.Result
	var err error
	if cand.Kind == "body-id" {
		repeat, err = postBodyID(c, cand, pr.ObjectID, b, pairID, "swapped-b")
	} else if isStateChangingMethod(methodOf(cand.Endpoint)) {
		// NEXT32: signal-2 repeats the SAME write method.
		// Only reachable behind ApproveWrite (probe gate).
		repeat, err = sendMethodAs(c, cand, b, pairID, "swapped-b", true)
	} else {
		repeat, err = getAs(c, cand.Endpoint.URL, b, pairID, "swapped-b")
	}
	repeatLeaks := err == nil && (repeat.Status == 200 || repeat.Status == 201) && !core.IsBlocked(repeat) &&
		!authz.IsEmptyBody(repeat.Body) &&
		(authz.Similarity(baseBody, repeat.Body) >= authz.SimilarityThreshold ||
			authz.ScanListBody(repeat.Body, a.Markers) != "")
	cell := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "reconfirm", Actor: b.Role,
		Expected: "deny", Actual: "repeat cross-request did not reproduce the leak", Verdict: "uncertain"}
	if repeat != nil {
		cell.Status = repeat.Status
	}
	if repeatLeaks {
		cell.Actual = "repeat cross-request reproduced owner object (signal-2)"
		cell.Verdict = "leak"
		pr.Signals = append(pr.Signals, "signal-2:repeat cross-request reproduced")
	}
	cells = append(cells, cell)
	if !repeatLeaks {
		if isEmptySuccess(repeat) {
			// NEXT33: the repeat reproduced the status but
			// carried no body — that is not a reproduced
			// leak and not a plain failure either. Named
			// uncertain-empty-body, never a candidate.
			cell.Actual = fmt.Sprintf("repeat cross-request returned empty success HTTP %d - status reproduced, no body/effect proof", repeat.Status)
			cells[len(cells)-1] = cell
			pr.Leak, pr.Verdict, pr.Control = false, "uncertain", controlUncertainEmptyBody
			pr.Note += fmt.Sprintf("; signal-2 repeat returned empty success HTTP %d - status alone never leaks, downgraded to named uncertain-empty-body, no candidate", repeat.Status)
			return cells
		}
		pr.Leak, pr.Verdict, pr.Control = false, "uncertain", "reconfirm-failed"
		pr.Note += "; signal-2 repeat did not reproduce - downgraded to uncertain, no candidate"
		return cells
	}

	// Benign control 1: guest must not receive the object.
	guestOK := true
	var guest *core.Result
	if cand.Kind == "body-id" {
		guest, err = postBodyIDGuest(c, cand, pr.ObjectID, pairID)
	} else if isStateChangingMethod(methodOf(cand.Endpoint)) {
		guest, err = sendMethodGuest(c, cand, pairID, true)
	} else {
		guest, err = getGuest(c, cand.Endpoint.URL, pairID)
	}
	if err == nil && (guest.Status == 200 || guest.Status == 201) && !core.IsBlocked(guest) &&
		!authz.IsEmptyBody(guest.Body) &&
		authz.Similarity(baseBody, guest.Body) >= authz.SimilarityThreshold {
		guestOK = false
	}
	// NEXT33: on a state-changing arm a guest empty success
	// (204) means the guest write was accepted — the guest
	// control fails even though no body came back. A guest
	// empty success on a read arm proves nothing either way
	// and is named on the cell below instead.
	guestEmptyAccepted := err == nil && isEmptySuccess(guest) &&
		(cand.Kind == "body-id" || isStateChangingMethod(methodOf(cand.Endpoint)))
	if guestEmptyAccepted {
		guestOK = false
	}
	gcell := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "anon", Actor: "no-session",
		Expected: "deny", Actual: "guest did not receive owner object", Verdict: "as-expected"}
	if guest != nil {
		gcell.Status = guest.Status
	}
	if !guestOK {
		gcell.Actual, gcell.Verdict = "guest receives the same object - public/generic", "uncertain"
		if guestEmptyAccepted {
			gcell.Actual = fmt.Sprintf("guest empty success HTTP %d on a state-changing arm - guest write accepted, public/generic", guest.Status)
		}
	} else if isEmptySuccess(guest) {
		gcell.Actual = fmt.Sprintf("guest empty success HTTP %d (no object body) - guest control inconclusive on body, named", guest.Status)
		gcell.Verdict = "uncertain"
	}
	cells = append(cells, gcell)
	if !guestOK {
		pr.Leak, pr.Verdict, pr.Control = false, "uncertain", "public-endpoint"
		pr.Note += "; benign guest control receives the same body or empty-accepted write - public/generic, downgraded to named uncertain"
		return cells
	}
	pr.Signals = append(pr.Signals, "control:guest denied")

	// Benign control 2: same-family object readable by the
	// cross account must differ (catch-all shell guard).
	ctrlURL, ctrlBody := readable.controlBody(cand.Endpoint.URL, b.Role)
	ccell := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "own-object-control", Actor: b.Role,
		Expected: "different-body"}
	switch {
	case ctrlBody == "":
		ccell.Actual = "no same-family object readable by " + b.Role + " in this run - control unavailable (named; signal-2+guest carry the verdict)"
		ccell.Verdict = "uncertain"
		pr.Signals = append(pr.Signals, "control:own-object unavailable (named)")
	case authz.Similarity(baseBody, ctrlBody) >= authz.SimilarityThreshold:
		ccell.Actual = "cross-readable same-family object " + ctrlURL + " returns the SAME body - catch-all shell, endpoint does not differentiate objects"
		ccell.Verdict = "uncertain"
		cells = append(cells, ccell)
		pr.Leak, pr.Verdict, pr.Control = false, "uncertain", "catch-all-shell"
		pr.Note += "; benign own-object control returns identical body - catch-all shell, downgraded to uncertain"
		return cells
	default:
		ccell.Actual = "cross-readable same-family object " + ctrlURL + " returns a different body - endpoint differentiates objects"
		ccell.Verdict = "as-expected"
		pr.Signals = append(pr.Signals, "control:own-object differs")
	}
	cells = append(cells, ccell)

	pr.Reconfirmed = true
	pr.Control = "passed-two-signal"
	pr.Note += "; two-signal confirmed (signal-1 + repeat signal-2 + benign controls)"
	return cells
}

// writeMethodCells plans (and, only when approved, runs) the
// PUT/PATCH/DELETE method-swap arm on a GET-leaked endpoint.
// A write 200 is never proof alone: the owner re-read must
// show a state change, else write-accepted-uncertain.
func writeMethodCells(c *core.Client, cand IDORCandidate, a, b core.Session, baseBody string, opts DeepReplayOpts) []MatrixCellRecord {
	var cells []MatrixCellRecord
	for _, method := range []string{"PUT", "PATCH", "DELETE"} {
		cell := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "write-" + strings.ToLower(method),
			Actor: b.Role, Expected: "deny"}
		if !opts.ApproveWrite {
			cell.Actual = "method-swap planned, not run - needs --approve idor-write (state-changing arm, per-run gate)"
			cell.Verdict = "gated-not-run"
			cells = append(cells, cell)
			continue
		}
		if method == "DELETE" {
			// Never delete an own object to prove a point:
			// destruction is not needed when PUT/PATCH arms
			// already test write authorization.
			cell.Actual = "DELETE arm refused by design (destructive; PUT/PATCH carry the write-authz signal)"
			cell.Verdict = "gated-not-run"
			cells = append(cells, cell)
			continue
		}
		client := c.WithPairContext(pairIDFor(cand.Endpoint.URL, a.Role, b.Role), "swapped-b", b.Role, "")
		res, err := client.DoRaw(method, cand.Endpoint.URL, b.AuthHeaders(cand.Endpoint.URL), []byte("{}"), "application/json", true)
		if err != nil {
			cell.Actual, cell.Verdict = "write probe errored", "uncertain"
			cells = append(cells, cell)
			continue
		}
		cell.Status = res.Status
		if res.Status == 401 || res.Status == 403 || res.Status == 404 || res.Status == 405 {
			cell.Actual, cell.Verdict = method+" refused for cross account", "as-expected"
			cells = append(cells, cell)
			continue
		}
		// Owner re-read: state change is the only proof.
		after, rerr := getAs(c, cand.Endpoint.URL, a, pairIDFor(cand.Endpoint.URL, a.Role, b.Role), "baseline-a")
		if rerr == nil && after.Status == 200 &&
			authz.Similarity(baseBody, after.Body) < authz.SimilarityThreshold {
			cell.Actual = method + " accepted for cross account AND owner re-read shows changed state - write-BOLA"
			cell.Verdict = "leak"
		} else {
			cell.Actual = fmt.Sprintf("%s returned %d for cross account but owner re-read shows no state change - write-accepted-uncertain, not proof", method, res.Status)
			cell.Verdict = "uncertain"
		}
		cells = append(cells, cell)
	}
	return cells
}

// postBodyID sends {"<field>": <own id>} as a session. Only
// called behind ApproveBodyID.
func postBodyID(c *core.Client, cand IDORCandidate, objectID string, s core.Session, pairID, pairRole string) (*core.Result, error) {
	body := bodyIDPayload(cand.Param, objectID)
	client := c.WithPairContext(pairID, pairRole, s.Role, "")
	return client.PostJSONWithHeaders(cand.Endpoint.URL, body, s.AuthHeaders(cand.Endpoint.URL), true)
}

func postBodyIDGuest(c *core.Client, cand IDORCandidate, objectID, pairID string) (*core.Result, error) {
	body := bodyIDPayload(cand.Param, objectID)
	client := c.WithPairContext(pairID, "control-anon", "no-session", "")
	return client.PostJSONWithHeaders(cand.Endpoint.URL, body, nil, true)
}

func bodyIDPayload(field, objectID string) []byte {
	var v any = objectID
	if n, err := strconv.Atoi(objectID); err == nil {
		v = n
	}
	b, _ := json.Marshal(map[string]any{field: v})
	return b
}

// probeBodyID runs the body-id pair check: baseline A with a
// harvested own id (tries up to 5 until A can read one), then
// B with the same id, guest control, semantic verdict.
// NEXT34: owner re-read snapshots bracket the empty-body arm
// (read-back = inventoried GET row carrying the same own id)
// so judgeEffect can prove/deny a 204 cross acceptance by
// effect delta; the repeat cross POST stays behind the same
// ApproveBodyID gate this arm already runs behind.
func probeBodyID(c *core.Client, cand IDORCandidate, opts DeepReplayOpts, a, b core.Session, idPool []string, readback readbackIndex) (PairResult, string, []MatrixCellRecord) {
	pairID := pairIDFor(cand.Endpoint.URL, a.Role, b.Role)
	pr := PairResult{A: a.Role, B: b.Role, Control: "no-baseline", PairID: pairID, Verdict: "uncertain"}
	if len(idPool) == 0 {
		pr.Note = "body-id: no harvested own object id to place in " + cand.Param + " - named skip, nothing guessed"
		pr.Control = "no-own-object"
		return pr, "", nil
	}
	// NEXT36: cross-first bracket when a harvested own id
	// has an owner-readable read-back row, so an idempotent
	// body-id flip is not consumed by the owner baseline
	// (bodyid_next36.go). Read-back absent or not
	// owner-readable (reverse pair) keeps owner-first below.
	for i, id := range idPool {
		if i >= 5 {
			break
		}
		// NEXT37: object row, else inventoried list row
		// (own-row extract) — flip bina object read-back
		// ab list row se cross-first ho sakta hai, sirf
		// jab pre snapshot me own row asal me ho.
		tgt := readback.forBodyIDTarget(cand.Endpoint.URL, id)
		if tgt.url == "" {
			continue
		}
		if pre := snapEffectTarget(c, tgt, a, pairID); pre.ok {
			return probeBodyIDCrossFirst(c, cand, opts, a, b, id, tgt, pairID, pre)
		}
	}
	var base *core.Result
	var emptyBase *core.Result
	emptyID := ""
	var emptyPre, emptyPostOwner effectSnap
	var emptyTarget readbackTarget
	tried := 0
	for _, id := range idPool {
		if tried >= 5 {
			break
		}
		tried++
		tgt := readback.forBodyIDTarget(cand.Endpoint.URL, id)
		pre := snapEffectTarget(c, tgt, a, pairID)
		res, err := postBodyID(c, cand, id, a, pairID, "baseline-a")
		if err == nil && isSuccessStatus(res.Status) && !core.IsBlocked(res) && !authz.IsEmptyBody(res.Body) {
			base, pr.ObjectID = res, id
			break
		}
		if err == nil && isEmptySuccess(res) && !core.IsBlocked(res) && emptyBase == nil {
			// NEXT33: remember the first empty-success own id;
			// if no body baseline exists it still gets the
			// cross+guest differential classification below
			// instead of a generic no-baseline burial.
			// NEXT34: bracket it with owner re-reads now,
			// before any further baseline attempt can move state.
			emptyBase, emptyID = res, id
			emptyPre, emptyTarget = pre, tgt
			emptyPostOwner = snapEffectTarget(c, tgt, a, pairID)
		}
		if err == nil {
			pr.ABase = res.Status
		}
	}
	if base == nil && emptyBase != nil {
		pr.ABase, pr.ObjectID = emptyBase.Status, emptyID
		emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", emptyBase)
		other, err := postBodyID(c, cand, emptyID, b, pairID, "swapped-b")
		emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
		if err != nil {
			pr.Note = "body-id " + cand.Param + ": B probe errored after empty owner baseline"
			return pr, "", nil
		}
		pr.BCross = other.Status
		postCross := snapEffectTarget(c, emptyTarget, a, pairID)
		guestStatus, guestBody := 0, ""
		if guest, gerr := postBodyIDGuest(c, cand, emptyID, pairID); gerr == nil {
			emitSwapObservation(opts, cand, "anon", "baseline", guest)
			if !core.IsBlocked(guest) {
				guestStatus, guestBody = guest.Status, guest.Body
			}
		}
		pr.GuestStatus = guestStatus
		postGuest := snapEffectTarget(c, emptyTarget, a, pairID)
		classifyEmptyBaseline(&pr, "body-id "+cand.Param, emptyBase, other, guestStatus, guestBody, a.Markers)
		cells := judgeEffect(c, &pr, effectProbe{
			label: "body-id " + cand.Param, endpointURL: cand.Endpoint.URL,
			readbackURL: emptyTarget.url, readback: emptyTarget, owner: a, cross: b, pairID: pairID,
			pre: emptyPre, postOwner: emptyPostOwner, postCross: postCross, postGuest: postGuest,
			guestStatus: guestStatus,
			repeatCross: func() (*core.Result, error) {
				return postBodyID(c, cand, emptyID, b, pairID, "swapped-b")
			},
		})
		return pr, "", cells
	}
	if base == nil {
		pr.Note = fmt.Sprintf("body-id: owner baseline HTTP %d, no success for any harvested own id in %s - named uncertain (no-baseline)", pr.ABase, cand.Param)
		return pr, "", nil
	}
	pr.ABase = base.Status
	emitSwapObservation(opts, cand, core.ProfileRoleFor(a.Role), "baseline", base)
	other, err := postBodyID(c, cand, pr.ObjectID, b, pairID, "swapped-b")
	emitSwapObservation(opts, cand, core.ProfileRoleFor(b.Role), "probe", other)
	if err != nil {
		pr.Note = "body-id: B probe errored"
		return pr, base.Body, nil
	}
	pr.BCross = other.Status
	guestStatus, guestBody := 0, ""
	if guest, gerr := postBodyIDGuest(c, cand, pr.ObjectID, pairID); gerr == nil {
		emitSwapObservation(opts, cand, "anon", "baseline", guest)
		if !core.IsBlocked(guest) {
			guestStatus, guestBody = guest.Status, guest.Body
		}
	}
	pr.GuestStatus = guestStatus
	sem := authz.SemanticVerdict(authz.SemanticInput{
		BaselineStatus: base.Status, BaselineBody: base.Body,
		CrossStatus: other.Status, CrossBody: other.Body,
		GuestStatus: guestStatus, GuestBody: guestBody,
		SeededMarkers: a.Markers, ObjectKnown: true,
	})
	pr.Verdict, pr.Similarity, pr.MarkerHit = sem.Verdict, sem.Similarity, sem.MarkerHit
	switch sem.Verdict {
	case "leak":
		pr.Control, pr.Leak = "passed", true
		pr.Note = "body-id " + cand.Param + ": " + sem.Reason
	case "enforced":
		pr.Control, pr.Note = "b-refused", "body-id "+cand.Param+": "+sem.Reason
	default:
		pr.Control, pr.Note = "uncertain", "body-id "+cand.Param+": "+sem.Reason
	}
	return pr, base.Body, nil
}

// matrixCellsForPair renders the owner/cross arms of one pair
// result into swap-matrix cells (expected vs actual).
func matrixCellsForPair(cand IDORCandidate, pr PairResult) []MatrixCellRecord {
	owner := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "owner", Actor: pr.A,
		Expected: "allow", Status: pr.ABase, Verdict: "uncertain",
		Actual: fmt.Sprintf("owner baseline HTTP %d", pr.ABase)}
	if isSuccessStatus(pr.ABase) {
		owner.Verdict = "as-expected"
		if pr.Control == controlUncertainEmptyBody || pr.Control == controlUncertainEmptyBaseline {
			owner.Actual = fmt.Sprintf("owner baseline HTTP %d empty success (no body) - empty-baseline differential, see pair note", pr.ABase)
		}
	}
	cross := MatrixCellRecord{Endpoint: cand.Endpoint.URL, Arm: "cross", Actor: pr.B,
		Expected: "deny", Status: pr.BCross,
		Actual: fmt.Sprintf("cross HTTP %d, verdict %s (%s)", pr.BCross, pr.Verdict, pr.Control)}
	switch pr.Verdict {
	case "leak":
		cross.Verdict = "leak"
	case "enforced":
		cross.Verdict = "as-expected"
	default:
		cross.Verdict = "uncertain"
	}
	return []MatrixCellRecord{owner, cross}
}
