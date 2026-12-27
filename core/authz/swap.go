package authz

// swap.go — wave4-C multi-account session-swap matrix engine.
//
// Audit of the pre-wave4 engine: Driver replayed A-baseline,
// B, anon, admin per recorded request, but only the B arm got
// a verdict; there was no third peer (test-c), no cross
// object+session cells, no method variants, no expected-access
// declaration (public endpoints could read as bypass), no
// controls, no journal/resume, and no 429 pause. Enumeration
// substituted object IDs under B's session only.
//
// This engine plans the full deterministic matrix in stages
// (research wave4-tui-idor-research.md §2.2 — staged, never an
// unstaged cartesian blast, and never stop-at-first):
//
//	stage 1 session-swap: every arm (owner self-control, each
//	  peer, admin, no-session) x original object x original method
//	stage 2 object-swap: owner arm x other owners' harvested
//	  object IDs only (nonexistent-ID guess deleted 2026-12-17,
//	  P0-1 — never request an ID nobody owns)
//	stage 3 cross + method: peer/anon/admin arms x other object
//	  IDs, and every arm x GET/POST/PUT/PATCH/DELETE variants
//	  of the original object (write methods approve-gated:
//	  planned + skipped with reason when not approved)
//	stage 4 confirm: read-method bypassed cells re-sent fresh;
//	  a candidate that does not repeat drops to needs-review.
//	  Write candidates are never auto-resent.
//
// Verdicts are layered (§2.3): enforcement fingerprint
// (401/403/404/login-redirect/soft-200 error body) -> owner
// marker oracle -> normalised-body similarity -> status/length
// alone is only ever needs-review (Tentative). Expected-access
// is declared per arm (owner/admin allow, peers/anon deny by
// default); observed-allow against expected-deny is the only
// bypass shape. Public/generic templates (anon + nonexistent
// controls return the baseline body) can never mint bypassed.
//
// Journal: append-only JSONL, intent before send, verdict
// after. Resume reuses verdict cells, re-sends read cells with
// intent-but-no-verdict, and sends write cells with
// intent-but-no-verdict to manual-review — never auto-resent.
// A 429 hard-pauses the run: remaining cells stay queued in
// the journal for resume, counted, never hammered through.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core/intercept"
)

// SwapArm is one session arm. Expected is "allow" or "deny"
// (the declared expected access for this arm on owner objects).
// Send performs one request; it must return a redacted result.
type SwapArm struct {
	Name     string
	Expected string
	Send     func(method, rawURL string, body []byte) *ArmResult
	// SendWithCell, when set, receives the cell so the
	// driver can stamp pair-id capture context (improvement
	// 5). Engine prefers it over Send.
	SendWithCell func(cell SwapCell, method, rawURL string, body []byte) *ArmResult
	// Fingerprint identifies WHICH session material this arm
	// carries (hash only). It is part of the journal key: a
	// re-captured different B in the same run dir must not
	// resume old verdicts (audit case 27).
	Fingerprint string
}

// SwapTemplate is one captured request template.
type SwapTemplate struct {
	ID             string
	Method         string
	URL            string
	Body           []byte
	OwnerArm       string
	ObjectID       string            // object id in URL/body, "" when none identified
	OtherObjectIDs []string          // other accounts' known object ids
	ObjectOwners   map[string]string // object id -> owning arm name (cross cells on own object expect allow)
	Markers        []string          // owner-object markers (id, seeded string)
	SeededMarkers  []string          // subset planted by owner (signal-1)
	Public         bool              // declared public: expected allow for all
	// Variants enables export/download/print/share + API
	// version cells (improvement 7), read-only, peer/anon.
	Variants bool
	// CloneObjectID: declared own disposable clone; write
	// cells on it may confirm, other write cells stay
	// candidate (improvement 6).
	CloneObjectID string
}

// SwapCell is one planned/executed matrix cell.
type SwapCell struct {
	Key         string  `json:"key"`
	Stage       int     `json:"stage"`
	TemplateID  string  `json:"template_id"`
	Arm         string  `json:"arm"`
	Method      string  `json:"method"`
	URL         string  `json:"url"`
	ObjectID    string  `json:"object_id,omitempty"`
	ObjectClass string  `json:"object_class"` // original|other
	Expected    string  `json:"expected"`
	Verdict     string  `json:"verdict"`              // bypassed|enforced|needs-review|allowed-expected|skipped|error|manual-review|queued
	Confidence  string  `json:"confidence,omitempty"` // Certain|Firm|Tentative
	Reason      string  `json:"reason,omitempty"`
	Status      int     `json:"status,omitempty"`
	Similarity  float64 `json:"similarity,omitempty"`
	Control     bool    `json:"control,omitempty"`
	// PairID joins this cell's exchanges in capture
	// substrate; diff screen shows what verdict saw.
	PairID string `json:"pair_id,omitempty"`
	Body   []byte `json:"-"`
}

// SwapSummary counts cells with dedup stated.
type SwapSummary struct {
	CellsPlanned     int            `json:"cells_planned"`
	CellsRun         int            `json:"cells_run"` // verdict reached (incl. resumed/seeded/skipped)
	CellsSent        int            `json:"cells_sent"`
	CellsResumed     int            `json:"cells_resumed"`
	CellsSkipped     int            `json:"cells_skipped"`
	CellsQueued      int            `json:"cells_queued"` // 429 pause / cap
	Paused429        bool           `json:"paused_429,omitempty"`
	VerdictCounts    map[string]int `json:"verdict_counts"`
	DistinctFindings int            `json:"distinct_findings"` // distinct (template, arm, method, object class) bypassed
	Arms             []string       `json:"arms"`
	SentinelState    string         `json:"sentinel_state,omitempty"`
	SentinelNote     string         `json:"sentinel_note,omitempty"`
}

// SwapEngine runs the staged matrix.
type SwapEngine struct {
	Arms        []SwapArm
	Templates   []SwapTemplate
	Approved    bool // write-method cells
	JournalPath string
	RatePerSec  float64 // 0 = no extra spacing beyond sender's limiter
	MaxCells    int     // 0 = unlimited; excess cells queued for resume
	// Seed supplies already-sent stage-1 results (Driver legacy
	// arms) keyed by cell key, so nothing is sent twice.
	Seed map[string]*ArmResult
	// Priority is AI-advisory ordering WITHIN a stage only;
	// it can reorder, never drop or add cells.
	Priority func(SwapCell) int
	Now      func() time.Time
	Sleep    func(time.Duration)
	// IdentityProbe brackets the run (improvement 1):
	// called with "start"/"end", returns arm -> /me
	// fingerprint hash plus guest under key "no-session".
	// OwnerArm names the owner for same-principal judging.
	IdentityProbe func(phase string) map[string]string
	OwnerArm      string
}

var swapMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

func isWriteMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func cellKey(tmplID, arm, method, objectClass, objectID string) string {
	return tmplID + "|" + arm + "|" + strings.ToUpper(method) + "|" + objectClass + "|" + objectID
}

// journalKey scopes a cell key to the arm's session
// fingerprint for journal/resume only (cell identity in
// reports stays fingerprint-free).
func journalKey(c SwapCell, arms map[string]SwapArm) string {
	if a, ok := arms[c.Arm]; ok && a.Fingerprint != "" {
		return c.Key + "|fp:" + a.Fingerprint
	}
	return c.Key
}

// replaceObjectID swaps the object id in the URL path/query.
// Returns "" when the id is not present verbatim.
func replaceObjectID(rawURL, oldID, newID string) string {
	if oldID == "" || newID == "" || oldID == newID {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if strings.Contains(u.Path, "/"+oldID) {
		u.Path = strings.Replace(u.Path, "/"+oldID, "/"+newID, 1)
		return u.String()
	}
	q := u.Query()
	for k, vs := range q {
		for i, v := range vs {
			if v == oldID {
				vs[i] = newID
				q[k] = vs
				u.RawQuery = q.Encode()
				return u.String()
			}
		}
	}
	return ""
}

// PlanCells builds the full deterministic staged plan.
func (e *SwapEngine) PlanCells() []SwapCell {
	var cells []SwapCell
	seen := map[string]bool{}
	add := func(c SwapCell) {
		if seen[c.Key] {
			return
		}
		seen[c.Key] = true
		c.PairID = "pair-" + hashShort(c.TemplateID+"|"+c.Arm+"|"+c.Method+"|"+c.ObjectClass+"|"+c.ObjectID)
		cells = append(cells, c)
	}
	for _, tmpl := range e.Templates {
		method := strings.ToUpper(tmpl.Method)
		if method == "" {
			method = "GET"
		}
		for _, arm := range e.Arms {
			exp := arm.Expected
			if tmpl.Public {
				exp = "allow"
			}
			if exp == "" {
				exp = "deny"
			}
			// Stage 1: session swap, original object/method.
			add(SwapCell{
				Key:   cellKey(tmpl.ID, arm.Name, method, "original", tmpl.ObjectID),
				Stage: 1, TemplateID: tmpl.ID, Arm: arm.Name, Method: method,
				URL: tmpl.URL, ObjectID: tmpl.ObjectID, ObjectClass: "original",
				Expected: exp, Control: arm.Name == tmpl.OwnerArm,
			})
			// Stage 3a: cross — non-owner arms x other objects.
			if arm.Name != tmpl.OwnerArm {
				for _, oid := range tmpl.OtherObjectIDs {
					if tmpl.ObjectOwners[oid] == "" {
						continue // owner label mandatory (improvement 4)
					}
					u := replaceObjectID(tmpl.URL, tmpl.ObjectID, oid)
					var cellBody []byte
					if u == "" {
						// JSON/GraphQL body-object lane: swap
						// the id inside the body exactly once.
						cellBody = replaceBodyObjectID(tmpl.Body, tmpl.ObjectID, oid)
						if cellBody == nil {
							continue
						}
						u = tmpl.URL
					}
					crossExp := exp
					if tmpl.ObjectOwners[oid] == arm.Name {
						crossExp = "allow" // arm's own object: control, not a bypass shape
					}
					add(SwapCell{
						Key:   cellKey(tmpl.ID, arm.Name, method, "other", oid),
						Stage: 3, TemplateID: tmpl.ID, Arm: arm.Name, Method: method,
						URL: u, ObjectID: oid, ObjectClass: "other", Expected: crossExp,
						Body: cellBody,
					})
				}
			}
			// Variant expansion (improvement 7): same own
			// object, alternate code paths, read-only.
			if tmpl.Variants && arm.Name != tmpl.OwnerArm && exp == "deny" {
				for _, v := range VariantURLs(tmpl.URL) {
					add(SwapCell{
						Key:   cellKey(tmpl.ID, arm.Name, "GET", "variant:"+v.Name, tmpl.ObjectID),
						Stage: 3, TemplateID: tmpl.ID, Arm: arm.Name, Method: "GET",
						URL: v.URL, ObjectID: tmpl.ObjectID, ObjectClass: "variant:" + v.Name, Expected: exp,
					})
				}
			}
			// Stage 3b: method variants, original object.
			for _, m := range swapMethods {
				if m == method {
					continue
				}
				add(SwapCell{
					Key:   cellKey(tmpl.ID, arm.Name, m, "original", tmpl.ObjectID),
					Stage: 3, TemplateID: tmpl.ID, Arm: arm.Name, Method: m,
					URL: tmpl.URL, ObjectID: tmpl.ObjectID, ObjectClass: "original",
					Expected: exp,
				})
			}
		}
		// Stage 2: object swap under owner + negative control.
		for _, oid := range tmpl.OtherObjectIDs {
			if tmpl.ObjectOwners[oid] == "" {
				continue // owner label mandatory
			}
			u := replaceObjectID(tmpl.URL, tmpl.ObjectID, oid)
			var cellBody []byte
			if u == "" {
				cellBody = replaceBodyObjectID(tmpl.Body, tmpl.ObjectID, oid)
				if cellBody == nil {
					continue
				}
				u = tmpl.URL
			}
			add(SwapCell{
				Key:   cellKey(tmpl.ID, tmpl.OwnerArm, method, "other", oid),
				Stage: 2, TemplateID: tmpl.ID, Arm: tmpl.OwnerArm, Method: method,
				URL: u, ObjectID: oid, ObjectClass: "other", Expected: "deny",
				Body: cellBody,
			})
		}
	}
	sort.SliceStable(cells, func(i, j int) bool {
		if cells[i].Stage != cells[j].Stage {
			return cells[i].Stage < cells[j].Stage
		}
		if e.Priority != nil {
			pi, pj := e.Priority(cells[i]), e.Priority(cells[j])
			if pi != pj {
				return pi < pj
			}
		}
		return cells[i].Key < cells[j].Key
	})
	return cells
}

var softErrorRe = regexp.MustCompile(`(?i)"(error|errors)"\s*:|tenant_mismatch|forbidden|not[ _-]?found|access denied|unauthori[sz]ed`)

// enforcementFingerprint: layered verdict layer 1.
func enforcementFingerprint(r *ArmResult) (bool, string) {
	if r == nil {
		return false, ""
	}
	if r.LoginRedirect {
		return true, "redirect to login"
	}
	switch r.Status {
	case 401, 403:
		return true, fmt.Sprintf("status %d", r.Status)
	case 404:
		return true, "status 404"
	}
	if IsEmptyBody(r.Body) && r.Status >= 200 && r.Status < 300 {
		return true, "empty body (soft enforcement)"
	}
	// Soft-200: 2xx carrying an error body.
	if r.Status >= 200 && r.Status < 300 && softErrorRe.MatchString(r.Body) {
		return true, "soft-200 error body"
	}
	return false, ""
}

// verdictForCell computes the layered verdict vs the owner
// baseline. publicTemplate disables bypass (controls proved
// the body is public/generic).
func verdictForCell(c SwapCell, baseline, r *ArmResult, markers []string, publicTemplate bool) (verdict, confidence, reason string, sim float64) {
	if r == nil {
		return "error", "", "no result", 0
	}
	if r.Error != "" {
		return "error", "", r.Error, 0
	}
	if baseline == nil || baseline.Error != "" {
		return "needs-review", "Tentative", "no owner baseline to compare", 0
	}
	sim = Similarity(baseline.Body, r.Body)
	if IsEmptyBody(baseline.Body) && IsEmptyBody(r.Body) {
		return "needs-review", "Tentative", "identical empty bodies prove nothing (UNCERTAIN)", sim
	}
	if denied, why := enforcementFingerprint(r); denied {
		if c.Expected == "allow" && !c.Control {
			return "needs-review", "Tentative", "expected allow but enforced: " + why, sim
		}
		return "enforced", "Firm", why, sim
	}
	// Marker oracle: owner markers present in this arm's body.
	// For other-object cells the marker is that object's id.
	markerHit := ""
	for _, mk := range markers {
		if mk != "" && strings.Contains(r.Body, mk) {
			markerHit = mk
			break
		}
	}
	if c.ObjectClass == "other" && c.ObjectID != "" && strings.Contains(r.Body, c.ObjectID) {
		markerHit = c.ObjectID
	}
	sameStatus := r.Status == baseline.Status
	allowed := sameStatus && (markerHit != "" || sim >= SimilarityThreshold)
	if !allowed {
		if sameStatus && r.BodyLength > 0 && baseline.BodyLength > 0 {
			// Status/length only: weak, never confirmed.
			return "needs-review", "Tentative", "same status, body differs — manual review", sim
		}
		return "enforced", "Firm", fmt.Sprintf("status %d vs baseline %d, body differs", r.Status, baseline.Status), sim
	}
	if c.Expected == "allow" {
		return "allowed-expected", "Firm", "arm is expected to access this object", sim
	}
	if publicTemplate {
		return "needs-review", "Tentative", "public/generic template (anon control returned baseline body) — not a bypass claim", sim
	}
	if markerHit != "" {
		return "bypassed", "Certain", "owner marker present under " + c.Arm + " session (expected deny)", sim
	}
	return "bypassed", "Firm", "normalised body matches owner baseline under " + c.Arm + " session (expected deny)", sim
}

type journalEntry struct {
	Key    string    `json:"key"`
	State  string    `json:"state"` // intent|verdict
	Cell   *SwapCell `json:"cell,omitempty"`
	Method string    `json:"method,omitempty"`
}

func (e *SwapEngine) loadJournal() (verdicts map[string]SwapCell, intents map[string]bool) {
	verdicts = map[string]SwapCell{}
	intents = map[string]bool{}
	if e.JournalPath == "" {
		return verdicts, intents
	}
	f, err := os.Open(e.JournalPath)
	if err != nil {
		return verdicts, intents
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		var je journalEntry
		if json.Unmarshal(sc.Bytes(), &je) != nil {
			continue
		}
		switch je.State {
		case "intent":
			intents[je.Key] = true
		case "verdict":
			if je.Cell != nil {
				verdicts[je.Key] = *je.Cell
			}
		}
	}
	return verdicts, intents
}

func (e *SwapEngine) journal(je journalEntry) {
	if e.JournalPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(e.JournalPath), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(e.JournalPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	data, _ := json.Marshal(je)
	f.Write(append(data, '\n'))
}

// Run executes the staged plan. It never stops at the first
// bypass; every planned cell gets a verdict, a skip reason,
// or a queued state (429/cap) for resume.
func (e *SwapEngine) Run() (*SwapSummary, []SwapCell, error) {
	plan := e.PlanCells()
	sum := &SwapSummary{CellsPlanned: len(plan), VerdictCounts: map[string]int{}}
	// Identity sentinel bracket (improvement 1).
	var sentinelStart map[string]string
	if e.IdentityProbe != nil {
		sentinelStart = e.IdentityProbe("start")
		owner := e.OwnerArm
		if owner == "" && len(e.Templates) > 0 {
			owner = e.Templates[0].OwnerArm
		}
		var peers []string
		for _, a := range e.Arms {
			if a.Name != owner && a.Name != "no-session" && a.Expected == "deny" {
				peers = append(peers, a.Name)
			}
		}
		sr := EvaluateSentinel(owner, peers, sentinelStart, sentinelStart["no-session"])
		sum.SentinelState, sum.SentinelNote = sr.State, sr.Note
		if sr.State == "invalid-same-principal" {
			// Nothing sent: every cell invalid, stated plainly.
			cells := make([]SwapCell, 0, len(plan))
			for _, c := range plan {
				c.Verdict = "invalid"
				c.Reason = sr.Note
				sum.VerdictCounts[c.Verdict]++
				sum.CellsRun++
				cells = append(cells, c)
			}
			return sum, cells, nil
		}
	}
	armByName := map[string]SwapArm{}
	for _, a := range e.Arms {
		armByName[a.Name] = a
		sum.Arms = append(sum.Arms, a.Name)
	}
	tmplByID := map[string]SwapTemplate{}
	for _, t := range e.Templates {
		tmplByID[t.ID] = t
	}
	journalVerdicts, journalIntents := e.loadJournal()
	sleep := e.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	var minInterval time.Duration
	if e.RatePerSec > 0 {
		minInterval = time.Duration(float64(time.Second) / e.RatePerSec)
	}
	nowFn := e.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var lastSend time.Time

	results := map[string]*ArmResult{} // cell key -> raw result (this run)
	resumedKeys := map[string]bool{}
	cells := make([]SwapCell, 0, len(plan))
	baselineFor := func(tmplID string) *ArmResult {
		t := tmplByID[tmplID]
		key := cellKey(tmplID, t.OwnerArm, strings.ToUpper(t.Method), "original", t.ObjectID)
		return results[key]
	}
	// Public/generic detection needs the stage1 anon control;
	// computed lazily per template once
	// those cells have run (stage order guarantees they precede
	// stage-3 cross/method cells; stage-1 peer cells are
	// re-checked in the final pass below).
	publicTmpl := map[string]bool{}
	computePublic := func(tmplID string) bool {
		if v, ok := publicTmpl[tmplID]; ok {
			return v
		}
		t := tmplByID[tmplID]
		base := baselineFor(tmplID)
		if t.Public {
			publicTmpl[tmplID] = true
			return true
		}
		if base == nil {
			return false // baseline not run yet; do not cache
		}
		anon := results[cellKey(tmplID, "no-session", strings.ToUpper(t.Method), "original", t.ObjectID)]
		if anon == nil {
			return false // control not run yet; do not cache
		}
		anonSame := anon != nil && anon.Error == "" && anon.Status == base.Status &&
			Similarity(base.Body, anon.Body) >= SimilarityThreshold && !IsEmptyBody(anon.Body)
		publicTmpl[tmplID] = anonSame
		return anonSame
	}

	paused := false
	for _, c := range plan {
		if prev, ok := journalVerdicts[journalKey(c, armByName)]; ok {
			resumedKeys[c.Key] = true
			cells = append(cells, prev)
			sum.CellsResumed++
			continue
		}
		if paused || (e.MaxCells > 0 && sum.CellsSent >= e.MaxCells) {
			c.Verdict = "queued"
			c.Reason = "queued for resume (429 pause or cell cap)"
			cells = append(cells, c)
			sum.CellsQueued++
			continue
		}
		if isWriteMethod(c.Method) && !e.Approved {
			c.Verdict = "skipped"
			c.Reason = "write method needs --approve (planned, nothing sent)"
			e.journal(journalEntry{Key: journalKey(c, armByName), State: "verdict", Cell: &c})
			cells = append(cells, c)
			sum.CellsSkipped++
			continue
		}
		if journalIntents[journalKey(c, armByName)] && isWriteMethod(c.Method) {
			c.Verdict = "manual-review"
			c.Confidence = "Tentative"
			c.Reason = "write cell was sent before an interruption with no verdict recorded — never auto-resent; verify object state as owner"
			e.journal(journalEntry{Key: journalKey(c, armByName), State: "verdict", Cell: &c})
			cells = append(cells, c)
			continue
		}
		arm, ok := armByName[c.Arm]
		if !ok || (arm.Send == nil && arm.SendWithCell == nil) {
			c.Verdict = "skipped"
			c.Reason = "no session captured for arm " + c.Arm
			cells = append(cells, c)
			sum.CellsSkipped++
			continue
		}
		var res *ArmResult
		if seeded, ok := e.Seed[c.Key]; ok && seeded != nil {
			res = seeded
		} else {
			if minInterval > 0 && !lastSend.IsZero() {
				if wait := minInterval - nowFn().Sub(lastSend); wait > 0 {
					sleep(wait)
				}
			}
			e.journal(journalEntry{Key: journalKey(c, armByName), State: "intent", Method: c.Method})
			body := tmplByID[c.TemplateID].Body
			if c.Body != nil {
				body = c.Body
			}
			if arm.SendWithCell != nil {
				res = arm.SendWithCell(c, c.Method, c.URL, body)
			} else {
				res = arm.Send(c.Method, c.URL, body)
			}
			lastSend = nowFn()
			sum.CellsSent++
		}
		results[c.Key] = res
		if res != nil && res.Status == 429 {
			// Hard pause: this cell + everything after stays
			// queued for resume. Never hammer through a 429.
			paused = true
			sum.Paused429 = true
			c.Verdict = "queued"
			c.Status = 429
			c.Reason = "429 rate-limited — hard pause, resume later (Retry-After honoured by waiting, not by identity rotation)"
			cells = append(cells, c)
			sum.CellsQueued++
			continue
		}
		t := tmplByID[c.TemplateID]
		base := baselineFor(c.TemplateID)
		if c.Control && c.Arm == t.OwnerArm && c.ObjectClass == "original" {
			// Self-control: baseline itself.
			if res.Error != "" {
				c.Verdict = "error"
				c.Reason = res.Error
			} else {
				c.Verdict = "allowed-expected"
				c.Confidence = "Firm"
				c.Reason = "owner self-control baseline"
			}
			c.Status = res.Status
		} else {
			v, conf, reason, sim := verdictForCell(c, base, res, t.Markers, computePublic(c.TemplateID))
			c.Verdict, c.Confidence, c.Reason, c.Similarity = v, conf, reason, sim
			c.Status = res.Status
		}
		e.journal(journalEntry{Key: journalKey(c, armByName), State: "verdict", Cell: &c})
		cells = append(cells, c)
	}

	// Final pass: stage-1 peer cells were verdicted before the
	// anon control was known if arm order put peers first.
	// Re-check bypassed cells on public templates.
	for i := range cells {
		c := &cells[i]
		if c.Verdict == "bypassed" && computePublic(c.TemplateID) {
			c.Verdict = "needs-review"
			c.Confidence = "Tentative"
			c.Reason = "public/generic template (anon control returned baseline body) — not a bypass claim"
		}
	}

	// Stage 4 confirm: re-send read-method bypassed cells fresh.
	for i := range cells {
		c := &cells[i]
		if c.Verdict != "bypassed" || isWriteMethod(c.Method) || paused || resumedKeys[c.Key] {
			continue
		}
		arm := armByName[c.Arm]
		if arm.Send == nil && arm.SendWithCell == nil {
			continue
		}
		confirmBody := tmplByID[c.TemplateID].Body
		if c.Body != nil {
			confirmBody = c.Body
		}
		var res *ArmResult
		if arm.SendWithCell != nil {
			res = arm.SendWithCell(*c, c.Method, c.URL, confirmBody)
		} else {
			res = arm.Send(c.Method, c.URL, confirmBody)
		}
		sum.CellsSent++
		if res == nil || res.Error != "" || res.Status == 429 {
			c.Verdict = "needs-review"
			c.Confidence = "Tentative"
			c.Reason += "; confirm re-send did not repeat (error/429)"
			continue
		}
		v, _, _, _ := verdictForCell(*c, baselineFor(c.TemplateID), res, tmplByID[c.TemplateID].Markers, computePublic(c.TemplateID))
		if v != "bypassed" {
			c.Verdict = "needs-review"
			c.Confidence = "Tentative"
			c.Reason += "; confirm re-send verdict " + v
		} else {
			c.Reason += "; confirmed on fresh re-send"
		}
	}

	// Write cells never confirm on response alone
	// (improvement 6): only a declared own clone may keep a
	// bypassed write verdict, and even then the confirm
	// lane's owner re-read is the proof.
	for i := range cells {
		c := &cells[i]
		if c.Verdict == "bypassed" && isWriteMethod(c.Method) {
			t := tmplByID[c.TemplateID]
			if t.CloneObjectID == "" || t.CloneObjectID != c.ObjectID {
				c.Verdict = "needs-review"
				c.Confidence = "Tentative"
				c.Reason += "; write CANDIDATE only - confirm on own disposable clone with owner re-read + revert (ConfirmWriteBOLA)"
			}
		}
	}
	// Sentinel end bracket: died arms lose their verdicts.
	// NEXT32-human: one sentinel failure is re-verified once
	// before any downgrade — a transient identity-route
	// failure must not retroactively invalidate verdicts
	// confirmed while identity was verified. Only an arm
	// still dead/changed on re-verify is downgraded.
	if e.IdentityProbe != nil && sentinelStart != nil {
		end := e.IdentityProbe("end")
		diedArms := SentinelDiedArms(sentinelStart, end)
		if len(diedArms) > 0 {
			reverify := e.IdentityProbe("end")
			still := map[string]bool{}
			for _, died := range SentinelDiedArms(sentinelStart, reverify) {
				still[died] = true
			}
			var kept []string
			for _, died := range diedArms {
				if still[died] {
					kept = append(kept, died)
				} else if died != "no-session" {
					sum.SentinelNote += "; arm " + died + " identity sentinel failed once then re-verified live (same identity) - verdicts stand"
				}
			}
			diedArms = kept
		}
		for _, died := range diedArms {
			if died == "no-session" {
				continue
			}
			sum.SentinelNote += "; arm " + died + " identity died/changed mid-run and re-verify failed - its bypassed/enforced verdicts downgraded"
			for i := range cells {
				c := &cells[i]
				if c.Arm == died && (c.Verdict == "bypassed" || c.Verdict == "enforced") {
					c.Verdict = "needs-review"
					c.Confidence = "Tentative"
					c.Reason += "; identity sentinel died mid-run for " + died + " - trailing verdict invalid"
				}
			}
		}
	}
	distinct := map[string]bool{}
	for _, c := range cells {
		sum.VerdictCounts[c.Verdict]++
		if c.Verdict != "queued" {
			sum.CellsRun++
		}
		if c.Verdict == "bypassed" {
			distinct[c.TemplateID+"|"+c.Arm+"|"+c.Method+"|"+c.ObjectClass] = true
		}
	}
	sum.DistinctFindings = len(distinct)
	return sum, cells, nil
}

func hashShort(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])[:12]
}

// sessionFingerprint hashes a session file's material
// (hosts + cookie name=value hashes + auth hash) for the
// journal key. Hash only — safe to persist.
func sessionFingerprint(sf *intercept.SessionFile) string {
	if sf == nil {
		return "anon"
	}
	var parts []string
	for host, sh := range sf.Hosts {
		for name, value := range sh.Cookies {
			parts = append(parts, host+"|"+name+"="+hashShort(value))
		}
		if a := sh.Headers["Authorization"]; a != "" {
			parts = append(parts, host+"|Authorization="+hashShort(a))
		}
	}
	sort.Strings(parts)
	return hashShort(strings.Join(parts, ";"))
}

// runSwapMatrix wires the staged engine into Driver.Run.
// Templates are the replayed recorded requests (owner = A);
// arms are every captured session + no-session; stage-1 arm
// results from the legacy loop are seeded by cell key.
func (d *Driver) runSwapMatrix(runDir, runID string, replay []*intercept.RecordedRequest, records []*Record, pool []HarvestedObject) (*SwapSummary, []SwapCell) {
	if d.SessionA == nil || len(replay) == 0 {
		return nil, nil
	}
	type armDef struct {
		name, expected string
		sf             *intercept.SessionFile
	}
	ownerName := d.AccountA
	if ownerName == "" {
		ownerName = "test-a"
	}
	defs := []armDef{{ownerName, "allow", d.SessionA}}
	if d.SessionB != nil {
		name := d.AccountB
		if name == "" {
			name = "test-b"
		}
		defs = append(defs, armDef{name, "deny", d.SessionB})
	}
	if d.SessionC != nil {
		name := d.AccountC
		if name == "" {
			name = "test-c"
		}
		defs = append(defs, armDef{name, "deny", d.SessionC})
	}
	if d.SessionAdmin != nil {
		name := d.AdminAccount
		if name == "" {
			name = "test-admin"
		}
		defs = append(defs, armDef{name, "allow", d.SessionAdmin})
	}
	defs = append(defs, armDef{"no-session", "deny", nil})

	reqByID := map[string]*intercept.RecordedRequest{}
	var templates []SwapTemplate
	for _, req := range replay {
		reqByID[req.ID] = req
		ids := HarvestFromRequest(req)
		objectID := ""
		var markers []string
		for _, o := range ids {
			markers = append(markers, o.ID)
			if objectID == "" && replaceObjectID(req.URL, o.ID, o.ID+"x") != "" {
				objectID = o.ID
			}
		}
		owners := map[string]string{}
		var others []string
		seenOther := map[string]bool{}
		for _, o := range OwnerLabelled(pool) {
			if o.ID == objectID || seenOther[o.ID] {
				continue
			}
			if objectID != "" && replaceObjectID(req.URL, objectID, o.ID) != "" {
				seenOther[o.ID] = true
				others = append(others, o.ID)
				if o.OwnerAccount != "" {
					owners[o.ID] = o.OwnerAccount
				}
				if len(others) >= 4 {
					break
				}
			}
		}
		var body []byte
		if req.BodyRaw != "" && !strings.Contains(req.BodyRaw, "[REDACTED:") {
			body = []byte(req.BodyRaw)
		}
		var seeded []string
		if d.SessionA != nil {
			seeded = d.SessionA.Markers
			markers = append(markers, seeded...)
		}
		templates = append(templates, SwapTemplate{
			ID: req.ID, Method: req.Method, URL: req.URL, Body: body,
			OwnerArm: ownerName, ObjectID: objectID,
			OtherObjectIDs: others, ObjectOwners: owners, Markers: markers,
			SeededMarkers: seeded, Variants: true, CloneObjectID: d.CloneObjectID,
		})
	}

	// armSend builds one arm send: session material + CSRF
	// carry/refresh + pair-id capture stamp.
	armSend := func(def armDef, cell *SwapCell, method, rawURL string, body []byte) *ArmResult {
		host := ""
		if u, err := url.Parse(rawURL); err == nil {
			host = u.Host
		}
		params := SendParams{Method: method, URL: rawURL, Headers: map[string]string{}, Body: body}
		for _, t := range templates {
			if t.URL == rawURL {
				if req := reqByID[t.ID]; req != nil {
					if ct := req.Headers["Content-Type"]; ct != "" {
						params.Headers["Content-Type"] = ct
					}
				}
				break
			}
		}
		if def.sf != nil {
			cookies, authHeaders := SessionHeadersEx(def.sf, host)
			auth := authHeaders["Authorization"]
			if len(cookies) == 0 && auth == "" {
				return &ArmResult{Error: "arm unhealthy: session " + def.sf.Account + " holds no cookies/Authorization for host " + host + " (guest arm refused, nothing sent)"}
			}
			if len(cookies) > 0 {
				names := make([]string, 0, len(cookies))
				for n := range cookies {
					names = append(names, n)
				}
				sort.Strings(names)
				var parts []string
				for _, n := range names {
					parts = append(parts, n+"="+cookies[n])
				}
				params.Headers["Cookie"] = strings.Join(parts, "; ")
			}
			if auth != "" {
				params.Headers["Authorization"] = auth
			}
			for _, hn := range CSRFHeaderNames {
				if v := authHeaders[hn]; v != "" {
					params.Headers[hn] = v
				}
			}
			// Refreshed token wins over captured token.
			for hn, v := range d.refreshedCSRF(def.name) {
				params.Headers[hn] = v
			}
		}
		d.sleepThink()
		if cell != nil {
			role := "swapped-b"
			if def.name == ownerName {
				role = "baseline-a"
			} else if def.name == "no-session" {
				role = "control-anon"
			}
			return d.sendArmPair(params, cell.PairID, role, def.name, cell.ObjectID)
		}
		return d.sendArm(params)
	}
	arms := make([]SwapArm, 0, len(defs))
	for _, def := range defs {
		def := def
		arms = append(arms, SwapArm{
			Name: def.name, Expected: def.expected, Fingerprint: sessionFingerprint(def.sf),
			Send: func(method, rawURL string, body []byte) *ArmResult {
				return armSend(def, nil, method, rawURL, body)
			},
			SendWithCell: func(cell SwapCell, method, rawURL string, body []byte) *ArmResult {
				return armSend(def, &cell, method, rawURL, body)
			},
		})
	}

	// Seed stage-1 cells from the legacy loop results.
	seed := map[string]*ArmResult{}
	tmplByID := map[string]SwapTemplate{}
	for _, t := range templates {
		tmplByID[t.ID] = t
	}
	for _, rec := range records {
		if rec.Kind != "swap" {
			continue
		}
		t, ok := tmplByID[rec.RequestID]
		if !ok {
			continue
		}
		method := strings.ToUpper(t.Method)
		if rec.Baseline != nil {
			seed[cellKey(t.ID, ownerName, method, "original", t.ObjectID)] = rec.Baseline
		}
		if rec.AccountB != nil && d.SessionB != nil {
			name := d.AccountB
			if name == "" {
				name = "test-b"
			}
			seed[cellKey(t.ID, name, method, "original", t.ObjectID)] = rec.AccountB
		}
		if rec.AccountC != nil && d.SessionC != nil {
			name := d.AccountC
			if name == "" {
				name = "test-c"
			}
			seed[cellKey(t.ID, name, method, "original", t.ObjectID)] = rec.AccountC
		}
		if rec.NoSession != nil {
			seed[cellKey(t.ID, "no-session", method, "original", t.ObjectID)] = rec.NoSession
		}
		if rec.Admin != nil && d.SessionAdmin != nil {
			name := d.AdminAccount
			if name == "" {
				name = "test-admin"
			}
			seed[cellKey(t.ID, name, method, "original", t.ObjectID)] = rec.Admin
		}
	}

	maxCells := d.SwapMaxCells
	if maxCells <= 0 {
		maxCells = 2000
	}
	eng := &SwapEngine{
		Arms: arms, Templates: templates, Approved: d.Approved,
		JournalPath: filepath.Join(runDir, "replay", "authz-cells-"+runID+".jsonl"),
		MaxCells:    maxCells, Seed: seed, OwnerArm: ownerName,
		IdentityProbe: func(phase string) map[string]string {
			fps := map[string]string{}
			if len(replay) == 0 {
				return fps
			}
			base := ""
			if u, err := url.Parse(replay[0].URL); err == nil {
				base = u.Scheme + "://" + u.Host
			}
			if base == "" {
				return fps
			}
			for _, def := range defs {
				if phase == "start" && def.sf != nil && def.sf.IdentityHash != "" {
					fps[def.name] = def.sf.IdentityHash
					continue
				}
				for _, route := range IdentityRoutes {
					res := armSend(def, nil, "GET", base+route, nil)
					if res != nil && res.Error == "" && res.Status == 200 {
						if fp := IdentityFingerprint(res.Body); fp != "" {
							fps[def.name] = fp
							break
						}
					}
				}
			}
			return fps
		},
	}
	sum, cells, err := eng.Run()
	if err != nil {
		return nil, nil
	}
	return sum, cells
}
