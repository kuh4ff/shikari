package flow

// lifecycle.go — object lifecycle tests (DESIGN §5.3,
// PQ-11).
//
// Create as A → read/update/delete as B (reuses R2's swap
// idea: the B session) → read after delete (resurrection)
// → read after share-revoke → read after expiry (where the
// app exposes an expiry). Each transition is a recorded
// step pair with both responses.
//
// Expiry (PQ-11, ADOPTED): operator-declared in the
// --flows file (field name + value on the declared flow)
// OR derived from an expires_at/expiry-named field in a
// prior step's request/response; if neither exists, the
// transition is recorded as "unmeasured: no expiry
// exposed" and never tested by guessing.

import (
	"strings"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// LifecycleSpec names the steps of one object's lifecycle
// inside a flow, as derived from the flow's steps.
type LifecycleSpec struct {
	Create      *intercept.RecordedRequest
	Read        *intercept.RecordedRequest
	Update      *intercept.RecordedRequest
	Delete      *intercept.RecordedRequest
	ShareRevoke *intercept.RecordedRequest // path contains revoke|unshare
	ObjectID    string
	// Expiry is the operator-declared or derived expiry
	// (PQ-11); empty means unmeasured.
	ExpiryField string
	ExpiryValue string
	Notes       []string
}

// DeriveLifecycle finds the lifecycle steps in a flow:
// create = first state-changing POST whose path carries an
// id-like value in a LATER step (the object it creates);
// read = first GET with an id-like path segment; delete =
// DELETE or a path containing "delete"; share-revoke = a
// step whose path contains "revoke" or "unshare". The
// object ID is the id-like value the read step carries.
func DeriveLifecycle(flow Flow, byID map[string]*intercept.RecordedRequest) LifecycleSpec {
	var spec LifecycleSpec
	for _, st := range flow.Steps {
		req := byID[st.RequestID]
		if req == nil {
			continue
		}
		path := strings.ToLower(req.Path)
		if spec.Read == nil && req.Method == "GET" && hasIDPathSegment(req) {
			spec.Read = req
			spec.ObjectID = idPathValue(req)
			continue
		}
		if spec.Delete == nil && (req.Method == "DELETE" || strings.Contains(path, "delete")) {
			spec.Delete = req
			continue
		}
		if spec.ShareRevoke == nil && (strings.Contains(path, "revoke") || strings.Contains(path, "unshare")) {
			spec.ShareRevoke = req
			continue
		}
		if spec.Create == nil && req.Method == "POST" && st.StateChanging && !isAuthStep(path) {
			spec.Create = req
			continue
		}
		if spec.Update == nil && (req.Method == "PUT" || req.Method == "PATCH") {
			spec.Update = req
		}
	}
	// Expiry derivation (PQ-11): an expires_at/expiry-named
	// field in any prior step's request.
	for _, st := range flow.Steps {
		req := byID[st.RequestID]
		if req == nil {
			continue
		}
		for _, nv := range requestValues(req) {
			lower := strings.ToLower(nv.name)
			if strings.Contains(lower, "expires_at") || strings.Contains(lower, "expiry") {
				spec.ExpiryField = nv.name
				spec.ExpiryValue = nv.value
				break
			}
		}
		if spec.ExpiryField != "" {
			break
		}
	}
	if spec.Create == nil {
		spec.Notes = append(spec.Notes, "no create step found in flow")
	}
	if spec.Read == nil {
		spec.Notes = append(spec.Notes, "no read step found in flow")
	}
	return spec
}

// isAuthStep reports whether a path is an auth step
// (login/token/OTP) — never an object-create step.
func isAuthStep(path string) bool {
	for _, sub := range []string{"login", "auth", "token", "otp", "verify", "session", "refresh"} {
		if strings.Contains(path, sub) {
			return true
		}
	}
	return false
}

func hasIDPathSegment(req *intercept.RecordedRequest) bool {
	for _, seg := range pathSegments(req.Path) {
		if looksIDValue(seg) {
			return true
		}
	}
	return false
}

func idPathValue(req *intercept.RecordedRequest) string {
	for _, seg := range pathSegments(req.Path) {
		if looksIDValue(seg) {
			return seg
		}
	}
	return ""
}

// LifecycleVerdict judges a read after a lifecycle
// transition (delete / share-revoke) against the baseline
// read: the object still returned with the same status,
// similarity >= 0.95, and the object ID present is
// "resurrection" (after delete) / "revoke-bypassed" (after
// revoke); a 404/401/403 or a differing body is "enforced";
// anything else is "needs-review". kind selects the
// candidate word: "delete" -> resurrection,
// "revoke" -> revoke-bypassed.
func LifecycleVerdict(baselineRead, afterRead *authz.ArmResult, objectID, kind string) string {
	if baselineRead == nil || afterRead == nil {
		return "inconclusive"
	}
	if baselineRead.Error != "" || afterRead.Error != "" {
		return "inconclusive"
	}
	if baselineRead.Stale || afterRead.LoginRedirect {
		return "stale-session"
	}
	if afterRead.Status == 404 || afterRead.Status == 401 || afterRead.Status == 403 {
		return "enforced"
	}
	if afterRead.Status != baselineRead.Status {
		return "enforced"
	}
	if authz.IsEmptyBody(afterRead.Body) {
		return "enforced"
	}
	sim := authz.Similarity(baselineRead.Body, afterRead.Body)
	present := objectID == "" || bodyContainsValue(afterRead.Body, objectID)
	if sim >= authz.SimilarityThreshold && present {
		if kind == "revoke" {
			return "revoke-bypassed"
		}
		return "resurrection"
	}
	if !present {
		// Same status, non-empty body, but the object is
		// gone: ambiguous (a different object, a listing,
		// a partial delete) — needs-review, never enforced
		// and never a resurrection claim. The similarity
		// gate must not decide this case: a changed ID
		// alone drops token-set similarity below threshold
		// even when the read itself succeeded.
		return "needs-review"
	}
	return "enforced"
}

// runLifecycleTests runs the lifecycle transitions for one
// flow: create as A, read as B, delete as A, read-after-
// delete as B (resurrection); read-after-share-revoke as B
// when a revoke step exists; read-after-expiry is recorded
// unmeasured unless an expiry is declared or derived
// (PQ-11 — never guessed).
func (r *runner) runLifecycleTests(flow Flow) {
	if r.sessionA == nil {
		return
	}
	spec := DeriveLifecycle(flow, r.byID)
	if spec.Create == nil || spec.Read == nil {
		return
	}
	// Approve gate: the whole lifecycle replays
	// state-changing steps (create/delete); without
	// --approve it is refused with zero requests sent.
	if !r.e.Approved {
		r.refuse(flow.FlowID, "lifecycle", spec.Read.ID, 0)
		return
	}
	if !r.budgetLeft() {
		r.skipped++
		return
	}
	sessionA := r.sessionA
	sessionB := r.sessionB
	if sessionB == nil {
		// No B session: the read-after-delete still runs
		// in A's session (the resurrection question is
		// about the object, not the account), and the
		// record says B was unavailable.
		sessionB = sessionA
	}
	fr := r.fr
	// Create as A.
	createRes, _ := r.sendStep(spec.Create, &sessionA, "lifecycle-create")
	if createRes == nil || createRes.Error != "" {
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "lifecycle", StepRequestID: spec.Read.ID,
			Verdict: "inconclusive",
			Notes:   []string{"lifecycle create step failed to send"},
		})
		r.testsRun++
		return
	}
	r.sender.SleepThink()
	// Baseline read as B (the object exists, B's view).
	baselineRead, _ := r.sendStep(spec.Read, &sessionB, "lifecycle-read")
	r.sender.SleepThink()
	// Delete as A.
	if spec.Delete != nil {
		_, _ = r.sendStep(spec.Delete, &sessionA, "lifecycle-delete")
		r.sender.SleepThink()
		// Read after delete as B.
		afterRead, _ := r.sendStep(spec.Read, &sessionB, "lifecycle-read-after-delete")
		verdict := LifecycleVerdict(baselineRead, afterRead, spec.ObjectID, "delete")
		notes := []string{}
		if sessionB == sessionA {
			notes = append(notes, "no account-B session — read-after-delete ran in A's session")
		}
		if fr != nil && fr.macroNote != "" {
			notes = append(notes, fr.macroNote)
		}
		sim := 0.0
		if baselineRead != nil && afterRead != nil {
			_, sim = authz.CompareBodies(baselineRead.Body, afterRead.Body)
		}
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "lifecycle", StepRequestID: spec.Read.ID,
			Baseline: baselineRead, Mutant: afterRead, Similarity: sim,
			Verdict: verdict, Notes: notes,
		})
		r.testsRun++
	}
	// Read after share-revoke as B.
	if spec.ShareRevoke != nil {
		if !r.budgetLeft() {
			r.skipped++
			return
		}
		r.sender.SleepThink()
		_, _ = r.sendStep(spec.ShareRevoke, &sessionA, "lifecycle-revoke")
		r.sender.SleepThink()
		afterRevoke, _ := r.sendStep(spec.Read, &sessionB, "lifecycle-read-after-revoke")
		verdict := LifecycleVerdict(baselineRead, afterRevoke, spec.ObjectID, "revoke")
		sim := 0.0
		if baselineRead != nil && afterRevoke != nil {
			_, sim = authz.CompareBodies(baselineRead.Body, afterRevoke.Body)
		}
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "lifecycle", StepRequestID: spec.Read.ID,
			Baseline: baselineRead, Mutant: afterRevoke, Similarity: sim,
			Verdict: verdict,
			Notes:   []string{"transition: read-after-share-revoke"},
		})
		r.testsRun++
	}
	// Read after expiry: unmeasured unless an expiry is
	// declared (flows file) or derived (PQ-11).
	if spec.ExpiryField == "" {
		r.records = append(r.records, &TestRecord{
			FlowID: flow.FlowID, Kind: "lifecycle", StepRequestID: spec.Read.ID,
			Verdict: "inconclusive",
			Notes:   []string{"unmeasured: no expiry exposed — read-after-expiry never tested by guessing"},
		})
		// Unmeasured rows are recorded, not run: they do
		// not consume the deviation-test budget.
	}
}
