package flow

// lifecycle_test.go — object lifecycle tests (T5, PQ-11).

import (
	"testing"
	"time"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// lifecycleRequests returns: login -> create -> read ->
// delete -> read (5 steps).
func lifecycleRequests(srvURL string, base time.Time) []*intercept.RecordedRequest {
	return []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "POST", srvURL, "/api/login", map[string]any{"username": "alice"}, true, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "POST", srvURL, "/api/objects", map[string]any{"name": "doc"}, true, true),
		recReq("req-test-3", base.Add(2*time.Minute), "test:A", "GET", srvURL, "/api/objects/42", nil, false, true),
		recReq("req-test-4", base.Add(3*time.Minute), "test:A", "DELETE", srvURL, "/api/objects/42", nil, true, true),
		recReq("req-test-5", base.Add(4*time.Minute), "test:A", "GET", srvURL, "/api/objects/42", nil, false, true),
	}
}

// --- T5: read-after-delete ---

func TestLifecycleResurrectionVsEnforced(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		deleteReal bool
		want       string
	}{
		{"delete-is-noop", false, "resurrection"},
		{"delete-is-real", true, "enforced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFlowFixture(t, false, tc.deleteReal, "accept")
			dir := writeRunDir(t, lifecycleRequests(fx.url(), base))
			markMacro(t, dir, "req-test-1")
			sum, err := runEngine(t, dir, true)
			if err != nil {
				t.Fatalf("Engine.Run: %v", err)
			}
			life := recordsOfKind(readReplay(t, dir, sum.RunID), "lifecycle")
			if len(life) == 0 {
				t.Fatalf("no lifecycle records")
			}
			// The read-after-delete record is the one whose
			// notes do NOT mention revoke/unmeasured.
			var rad *TestRecord
			for _, rec := range life {
				notes := ""
				for _, n := range rec.Notes {
					notes += n
				}
				if rec.Verdict != "inconclusive" {
					rad = rec
					break
				}
			}
			if rad == nil {
				t.Fatalf("no read-after-delete lifecycle record in %v", verdicts(life))
			}
			if rad.Verdict != tc.want {
				t.Errorf("read-after-delete verdict = %q, want %q", rad.Verdict, tc.want)
			}
		})
	}
}

func TestLifecycleVerdictUnit(t *testing.T) {
	read := &authz.ArmResult{Arm: "read", Status: 200, Body: `{"id":"42","owner":"A","data":"secret-data-42","ts":"2026-12-01T10:00:00Z","csrf":"x"}`}
	after := &authz.ArmResult{Arm: "read", Status: 200, Body: `{"id":"42","owner":"A","data":"secret-data-42","ts":"2026-12-01T10:01:00Z","csrf":"y"}`}
	if got := LifecycleVerdict(read, after, "42", "delete"); got != "resurrection" {
		t.Errorf("LifecycleVerdict same+object = %q, want resurrection", got)
	}
	if got := LifecycleVerdict(read, after, "42", "revoke"); got != "revoke-bypassed" {
		t.Errorf("LifecycleVerdict revoke same+object = %q, want revoke-bypassed", got)
	}
	gone := &authz.ArmResult{Arm: "read", Status: 404, Body: `{"error":"no such object"}`}
	if got := LifecycleVerdict(read, gone, "42", "delete"); got != "enforced" {
		t.Errorf("LifecycleVerdict 404 = %q, want enforced", got)
	}
	if got := LifecycleVerdict(read, after, "42", "delete"); got != "resurrection" {
		t.Errorf("LifecycleVerdict (repeat) = %q, want resurrection", got)
	}
	// Same status + similar body but the object ID absent:
	// needs-review, never resurrection.
	other := &authz.ArmResult{Arm: "read", Status: 200, Body: `{"id":"99","owner":"A","data":"secret-data-42","ts":"2026-12-01T10:01:00Z","csrf":"y"}`}
	if got := LifecycleVerdict(read, other, "42", "delete"); got != "needs-review" {
		t.Errorf("LifecycleVerdict same-status-no-object = %q, want needs-review", got)
	}
	if got := LifecycleVerdict(nil, after, "42", "delete"); got != "inconclusive" {
		t.Errorf("LifecycleVerdict nil baseline = %q, want inconclusive", got)
	}
}

// --- PQ-11: expiry ---

func TestLifecycleExpiryUnmeasuredWithoutExpiry(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	flows := LearnFlows(lifecycleRequests(fx.url(), base), nil)
	spec := DeriveLifecycle(flows[0], ByID(lifecycleRequests(fx.url(), base)))
	if spec.ExpiryField != "" {
		t.Errorf("ExpiryField = %q, want empty (no expiry exposed)", spec.ExpiryField)
	}
}

func TestLifecycleExpiryDerivedFromExpiresAt(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := lifecycleRequests(fx.url(), base)
	// The create step carries an expires_at field.
	reqs[1].Body.JSON["expires_at"] = "2026-12-02T10:00:00Z"
	reqs[1].BodyRaw = `{"name":"doc","expires_at":"2026-12-02T10:00:00Z"}`
	flows := LearnFlows(reqs, nil)
	spec := DeriveLifecycle(flows[0], ByID(reqs))
	if spec.ExpiryField == "" {
		t.Errorf("ExpiryField empty, want an expires_at-derived field")
	}
	if spec.ExpiryValue != "2026-12-02T10:00:00Z" {
		t.Errorf("ExpiryValue = %q, want the expires_at value", spec.ExpiryValue)
	}
}

func TestDeriveLifecycleFindsSteps(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := lifecycleRequests(fx.url(), base)
	flows := LearnFlows(reqs, nil)
	spec := DeriveLifecycle(flows[0], ByID(reqs))
	if spec.Create == nil || spec.Create.ID != "req-test-2" {
		t.Errorf("Create = %v, want req-test-2", spec.Create)
	}
	if spec.Read == nil || spec.Read.ID != "req-test-3" {
		t.Errorf("Read = %v, want req-test-3", spec.Read)
	}
	if spec.Delete == nil || spec.Delete.ID != "req-test-4" {
		t.Errorf("Delete = %v, want req-test-4", spec.Delete)
	}
	if spec.ObjectID != "42" {
		t.Errorf("ObjectID = %q, want 42", spec.ObjectID)
	}
	// The login step must never be mistaken for a create.
	if spec.Create != nil && spec.Create.Path == "/api/login" {
		t.Errorf("login step mistaken for create")
	}
}
