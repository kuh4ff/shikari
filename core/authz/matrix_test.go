package authz

// matrix_test.go — role matrix tests (DESIGN §4.8).

import (
	"testing"
)

func TestRoleMatrixAdminUnmeasuredWithoutAdminSession(t *testing.T) {
	inputs := []MatrixInput{
		{
			Endpoint:    Endpoint{Method: "GET", Path: "/api/objects/1"},
			GuestStatus: 401, UserStatus: 200,
			Bypassed: false, NeedsReview: false,
			AdminMeasured: false,
		},
	}
	m := BuildMatrix(inputs)
	row := m["GET /api/objects/1"]
	if row == nil {
		t.Fatalf("no matrix row for GET /api/objects/1")
	}
	if got := CellVerdict(row["guest"]); got != CellDenied {
		t.Errorf("guest cell = %q, want denied (no-session 401)", got)
	}
	if got := CellVerdict(row["user"]); got != CellAllowed {
		t.Errorf("user cell = %q, want allowed (baseline 200)", got)
	}
	admin := row["admin"]
	if got := CellVerdict(admin); got != CellUnmeasured {
		t.Errorf("admin cell = %q, want unmeasured (no admin session)", got)
	}
	if admin.Status != -1 || admin.Note == "" {
		t.Errorf("admin cell = %+v, want status -1 with a note", admin)
	}
	// The Wave-1 shape is preserved: status/can_call/
	// can_call_others_object/leaked_fields/proof_id/note.
	if row["user"].LeakedFields == nil {
		t.Errorf("user cell leaked_fields is nil, want an empty list (Wave-1 shape)")
	}
}

func TestRoleMatrixCandidate(t *testing.T) {
	inputs := []MatrixInput{
		{
			Endpoint:    Endpoint{Method: "GET", Path: "/api/objects/1"},
			GuestStatus: 401, UserStatus: 200,
			Bypassed: true, ProofID: "req-test-1",
			LeakedFields:  []string{"1"},
			AdminMeasured: true, AdminStatus: 200,
		},
	}
	m := BuildMatrix(inputs)
	row := m["GET /api/objects/1"]
	if got := CellVerdict(row["user"]); got != CellCandidate {
		t.Errorf("user cell = %q, want candidate (B bypassed)", got)
	}
	if row["user"].ProofID != "req-test-1" {
		t.Errorf("user proof_id = %q, want req-test-1", row["user"].ProofID)
	}
	if got := CellVerdict(row["admin"]); got != CellAllowed {
		t.Errorf("admin cell = %q, want allowed (admin session measured 200)", got)
	}
	counts := MatrixCounts(m)
	if counts[CellCandidate] != 1 || counts[CellDenied] != 1 || counts[CellAllowed] != 1 {
		t.Errorf("matrix counts = %v, want 1 candidate + 1 denied + 1 allowed", counts)
	}
}

func TestCellVerdictMapping(t *testing.T) {
	cases := []struct {
		cell MatrixCell
		want string
	}{
		{MatrixCell{Status: 200, CanCall: true}, CellAllowed},
		{MatrixCell{Status: 403, CanCall: false}, CellDenied},
		{MatrixCell{Status: -1, CanCall: false, Note: "not measured"}, CellUnmeasured},
		{MatrixCell{Status: 200, CanCall: true, CanCallOthersObject: true, ProofID: "req-1"}, CellCandidate},
	}
	for _, tc := range cases {
		if got := CellVerdict(tc.cell); got != tc.want {
			t.Errorf("CellVerdict(%+v) = %q, want %q", tc.cell, got, tc.want)
		}
	}
}
