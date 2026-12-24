package authz

// matrix.go — role matrix (DESIGN.md §4.3).
//
// Fills the EXISTING Wave-1 role_matrix.json shape: the file
// is map["METHOD /path"]map[role]cell, where cell is
// {status, can_call, can_call_others_object, leaked_fields,
// proof_id, note} (main.go's matrix writer). R2 fills THAT
// shape — it does not start a second one. The cell verdicts
// allowed / denied / unmeasured / candidate are derived from
// the cell fields (CellVerdict): allowed = can_call, denied =
// measured but not callable, unmeasured = status -1 with a
// note, candidate = can_call_others_object with a proof_id.
// Guest cells come from the no-session arm; user cells from
// the A/B arms; admin cells ONLY if an admin session is
// supplied, otherwise unmeasured — never inferred.

import (
	"fmt"
	"sort"
)

// MatrixCell is the Wave-1 role-matrix cell shape (same JSON
// field names as main.go's matrix writer).
type MatrixCell struct {
	Status              int      `json:"status"`
	CanCall             bool     `json:"can_call"`
	CanCallOthersObject bool     `json:"can_call_others_object"`
	LeakedFields        []string `json:"leaked_fields"`
	ProofID             string   `json:"proof_id"`
	Note                string   `json:"note,omitempty"`
}

// RoleMatrix is the Wave-1 file shape.
type RoleMatrix map[string]map[string]MatrixCell

// Cell verdicts (derived from the Wave-1 cell fields).
const (
	CellAllowed    = "allowed"
	CellDenied     = "denied"
	CellUnmeasured = "unmeasured"
	CellCandidate  = "candidate"
)

// CellVerdict maps a Wave-1 cell to its verdict word.
func CellVerdict(c MatrixCell) string {
	if c.CanCallOthersObject {
		return CellCandidate
	}
	if c.Status == -1 {
		return CellUnmeasured
	}
	if c.CanCall {
		return CellAllowed
	}
	return CellDenied
}

// Endpoint is one recorded endpoint (method + path).
type Endpoint struct {
	Method string
	Path   string
}

// Key returns the matrix row key ("METHOD /path").
func (e Endpoint) Key() string {
	return e.Method + " " + e.Path
}

// MatrixInput is one endpoint's arm evidence for the matrix.
type MatrixInput struct {
	Endpoint Endpoint
	// GuestStatus is the no-session arm status (-1 = not measured).
	GuestStatus int
	// UserStatus is the account-A baseline status (-1 = not measured).
	UserStatus int
	// Bypassed is true when the B arm reached A's object
	// (verdict bypassed); NeedsReview when the B arm was
	// ambiguous. ProofID is the authz record id.
	Bypassed    bool
	NeedsReview bool
	ProofID     string
	// AdminStatus is the admin arm status; AdminMeasured is
	// false when no admin session was supplied.
	AdminStatus   int
	AdminMeasured bool
	// LeakedFields names the object fields the B arm saw
	// (object IDs carried in the B response).
	LeakedFields []string
}

// BuildMatrix fills the Wave-1 shape from arm evidence.
// Endpoints with no evidence at all get unmeasured cells
// (status -1 + note) for every role — never inferred.
func BuildMatrix(inputs []MatrixInput) RoleMatrix {
	m := RoleMatrix{}
	for _, in := range inputs {
		row := map[string]MatrixCell{}
		// Guest: no-session arm.
		if in.GuestStatus == -1 {
			row["guest"] = MatrixCell{Status: -1, CanCall: false,
				CanCallOthersObject: false, LeakedFields: []string{}, ProofID: "",
				Note: "not measured — no no-session replay for this endpoint"}
		} else {
			row["guest"] = MatrixCell{Status: in.GuestStatus, CanCall: in.GuestStatus == 200,
				CanCallOthersObject: false, LeakedFields: []string{}, ProofID: ""}
		}
		// User: account-A baseline; candidate when B bypassed.
		if in.UserStatus == -1 {
			row["user"] = MatrixCell{Status: -1, CanCall: false,
				CanCallOthersObject: false, LeakedFields: []string{}, ProofID: "",
				Note: "not measured — no baseline replay for this endpoint"}
		} else {
			cell := MatrixCell{Status: in.UserStatus, CanCall: in.UserStatus == 200,
				CanCallOthersObject: in.Bypassed, LeakedFields: in.LeakedFields, ProofID: in.ProofID}
			if cell.LeakedFields == nil {
				cell.LeakedFields = []string{}
			}
			if in.NeedsReview && !in.Bypassed {
				cell.Note = "needs-review — B-arm response ambiguous, confirm by hand"
			}
			row["user"] = cell
		}
		// Admin: only when an admin session was supplied.
		if !in.AdminMeasured {
			row["admin"] = MatrixCell{Status: -1, CanCall: false,
				CanCallOthersObject: false, LeakedFields: []string{}, ProofID: "",
				Note: "not measured — no admin session supplied, never inferred"}
		} else {
			row["admin"] = MatrixCell{Status: in.AdminStatus, CanCall: in.AdminStatus == 200,
				CanCallOthersObject: false, LeakedFields: []string{}, ProofID: ""}
		}
		m[in.Endpoint.Key()] = row
	}
	return m
}

// MatrixCounts counts distinct (endpoint, role) cells by
// verdict. Dedup: one cell per (endpoint, role) pair.
func MatrixCounts(m RoleMatrix) map[string]int {
	counts := map[string]int{}
	for _, row := range m {
		for _, cell := range row {
			counts[CellVerdict(cell)]++
		}
	}
	return counts
}

// MatrixEndpoints returns the sorted endpoint keys of a matrix.
func MatrixEndpoints(m RoleMatrix) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// FormatMatrixCell renders one cell for summary.md.
func FormatMatrixCell(role string, c MatrixCell) string {
	v := CellVerdict(c)
	if c.Status == -1 {
		return fmt.Sprintf("%s: %s (%s)", role, v, c.Note)
	}
	if c.ProofID != "" {
		return fmt.Sprintf("%s: %s (status %d, proof %s)", role, v, c.Status, c.ProofID)
	}
	return fmt.Sprintf("%s: %s (status %d)", role, v, c.Status)
}
