package luna

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ai-queue.json compiler (H1). Every Luna plan step passes the
// deterministic compiler before it can run. Rejected steps stay visible
// in the panel with their reason - hiding them would make Luna look
// right when it was not. Exploitation-class steps only ever land in the
// approve queue; auto-run is impossible by construction.

// RejectReason is the closed list of compiler reject reasons. Free-text
// reasons are not allowed, so UI and tests stay exact.
type RejectReason string

const (
	RejectOutOfScope      RejectReason = "out-of-scope"
	RejectUnknownHunter   RejectReason = "unknown-hunter"
	RejectApproveRequired RejectReason = "approve-required"
	RejectOverBudget      RejectReason = "over-budget"
	RejectDuplicate       RejectReason = "duplicate"
	RejectSchemaInvalid   RejectReason = "schema-invalid"
)

// ApproveClass says whether a step may auto-run or needs the human
// --approve gate.
type ApproveClass string

const (
	ApproveAuto       ApproveClass = "auto"
	ApproveNeedsHuman ApproveClass = "needs-approve"
)

// QueueStep is one compiled step in ai-queue.json.
type QueueStep struct {
	ID           string       `json:"id"`
	Hunter       string       `json:"hunter"`
	Host         string       `json:"host"`
	ParamClass   string       `json:"param_class"`
	Rationale    string       `json:"rationale"`
	Compiler     string       `json:"compiler"` // accepted | rejected
	RejectReason RejectReason `json:"reject_reason,omitempty"`
	ApproveClass ApproveClass `json:"approve_class"`
	EngineStatus EngineStatus `json:"engine_status"`
	Provenance   Provenance   `json:"provenance"`
}

// Queue is the ai-queue.json document. It lives in the session folder,
// gets a session-book chapter, and is versioned - never overwritten.
type Queue struct {
	Version     int         `json:"version"`
	GeneratedBy string      `json:"generated_by"` // always "luna"
	GeneratedAt time.Time   `json:"generated_at"`
	Target      string      `json:"target"`
	Steps       []QueueStep `json:"steps"`
}

// CompileEnv is the deterministic truth the compiler checks against:
// scope, the real hunter/tool registry, approve-gate classes, budget.
type CompileEnv struct {
	// InScope reports whether a host is in scope. OOS is never tested.
	InScope func(host string) bool
	// HunterExists reports whether a hunter/tool id is real.
	HunterExists func(id string) bool
	// NeedsApprove reports whether a hunter is exploitation-class.
	NeedsApprove func(id string) bool
	// MaxSteps caps accepted steps (rate/budget guard). <=0 = no cap.
	MaxSteps int
	// AlreadyQueued holds step keys already queued/run, for dedup.
	AlreadyQueued map[string]bool
}

// StepKey is the dedup identity of a step.
func StepKey(s PlanStep) string {
	return strings.ToLower(strings.TrimSpace(s.Hunter)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.Host)) + "\x00" +
		strings.ToLower(strings.TrimSpace(s.ParamClass))
}

// Compile validates a Luna plan into a Queue. Check order is fixed so
// reject reasons are deterministic: schema, scope, hunter, duplicate,
// approve-class, budget. An approve-required step is recorded as
// rejected-for-auto-run with approve_class=needs-approve: it may only
// proceed through the human approve queue, never auto-run.
func Compile(plan PlanOutput, target string, env CompileEnv, at time.Time) Queue {
	q := Queue{
		Version:     1,
		GeneratedBy: "luna",
		GeneratedAt: at,
		Target:      target,
	}
	seen := map[string]bool{}
	for k := range env.AlreadyQueued {
		seen[k] = true
	}
	accepted := 0
	for i, s := range plan.Steps {
		qs := QueueStep{
			ID:           fmt.Sprintf("aiq-%03d", i+1),
			Hunter:       strings.TrimSpace(s.Hunter),
			Host:         strings.TrimSpace(s.Host),
			ParamClass:   strings.TrimSpace(s.ParamClass),
			Rationale:    ScrubField(s.Rationale),
			ApproveClass: ApproveAuto,
			EngineStatus: EnginePending,
			Provenance:   NewProvenance(),
		}
		reject := func(r RejectReason) {
			qs.Compiler = "rejected"
			qs.RejectReason = r
			qs.EngineStatus = EngineNotRun
		}
		switch {
		case qs.Hunter == "" || qs.Host == "" || qs.ParamClass == "":
			reject(RejectSchemaInvalid)
		case env.InScope == nil || !env.InScope(qs.Host):
			// Fail closed: no scope checker = nothing is in scope.
			reject(RejectOutOfScope)
		case env.HunterExists == nil || !env.HunterExists(qs.Hunter):
			reject(RejectUnknownHunter)
		case seen[StepKey(s)]:
			reject(RejectDuplicate)
		case env.NeedsApprove != nil && env.NeedsApprove(qs.Hunter):
			qs.ApproveClass = ApproveNeedsHuman
			reject(RejectApproveRequired)
		case env.MaxSteps > 0 && accepted >= env.MaxSteps:
			reject(RejectOverBudget)
		default:
			qs.Compiler = "accepted"
			accepted++
		}
		seen[StepKey(s)] = true
		q.Steps = append(q.Steps, qs)
	}
	return q
}

// Accepted returns the steps the engine may run (auto class only).
func (q Queue) Accepted() []QueueStep {
	var out []QueueStep
	for _, s := range q.Steps {
		if s.Compiler == "accepted" && s.ApproveClass == ApproveAuto {
			out = append(out, s)
		}
	}
	return out
}

// Marshal renders ai-queue.json (indented, stable field order via struct).
func (q Queue) Marshal() ([]byte, error) {
	return json.MarshalIndent(q, "", "  ")
}
