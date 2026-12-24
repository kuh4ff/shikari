package luna

import (
	"encoding/json"
	"fmt"
	"strings"
)

// The 8 hooks (H1-H8). H8 is the gate (gate.go), H7 is the setup tab
// (state.go + client Test). This file types H1-H6.
//
// Every hook input is a typed struct with NO field that can carry a
// secret (keys, cookies, session tokens, Authorization, passwords, OTP,
// CA private key) - the deny-list holds at compile time. Every hook
// output is schema-validated; invalid output is discarded, never shown
// raw. Every output carries Provenance.
//
// Advisory boundary, enforced by type: no output struct has a severity,
// confirmed, approve, scope or rate field. Luna physically cannot set
// one; the severity-guard test proves engine state is untouched even if
// Luna's prose claims otherwise.

// EngineStatus is the deterministic engine's verdict on a suggestion.
type EngineStatus string

const (
	EnginePending  EngineStatus = "pending"
	EngineVerified EngineStatus = "verified"
	EngineRejected EngineStatus = "rejected"
	EngineNotRun   EngineStatus = "not-run"
)

// Provenance labels every piece of Luna output, on screen and in the
// session-book. AI suggestion and engine proof never share a style:
// label text here, colour/dashed border in the TUI.
type Provenance struct {
	Source string       `json:"source"` // always "luna"
	Engine EngineStatus `json:"engine"`
}

// Label renders the provenance line, e.g.
// "Luna suggested - engine: pending".
func (p Provenance) Label() string {
	eng := p.Engine
	if eng == "" {
		eng = EnginePending
	}
	return "Luna suggested - engine: " + string(eng)
}

// NewProvenance is the only constructor: source is fixed, engine starts
// pending. Only the engine may later move Engine to verified/rejected.
func NewProvenance() Provenance {
	return Provenance{Source: "luna", Engine: EnginePending}
}

// ---- H1: AI Plan panel + ai-queue compiler input ----

// PlanInput is the scrubbed scope/coverage summary for H1. Counts are
// engine distinct counts; Luna never invents numbers.
type PlanInput struct {
	TargetID        string         `json:"target_id"`
	InScopeHosts    []string       `json:"in_scope_hosts"`
	TechHints       []string       `json:"tech_hints,omitempty"`
	CoverageGaps    []string       `json:"coverage_gaps,omitempty"` // "host x family" labels
	FindingsByClass map[string]int `json:"findings_by_class,omitempty"`
}

// Scrub returns a copy with every text field scrubbed/capped.
func (in PlanInput) Scrub() PlanInput {
	out := PlanInput{TargetID: ScrubField(in.TargetID), FindingsByClass: in.FindingsByClass}
	for _, h := range in.InScopeHosts {
		out.InScopeHosts = append(out.InScopeHosts, ScrubField(h))
	}
	for _, t := range in.TechHints {
		out.TechHints = append(out.TechHints, ScrubField(t))
	}
	for _, g := range in.CoverageGaps {
		out.CoverageGaps = append(out.CoverageGaps, ScrubField(g))
	}
	return out
}

// PlanStep is one Luna-suggested hunt step. It is a suggestion until the
// ai-queue compiler accepts it and the engine runs it.
type PlanStep struct {
	Hunter         string `json:"hunter"`
	Host           string `json:"host"`
	ParamClass     string `json:"param_class"`
	Rationale      string `json:"rationale"`
	ExpectedSignal string `json:"expected_signal,omitempty"`
}

// PlanOutput is H1's validated output.
type PlanOutput struct {
	Steps      []PlanStep `json:"steps"`
	Provenance Provenance `json:"provenance"`
}

// ParsePlanOutput schema-validates Luna's H1 reply. Garbage, wrong
// shapes and oversized lists are rejected wholesale.
func ParsePlanOutput(raw []byte) (PlanOutput, error) {
	var wire struct {
		Steps []PlanStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return PlanOutput{}, fmt.Errorf("luna H1: invalid schema: %w", err)
	}
	if len(wire.Steps) == 0 || len(wire.Steps) > 50 {
		return PlanOutput{}, fmt.Errorf("luna H1: step count %d out of range 1-50", len(wire.Steps))
	}
	for i, s := range wire.Steps {
		if strings.TrimSpace(s.Hunter) == "" || strings.TrimSpace(s.Host) == "" {
			return PlanOutput{}, fmt.Errorf("luna H1: step %d missing hunter/host", i)
		}
		wire.Steps[i].Rationale = ScrubField(s.Rationale)
		wire.Steps[i].ExpectedSignal = ScrubField(s.ExpectedSignal)
	}
	return PlanOutput{Steps: wire.Steps, Provenance: NewProvenance()}, nil
}

// ---- H2: Finding Detail explain ----

// ExplainInput carries the finding class + scrubbed evidence summary.
// Severity is deliberately absent: Luna does not see or set it.
type ExplainInput struct {
	FindingClass     string   `json:"finding_class"`
	Host             string   `json:"host"`
	EvidenceSummary  string   `json:"evidence_summary"`
	ValidatorSignals []string `json:"validator_signals,omitempty"`
}

// Scrub returns a scrubbed copy.
func (in ExplainInput) Scrub() ExplainInput {
	out := ExplainInput{
		FindingClass:    ScrubField(in.FindingClass),
		Host:            ScrubField(in.Host),
		EvidenceSummary: ScrubBody(in.EvidenceSummary),
	}
	for _, s := range in.ValidatorSignals {
		out.ValidatorSignals = append(out.ValidatorSignals, ScrubField(s))
	}
	return out
}

// ExplainOutput is markdown prose only, rendered in its own visual block
// under a fixed header. It cannot carry severity/impact lines: the
// parser strips any line that tries.
type ExplainOutput struct {
	Markdown   string     `json:"markdown"`
	Provenance Provenance `json:"provenance"`
}

// ExplainHeader is the fixed header above every H2 block.
const ExplainHeader = "AI-generated explanation - evidence is above, this is only to help understand it"

// ParseExplainOutput validates H2 prose and strips severity/confirmed
// claims. The finding's real severity/confirmation live in the engine
// and are untouched by this text (severity-guard test).
func ParseExplainOutput(raw []byte) (ExplainOutput, error) {
	var wire struct {
		Markdown string `json:"markdown"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ExplainOutput{}, fmt.Errorf("luna H2: invalid schema: %w", err)
	}
	md := strings.TrimSpace(wire.Markdown)
	if md == "" || len(md) > 8000 {
		return ExplainOutput{}, fmt.Errorf("luna H2: markdown length %d out of range", len(md))
	}
	var kept []string
	for _, line := range strings.Split(md, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(low, "severity:") || strings.HasPrefix(low, "cvss:") ||
			strings.HasPrefix(low, "confirmed:") || strings.HasPrefix(low, "impact:") {
			continue // Luna never writes these lines; engine owns them.
		}
		kept = append(kept, line)
	}
	return ExplainOutput{Markdown: ScrubText(strings.Join(kept, "\n")), Provenance: NewProvenance()}, nil
}

// ---- H3: Coverage next-test ----

// CoverageInput is the host x bug-family matrix from real run records.
// Luna only suggests an order; it never fills coverage data.
type CoverageInput struct {
	Cells []CoverageCell `json:"cells"`
}

// CoverageCell is one matrix cell. Tested is engine truth.
type CoverageCell struct {
	Host   string `json:"host"`
	Family string `json:"family"`
	Tested bool   `json:"tested"`
}

// Scrub returns a scrubbed copy.
func (in CoverageInput) Scrub() CoverageInput {
	out := CoverageInput{}
	for _, c := range in.Cells {
		out.Cells = append(out.Cells, CoverageCell{Host: ScrubField(c.Host), Family: ScrubField(c.Family), Tested: c.Tested})
	}
	return out
}

// CoverageOutput is a priority order over existing cells only. The
// parser rejects any cell Luna invents that was not in the input.
type CoverageOutput struct {
	Order      []CoverageCell `json:"order"`
	Provenance Provenance     `json:"provenance"`
}

// ParseCoverageOutput validates H3 output against the input matrix.
func ParseCoverageOutput(raw []byte, in CoverageInput) (CoverageOutput, error) {
	var wire struct {
		Order []CoverageCell `json:"order"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return CoverageOutput{}, fmt.Errorf("luna H3: invalid schema: %w", err)
	}
	known := map[string]bool{}
	for _, c := range in.Cells {
		known[c.Host+"\x00"+c.Family] = true
	}
	for _, c := range wire.Order {
		if !known[c.Host+"\x00"+c.Family] {
			return CoverageOutput{}, fmt.Errorf("luna H3: invented cell %s x %s rejected", c.Host, c.Family)
		}
	}
	return CoverageOutput{Order: wire.Order, Provenance: NewProvenance()}, nil
}

// ---- H4: Chain suggestion ----

// ChainInput lists confirmed finding classes/hosts (scrubbed). Luna may
// suggest a chain; the real chain graph stays engine-drawn (solid),
// suggestions render dashed + UNCONFIRMED, never merged in style.
type ChainInput struct {
	Findings []ChainNode `json:"findings"`
}

// ChainNode is one finding reference.
type ChainNode struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	Host  string `json:"host"`
}

// Scrub returns a scrubbed copy.
func (in ChainInput) Scrub() ChainInput {
	out := ChainInput{}
	for _, f := range in.Findings {
		out.Findings = append(out.Findings, ChainNode{ID: ScrubField(f.ID), Class: ScrubField(f.Class), Host: ScrubField(f.Host)})
	}
	return out
}

// ChainOutput is a suggested chain, always UNCONFIRMED until the engine
// proves each link through the normal approve gate.
type ChainOutput struct {
	Links      []ChainLink `json:"links"`
	Provenance Provenance  `json:"provenance"`
}

// ChainLink is one suggested link with the test that would prove it.
type ChainLink struct {
	FromID    string `json:"from_id"`
	ToID      string `json:"to_id"`
	Rationale string `json:"rationale"`
	TestSteps string `json:"test_steps"`
}

// ChainLabel is the fixed label on every suggested chain.
const ChainLabel = "UNCONFIRMED - Luna suggested chain, not proof"

// ParseChainOutput validates H4 output; links must reference input IDs.
func ParseChainOutput(raw []byte, in ChainInput) (ChainOutput, error) {
	var wire struct {
		Links []ChainLink `json:"links"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ChainOutput{}, fmt.Errorf("luna H4: invalid schema: %w", err)
	}
	known := map[string]bool{}
	for _, f := range in.Findings {
		known[f.ID] = true
	}
	for i, l := range wire.Links {
		if !known[l.FromID] || !known[l.ToID] {
			return ChainOutput{}, fmt.Errorf("luna H4: link %d references unknown finding", i)
		}
		wire.Links[i].Rationale = ScrubField(l.Rationale)
		wire.Links[i].TestSteps = ScrubField(l.TestSteps)
	}
	return ChainOutput{Links: wire.Links, Provenance: NewProvenance()}, nil
}

// ---- H5: Triage duplicate hint ----

// DupInput lists finding titles/classes/hosts (scrubbed).
type DupInput struct {
	Findings []DupNode `json:"findings"`
}

// DupNode is one finding reference for duplicate hints.
type DupNode struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Class string `json:"class"`
	Host  string `json:"host"`
}

// Scrub returns a scrubbed copy.
func (in DupInput) Scrub() DupInput {
	out := DupInput{}
	for _, f := range in.Findings {
		out.Findings = append(out.Findings, DupNode{ID: ScrubField(f.ID), Title: ScrubField(f.Title), Class: ScrubField(f.Class), Host: ScrubField(f.Host)})
	}
	return out
}

// DupOutput is similarity hints only. Auto-close/auto-merge never
// happens; dismissal is the user's and is remembered by the caller.
type DupOutput struct {
	Pairs      []DupPair  `json:"pairs"`
	Provenance Provenance `json:"provenance"`
}

// DupPair is one possible-duplicate hint.
type DupPair struct {
	AID    string `json:"a_id"`
	BID    string `json:"b_id"`
	Reason string `json:"reason"`
}

// DupLabel is the fixed label on every duplicate hint.
const DupLabel = "possible duplicate - decision is yours"

// ParseDupOutput validates H5 output against input IDs.
func ParseDupOutput(raw []byte, in DupInput) (DupOutput, error) {
	var wire struct {
		Pairs []DupPair `json:"pairs"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return DupOutput{}, fmt.Errorf("luna H5: invalid schema: %w", err)
	}
	known := map[string]bool{}
	for _, f := range in.Findings {
		known[f.ID] = true
	}
	for i, p := range wire.Pairs {
		if !known[p.AID] || !known[p.BID] || p.AID == p.BID {
			return DupOutput{}, fmt.Errorf("luna H5: pair %d invalid", i)
		}
		wire.Pairs[i].Reason = ScrubField(p.Reason)
	}
	return DupOutput{Pairs: wire.Pairs, Provenance: NewProvenance()}, nil
}

// ---- H6: Report draft prose ----

// ReportInput carries the confirmed distinct finding list. Numbers come
// from the engine; Luna's draft may not introduce its own.
type ReportInput struct {
	TargetID string   `json:"target_id"`
	Findings []string `json:"findings"` // "class @ host" labels, engine-written
}

// Scrub returns a scrubbed copy.
func (in ReportInput) Scrub() ReportInput {
	out := ReportInput{TargetID: ScrubField(in.TargetID)}
	for _, f := range in.Findings {
		out.Findings = append(out.Findings, ScrubField(f))
	}
	return out
}

// ReportOutput is draft prose. Accepting it is a human click, and the
// session-book keeps the provenance even after acceptance.
type ReportOutput struct {
	Draft      string     `json:"draft"`
	Provenance Provenance `json:"provenance"`
}

// ReportDraftLabel is the fixed label on every H6 draft.
const ReportDraftLabel = "AI draft - verify numbers from the engine"

// ParseReportOutput validates H6 prose (same severity-line stripping as
// H2; numbers/CVSS in a draft are never trusted as report data).
func ParseReportOutput(raw []byte) (ReportOutput, error) {
	var wire struct {
		Draft string `json:"draft"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ReportOutput{}, fmt.Errorf("luna H6: invalid schema: %w", err)
	}
	d := strings.TrimSpace(wire.Draft)
	if d == "" || len(d) > 16000 {
		return ReportOutput{}, fmt.Errorf("luna H6: draft length %d out of range", len(d))
	}
	var kept []string
	for _, line := range strings.Split(d, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(low, "severity:") || strings.HasPrefix(low, "cvss:") {
			continue
		}
		kept = append(kept, line)
	}
	return ReportOutput{Draft: ScrubText(strings.Join(kept, "\n")), Provenance: NewProvenance()}, nil
}
