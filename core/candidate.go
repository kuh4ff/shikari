package core

import "strings"

// Candidate is the single output format of every hunter (H01–H60).
// A candidate is NOT a finding: it must pass 3-pass validation (L8)
// before it reaches findings/ or a report. See plan/04-TEST-ENGINE.md.
type Candidate struct {
	ID         string `json:"id"`
	Module     string `json:"module"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	Severity   string `json:"severity"`   // Info, Low, Medium, High, Critical
	Confidence string `json:"confidence"` // Low, Medium, High
	OWASP      string `json:"owasp"`
	CWE        string `json:"cwe"`
	Proof      string `json:"proof"` // redacted evidence summary, never raw secrets
	// Strategy tag (Brain v2 Phase C §5.3): the strategy that
	// produced this candidate, set by the runner at candidate
	// creation (the runner knows its *strategy.Strategy).
	// StrategyKey is Strategy.Key() (the strategy hash), "" when
	// no strategy; StrategyTool is the profile name;
	// StrategyVariants are the variant IDs. Metadata, not
	// evidence — the proof string is unchanged. Candidates
	// without a strategy (engine off / baseline / hunter
	// candidates) have empty tags; validate treats them as
	// untagged (no feedback row). The tags survive the
	// candidates.json round-trip (JSON, omitempty).
	StrategyKey      string   `json:"strategy_key,omitempty"`
	StrategyTool     string   `json:"strategy_tool,omitempty"`
	StrategyVariants []string `json:"strategy_variants,omitempty"`
	// Scenario context (fixwave lane D P1-7): where the signal
	// fired and what proved it, so finding detail can show the
	// reflection context / rung / benign control instead of
	// proof text alone. All omitempty: old candidates.json
	// without these fields parses and renders unchanged, and a
	// missing value renders "not recorded", never invented.
	// Param is the parameter/input name; Context is the sink
	// context (e.g. html-text, attr-double, js-string); Signals
	// are the independent signal refs that fired; Control is
	// the benign-control ref/result; Rung is the confirmation
	// rung that proved it (e.g. dom-trace, control-diff).
	Param   string   `json:"param,omitempty"`
	Context string   `json:"context,omitempty"`
	Signals []string `json:"signals,omitempty"`
	Control string   `json:"control,omitempty"`
	Rung    string   `json:"rung,omitempty"`
}

// IsLabelledCandidate reports whether a candidate carries its own
// "still a candidate" label: "(candidate)" in the title or proof,
// or an h16_payload entry whose proof says verbatim reflection is
// not exploitation. Such a row must NEVER be stored or shown as a
// confirmed finding — not by validate, not by the store, not by
// the TUI, not by serve /api/status (plan/81). The 14 EV-H16-001..
// 014 reflected-input echoes were withdrawn as false positives in
// Wave 6 (verbatim echo is NOT XSS proof; a live DOM trace is
// required) and are labelled exactly this way, so this guard is
// what keeps them demoted even if a stale findings.json or store
// row still holds them.
func IsLabelledCandidate(c Candidate) bool {
	title := strings.ToLower(c.Title)
	proof := strings.ToLower(c.Proof)
	if strings.Contains(title, "(candidate)") || strings.Contains(proof, "(candidate)") {
		return true
	}
	if c.Module == "h16_payload" && strings.Contains(proof, "reflection is not exploitation") {
		return true
	}
	return false
}

// StripCandidateLabel removes the "(candidate)" marker from a
// candidate validate has just confirmed. A confirmed finding must
// not carry the label: the TUI/store safety net (plan/81) demotes
// ANY labelled row, so a confirmed finding that keeps the label is
// undercounted everywhere (twin run: 29 shown vs 39 confirmed —
// the 10 demoted rows were the two BOLA leaks, BC41, LDAP, SSI x3,
// NoSQL x2 and H13). The net stays for genuinely stale files; only
// validate's confirm path strips, and only on confirm.
func StripCandidateLabel(c Candidate) Candidate {
	strip := func(s string) string {
		// Case-insensitive: IsLabelledCandidate lowercases
		// before matching, so "(Candidate)" labelled a row
		// the old exact-case strip could never unlabel --
		// a confirmed finding stayed demoted (deepwave).
		for {
			i := strings.Index(strings.ToLower(s), "(candidate)")
			if i < 0 {
				break
			}
			s = s[:i] + s[i+len("(candidate)"):]
		}
		for strings.Contains(s, "  ") {
			s = strings.ReplaceAll(s, "  ", " ")
		}
		return strings.TrimSpace(s)
	}
	c.Title = strip(c.Title)
	c.Proof = strip(c.Proof)
	return c
}

// SplitConfirmed separates confirmed findings from labelled
// candidates that leaked into a findings list (stale files, old
// store rows). The second return is the demoted rows, in order —
// callers count them as candidates, never as confirmed.
func SplitConfirmed(rows []Candidate) (confirmed, demoted []Candidate) {
	for _, c := range rows {
		if IsLabelledCandidate(c) {
			demoted = append(demoted, c)
		} else {
			confirmed = append(confirmed, c)
		}
	}
	return confirmed, demoted
}
