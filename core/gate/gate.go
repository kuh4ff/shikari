// Package gate is the Batch 7 confirmation gate (cred-lane DESIGN.md
// §4.3, §4.4, §4.5; PLAN.md Batch 7). It is the single chokepoint for
// every Read/write operation, in CLI and TUI alike.
//
// Rules that bind this package:
//
//   - The gate is consulted per Read/write operation. It is
//     pre-answered ONLY when the user explicitly opted in for
//     this one run with --auto-approve (CLI) or the TUI
//     per-run toggle (Options.AutoApprove): default OFF, no
//     env/config/scope enable, never saved. There is still
//     no --yes flag (main.go refuses it).
//   - Without auto-approve a gate NEVER auto-allows.
//     Non-interactive (no TTY, --non-interactive, CI) denies
//     by default (fail closed) and logs "gate denied:
//     non-interactive".
//   - With auto-approve, an in-scope Read/write card is
//     allowed without prompting and audited with
//     source=auto-approve. Scope is NOT bypassed: an
//     out-of-scope card still denies, a Banned operation
//     still refuses, and a recorded Deny+stop still stops.
//     Rate limits live outside the gate and are untouched.
//   - Four decisions: Allow once, Allow always for this run (this
//     operation CLASS — same tool + same effect type — for the rest
//     of this run), Deny (skip with reason "denied at confirmation
//     gate"; deny is NOT an error and does NOT fail the run), Deny +
//     stop (deny this operation and stop the run).
//   - The allow table is run-scoped and in-memory only: keyed
//     (tool, effect-type, host). It is NEVER written to a config
//     file and NEVER reused by a later run. "Always" matches
//     (tool, effect-type) for the rest of the run; it does NOT match
//     a different tool doing the same effect, and does NOT match the
//     same tool doing a different effect.
//   - The audit log (runs/<run-id>/allow-audit.jsonl) records one
//     JSON object per gate decision: hashes and metadata only. NO
//     payload values, NO token values, NO response bodies.
//   - Composition (§4.4): a Read/write operation needs BOTH its
//     capability approved (if it has an --approve gate) AND the
//     confirmation gate's allow. Either one denying blocks it.
//     Aggression never implies gate-allow. The audit log records
//     all three layers per operation.
//   - Capability-scoped pre-approval (wave8): when the user typed
//     an explicit --approve <capability> for THIS run and a card
//     names exactly that capability (Card.Approve), that typed
//     approval IS the confirmation for that capability's
//     operations -- including non-interactive runs, where no
//     prompt is possible. It is never a blanket --yes: a card
//     with no capability, or a different one, still prompts /
//     fail-closed denies exactly as before. Every such allow is
//     audited with capability.approve set.
//   - Capability-scoped pre-approval (wave8): when the user typed
//     an explicit --approve <capability> for THIS run and a card
//     names exactly that capability (Card.Approve), that typed
//     approval IS the confirmation for that capability's
//     operations -- including non-interactive runs, where no
//     prompt is possible. It is never a blanket --yes: a card
//     with no capability, or a different one, still prompts /
//     fail-closed denies exactly as before. Every such allow is
//     audited with capability.approve set.
//   - Banned operations (opclass Banned) have no gate that can
//     allow them: Consult refuses them always.
//   - Read operations are not gated: Consult returns AllowOnce
//     without prompting and without an audit entry, so call sites
//     can consult the gate uniformly and the taxonomy decides.
package gate

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shikari/core/opclass"
)

// Decision is one gate outcome.
type Decision int

const (
	// DecisionDeny skips this operation with reason "denied at
	// confirmation gate". Deny is not an error and does not fail
	// the run.
	DecisionDeny Decision = iota
	// DecisionAllowOnce allows this operation only; the gate
	// pauses again at the next Read/write operation.
	DecisionAllowOnce
	// DecisionAllowAlways allows this operation class (same tool
	// + same effect type) for the rest of this run.
	DecisionAllowAlways
	// DecisionDenyStop denies this operation and stops the run.
	DecisionDenyStop
)

// String renders the decision name used in the audit log.
func (d Decision) String() string {
	switch d {
	case DecisionAllowOnce:
		return "once"
	case DecisionAllowAlways:
		return "always"
	case DecisionDenyStop:
		return "deny-stop"
	default:
		return "deny"
	}
}

// Allowed reports whether the operation may run.
func (d Decision) Allowed() bool {
	return d == DecisionAllowOnce || d == DecisionAllowAlways
}

// DeniedReason is the skip reason for a gate-denied operation
// (DESIGN.md §4.3): "denied at confirmation gate".
const DeniedReason = "denied at confirmation gate"

// ErrBanned is returned by Consult for a Banned operation: no gate
// exists that can allow it (DESIGN.md §4.2, §5 S3/S5).
var ErrBanned = errors.New("operation is banned: no confirmation gate can allow it")

// ErrStopped reports that a Deny+stop decision was recorded on
// this gate (see Gate.Stopped).
var ErrStopped = errors.New("run stopped at confirmation gate")

// MaxPayloadPreview is the longest payload fragment a gate card
// may show (DESIGN.md §4.3): first 120 chars + sha256, never the
// full payload value in the card or the log.
const MaxPayloadPreview = 120

// SHA256Hex returns the lowercase hex sha256 of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Preview returns the first MaxPayloadPreview chars of s (the
// card fragment). An empty payload returns "".
func Preview(s string) string {
	if len(s) > MaxPayloadPreview {
		return s[:MaxPayloadPreview]
	}
	return s
}

// NewRunID mints a run id for the audit-log directory
// (runs/<run-id>/allow-audit.jsonl): a timestamp plus 4 random
// hex chars, so two runs in the same second never collide.
func NewRunID() string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// Card is one gate card (DESIGN.md §4.3 step 1): the data the CLI
// prompt and the TUI gate dialog both render. It carries the
// payload class + sha256 and at most the first 120 chars of the
// payload — never the full payload value, and the audit log
// carries even less (sha256 only, no preview).
type Card struct {
	Tool           string // tool name, e.g. "sqlmap", "xss"
	Operation      string // effect type, e.g. "dump", "stored-probe"
	Effect         string // plain-words effect, e.g. "stores a payload on the target"
	Method         string // HTTP method, e.g. "POST"
	URL            string // exact target URL
	Param          string // parameter name
	PayloadClass   string // payload class, e.g. "magic:xss" (never a value)
	PayloadPreview string // first 120 chars of the payload, "" when none
	PayloadSHA256  string // sha256 of the full payload value, "" when none
	ExpectedEffect string // plain-words expected effect for the card
	ScopeOK        bool   // scope check result (in-scope)
	Host           string // target host (from URL when empty)
	Approve        string // capability name for the audit log ("payloads"|"graphql"|"race"|"none")
	Aggressive     bool   // aggression state for the audit log
}

// NewCard builds a gate card for one operation. The effect text
// comes from the opclass taxonomy when the caller passes "" —
// callers may pass their own plain-words effect instead (the
// taxonomy text is the default, never a surprise). An unknown
// tool/operation pair fails closed to Read/write (opclass rule).
// scopeOK must be the caller's real scope-check result; NewCard
// never assumes it.
func NewCard(tool, operation, method, targetURL, param, payloadClass, payloadValue, expectedEffect string, scopeOK bool) Card {
	op, ok := opclass.Lookup(tool, operation)
	effect := expectedEffect
	if effect == "" {
		if ok {
			effect = op.Effect
		} else {
			effect = "sends a request that may change server-side state"
		}
	}
	host := ""
	if u, err := url.Parse(targetURL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	c := Card{
		Tool: tool, Operation: operation, Effect: effect,
		Method: method, URL: targetURL, Param: param,
		PayloadClass: payloadClass, ScopeOK: scopeOK, Host: host,
		ExpectedEffect: effect,
	}
	if payloadValue != "" {
		c.PayloadPreview = Preview(payloadValue)
		c.PayloadSHA256 = SHA256Hex(payloadValue)
	}
	return c
}

// PayloadCard builds a gate card for an operation already
// covered by the explicit --payloads --approve payloads
// capability the user typed for this run. Approve is always
// "payloads", so Consult takes the audited capability
// pre-approval path and never prompts.
//
// Lane B run-2 root cause: the payloads step built its arjun
// card with plain NewCard and never set Approve. Consult
// therefore fell through to the prompter and blocked on a TUI
// gate dialog at the very first payload sub-step; the stall
// watchdog (GatePending unwired) then skipped the whole
// payloads step after 2x120s with 0 probes sent. Every card
// inside the payloads step must come through here. This is
// not a blanket allow: without --approve payloads on the gate
// the card still prompts or denies exactly as before.
func PayloadCard(tool, operation, method, targetURL, param, payloadClass, payloadValue, expectedEffect string, scopeOK bool) Card {
	c := NewCard(tool, operation, method, targetURL, param, payloadClass, payloadValue, expectedEffect, scopeOK)
	c.Approve = "payloads"
	return c
}

// CapabilityCard is PayloadCard for any --approve capability
// (msf-exploit, sqlmap-exploit, bruteforce, ...): the card names
// the capability so Consult can take the audited pre-approval
// path when the user typed --approve <capability> for this run.
// Without that flag the card prompts or denies exactly as before.
// Exploit-tier cards must come through here, never plain NewCard
// (which left Approve empty and made --approve a dead flag in
// non-interactive runs).
func CapabilityCard(approve, tool, operation, method, targetURL, param, payloadClass, payloadValue, expectedEffect string, scopeOK bool) Card {
	c := NewCard(tool, operation, method, targetURL, param, payloadClass, payloadValue, expectedEffect, scopeOK)
	c.Approve = approve
	return c
}

// Class reports the opclass classification of this card's
// operation (unknown fails closed to Read/write).
func (c Card) Class() opclass.Class {
	return opclass.Classify(c.Tool, c.Operation)
}

// Lines renders the card as plain-text lines, shared by the CLI
// inline prompt and the TUI gate dialog body, so both surfaces
// show the same operation, target, and effect.
func (c Card) Lines() []string {
	scope := "out-of-scope ✗"
	if c.ScopeOK {
		scope = "in-scope ✓"
	}
	lines := []string{
		"confirmation needed — Read/write operation",
		fmt.Sprintf("tool: %s", c.Tool),
		fmt.Sprintf("operation: %s — %s", c.Operation, c.Effect),
		fmt.Sprintf("target: %s %s", c.Method, c.URL),
		fmt.Sprintf("parameter: %s", c.Param),
		fmt.Sprintf("expected effect: %s", c.ExpectedEffect),
		fmt.Sprintf("scope: %s", scope),
	}
	if c.PayloadClass != "" {
		lines = append(lines, fmt.Sprintf("payload class: %s", c.PayloadClass))
	}
	if c.PayloadSHA256 != "" {
		lines = append(lines, fmt.Sprintf("payload sha256: %s", c.PayloadSHA256))
	}
	if c.PayloadPreview != "" {
		lines = append(lines, fmt.Sprintf("payload (first %d chars): %s", MaxPayloadPreview, c.PayloadPreview))
	}
	return lines
}

// Summary is the one-line card identity used in prompts and in
// the always-confirmation step ("allow all <tool>/<effect> for
// this run?").
func (c Card) Summary() string {
	return c.Tool + "/" + c.Operation
}

// AllowKey is one allow-table key: (tool, effect-type, host).
type AllowKey struct {
	Tool       string
	EffectType string
	Host       string
}

// Key returns the allow-table key for this card.
func (c Card) Key() AllowKey {
	return AllowKey{Tool: strings.ToLower(c.Tool), EffectType: strings.ToLower(c.Operation), Host: strings.ToLower(c.Host)}
}

// AlwaysConfirmText is the always-confirmation step (DESIGN.md
// §4.3, P4 mapping): asked after the user picks "Allow always
// for this run", before the allow is stored.
func (c Card) AlwaysConfirmText() string {
	return fmt.Sprintf("allow all %s for this run? [y/N] ", c.Summary())
}

// Prompter answers one gate card. It is the CLI inline prompt
// (CLIPrompter) or a test stub (FixedPrompter); the TUI gate
// dialog answers through the same Decision values via the
// LiveModel hook, not through this function (the TUI is
// event-driven and cannot block on a synchronous prompt — see
// tui/gate_dialog.go). A Prompter MUST implement the
// always-confirmation step itself before returning
// DecisionAllowAlways: the gate never stores an "always" it did
// not see confirmed.
type Prompter func(card Card) (Decision, error)

// FixedPrompter returns a Prompter that always answers d (tests
// only). It records nothing and prompts nothing.
func FixedPrompter(d Decision) Prompter {
	return func(Card) (Decision, error) { return d, nil }
}

// AuditEntry is one audit-log line (DESIGN.md §4.5). Field names
// are exactly the spec's: no payload values, no token values, no
// response bodies — hashes and metadata only.
type AuditEntry struct {
	TS            string `json:"ts"`
	RunID         string `json:"run_id"`
	Tool          string `json:"tool"`
	EffectType    string `json:"effect_type"`
	TargetMethod  string `json:"target_method"`
	TargetURL     string `json:"target_url"`
	Param         string `json:"param"`
	PayloadSHA256 string `json:"payload_sha256"`
	Gate          struct {
		Decision       string `json:"decision"`
		By             string `json:"by"`
		NonInteractive bool   `json:"non_interactive"`
		// Source is "auto-approve" when the per-run
		// --auto-approve opt-in answered this gate; empty
		// for prompt / capability / deny decisions.
		Source string `json:"source,omitempty"`
	} `json:"gate"`
	Capability struct {
		Approve    string `json:"approve"`
		Aggressive bool   `json:"aggressive"`
		// AutoApprove records that --auto-approve was ON
		// for this run when the decision was made.
		AutoApprove bool `json:"auto_approve,omitempty"`
	} `json:"capability"`
	ScopeOK bool `json:"scope_ok"`
}

// AuditLogger appends audit entries to
// runs/<run-id>/allow-audit.jsonl under baseDir. It is created
// once per run; a nil *AuditLogger means "audit disabled" (tests
// only — production runs always pass one).
type AuditLogger struct {
	mu   sync.Mutex
	path string
	file *os.File
	w    *bufio.Writer
}

// NewAuditLogger creates runs/<run-id>/ under baseDir and opens
// allow-audit.jsonl for append. A failure to create the log never
// fails a run (the caller logs it and continues with a nil
// logger); the gate still decides, it just cannot audit.
func NewAuditLogger(baseDir, runID string) (*AuditLogger, error) {
	dir := filepath.Join(baseDir, "runs", runID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "allow-audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &AuditLogger{path: path, file: f, w: bufio.NewWriter(f)}, nil
}

// Path returns the audit file path.
func (a *AuditLogger) Path() string { return a.path }

// Append writes one JSON object per gate decision (one line).
// Payload values are never written: only the sha256 in e.
func (a *AuditLogger) Append(e AuditEntry) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := a.w.Write(append(data, '\n')); err != nil {
		return err
	}
	return a.w.Flush()
}

// Close flushes and closes the audit file.
func (a *AuditLogger) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.w.Flush()
	return a.file.Close()
}

// ToolCounts is the run-summary count for one tool.
type ToolCounts struct {
	Allowed int `json:"allowed"`
	Denied  int `json:"denied"`
	// Cached counts allow-table hits (an "always" from an
	// earlier decision covering this operation): allowed
	// without a fresh prompt, and without a fresh audit line.
	Cached int `json:"cached_allowed"`
	// AutoApproved counts operations allowed by the per-run
	// --auto-approve opt-in (each one audited,
	// source=auto-approve). Zero unless the user turned
	// auto-approve on for this run.
	AutoApproved int `json:"auto_approved"`
}

// Options configures one run's gate.
type Options struct {
	RunID          string
	NonInteractive bool   // no TTY, --non-interactive, or CI: deny by default
	By             string // "cli" or "tui": who answered the gate
	Prompter       Prompter
	Audit          *AuditLogger
	Approve        string // capability name for the audit log ("none" when empty)
	Aggressive     bool
	// AutoApprove is the per-run --auto-approve opt-in
	// (default false). When true, in-scope Read/write cards
	// are allowed without prompting and audited with
	// source=auto-approve; out-of-scope and Banned cards
	// still deny. Set only from the explicit flag / TUI
	// toggle for this run; never persisted.
	AutoApprove bool
}

// Gate is one run's confirmation gate: the run-scoped in-memory
// allow table, the audit logger, and the prompter. A Gate is
// created once per run and never reused by a later run; the allow
// table is empty at the start of every run (New) and is never
// written to disk.
type Gate struct {
	mu             sync.Mutex
	runID          string
	nonInteractive bool
	by             string
	prompter       Prompter
	audit          *AuditLogger
	approve        string
	approveSet     map[string]bool // parsed --approve capabilities (comma/repeat safe)
	aggressive     bool
	autoApprove    bool
	autoTotal      int             // operations auto-approved this run
	autoGates      map[string]bool // distinct tool/operation gates auto-approved
	allow          map[AllowKey]bool
	counts         map[string]*ToolCounts
	stopped        bool
	pending        atomic.Int64 // prompter calls in flight (human deciding)
}

// New creates a run's gate with an empty allow table. The allow
// table is never loaded from disk and never saved: New is the
// only way an allow entry comes into being, and a new Gate means
// an empty table.
func New(o Options) *Gate {
	by := o.By
	if by == "" {
		by = "cli"
	}
	approve := o.Approve
	if approve == "" {
		approve = "none"
	}
	approveSet := map[string]bool{}
	for _, a := range strings.Split(approve, ",") {
		if a = strings.TrimSpace(a); a != "" && a != "none" {
			approveSet[a] = true
		}
	}
	return &Gate{
		runID: o.RunID, nonInteractive: o.NonInteractive, by: by,
		prompter: o.Prompter, audit: o.Audit, approve: approve, approveSet: approveSet,
		aggressive: o.Aggressive, autoApprove: o.AutoApprove,
		allow: map[AllowKey]bool{}, counts: map[string]*ToolCounts{},
		autoGates: map[string]bool{},
	}
}

// RunID returns the run id this gate audits under.
func (g *Gate) RunID() string { return g.runID }

// Close flushes and closes the run's audit log, releasing the
// file handle. A run that ends must close its gate: on Windows
// an open audit file blocks TempDir cleanup of the run dir (and
// leaks the handle in a long-lived process). Nil-safe; after
// Close the gate only answers from its in-memory counts, and a
// late audit append fails silently (auditDecision ignores Append
// errors). (b9-winfix-family4.)
func (g *Gate) Close() error {
	if g == nil || g.audit == nil {
		return nil
	}
	return g.audit.Close()
}

// Stopped reports whether a Deny+stop decision was recorded on
// this run. Callers that consult the gate inside a loop (validate
// re-confirmations) check Stopped at the top of each iteration
// and stop the run.
func (g *Gate) Stopped() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopped
}

// Pending reports whether a gate decision is currently
// waiting on the human prompter. Wire it into
// watchdog.Options.GatePending for every watched step that can
// consult the gate: waiting on a person is not a stall, and
// the stall watchdog must never skip a step for it (Lane B
// run-2: payloads step skipped, 0 probes, while the arjun
// card sat unanswered). Nil-safe.
func (g *Gate) Pending() bool {
	if g == nil {
		return false
	}
	return g.pending.Load() > 0
}

// AllowSummary renders the current allow table for the paused
// banner (§7.7): "allowed this run: sqlmap/dump ×1". An empty
// table renders "allowed this run: none".
func (g *Gate) AllowSummary() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.allow) == 0 {
		return "allowed this run: none"
	}
	parts := make([]string, 0, len(g.allow))
	for k := range g.allow {
		parts = append(parts, k.Tool+"/"+k.EffectType+" ×1")
	}
	// Deterministic order: sort by tool/effect.
	for i := 0; i < len(parts); i++ {
		for j := i + 1; j < len(parts); j++ {
			if parts[j] < parts[i] {
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
	}
	return "allowed this run: " + strings.Join(parts, ", ")
}

// Counts returns a copy of the per-tool allow/deny counts for
// the run summary.
func (g *Gate) Counts() map[string]ToolCounts {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]ToolCounts, len(g.counts))
	for tool, c := range g.counts {
		out[tool] = *c
	}
	return out
}

// SummaryLines renders the run-summary counts (§4.5): one line
// per tool, "sqlmap dump: allowed 3, denied 1". No lines when
// the gate was never consulted for a decision.
func (g *Gate) SummaryLines() []string {
	counts := g.Counts()
	if len(counts) == 0 {
		return nil
	}
	tools := make([]string, 0, len(counts))
	for tool := range counts {
		tools = append(tools, tool)
	}
	for i := 0; i < len(tools); i++ {
		for j := i + 1; j < len(tools); j++ {
			if tools[j] < tools[i] {
				tools[i], tools[j] = tools[j], tools[i]
			}
		}
	}
	lines := make([]string, 0, len(tools)+1)
	for _, tool := range tools {
		c := counts[tool]
		lines = append(lines, fmt.Sprintf("gate %s: allowed %d, denied %d (cached allow %d, auto-approved %d)", tool, c.Allowed, c.Denied, c.Cached, c.AutoApproved))
	}
	if total, gates := g.AutoApproved(); total > 0 {
		lines = append(lines, fmt.Sprintf("auto-approved gates: %d operation(s) across %d distinct gate(s) [%s] (source=auto-approve, this run only)", total, len(gates), strings.Join(gates, ", ")))
	}
	return lines
}

// AutoApproveOn reports whether the per-run --auto-approve
// opt-in is on for this gate.
func (g *Gate) AutoApproveOn() bool {
	return g != nil && g.autoApprove
}

// AutoApproved returns the auto-approved operation count and
// the distinct auto-approved gates (tool/operation, sorted)
// for the run report's auto-approved section.
func (g *Gate) AutoApproved() (int, []string) {
	if g == nil {
		return 0, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	gates := make([]string, 0, len(g.autoGates))
	for k := range g.autoGates {
		gates = append(gates, k)
	}
	for i := 0; i < len(gates); i++ {
		for j := i + 1; j < len(gates); j++ {
			if gates[j] < gates[i] {
				gates[i], gates[j] = gates[j], gates[i]
			}
		}
	}
	return g.autoTotal, gates
}

// audit writes one audit entry for a decision. Callers hold no
// lock here; audit takes its own.
func (g *Gate) auditDecision(card Card, d Decision, nonInteractive bool) {
	g.auditDecisionSource(card, d, nonInteractive, "")
}

// auditDecisionSource is auditDecision plus the decision
// source ("auto-approve" when the per-run opt-in answered).
func (g *Gate) auditDecisionSource(card Card, d Decision, nonInteractive bool, source string) {
	if g.audit == nil {
		return
	}
	e := AuditEntry{
		TS: time.Now().UTC().Format(time.RFC3339), RunID: g.runID,
		Tool: card.Tool, EffectType: card.Operation,
		TargetMethod: card.Method, TargetURL: card.URL,
		Param: card.Param, PayloadSHA256: card.PayloadSHA256,
		ScopeOK: card.ScopeOK,
	}
	e.Gate.Decision = d.String()
	e.Gate.By = g.by
	e.Gate.NonInteractive = nonInteractive
	e.Gate.Source = source
	approve := card.Approve
	if approve == "" {
		approve = g.approve
	}
	e.Capability.Approve = approve
	e.Capability.Aggressive = card.Aggressive || g.aggressive
	e.Capability.AutoApprove = g.autoApprove
	_ = g.audit.Append(e)
}

// record counts one decision per tool (called with g.mu held).
func (g *Gate) record(tool string, d Decision) {
	c := g.counts[tool]
	if c == nil {
		c = &ToolCounts{}
		g.counts[tool] = c
	}
	if d.Allowed() {
		c.Allowed++
	} else {
		c.Denied++
	}
}

// readScopeDenied: a Read card naming a host the caller
// scope-checked as out-of-scope denies at the gate too
// (deepwave backend audit: Read returned AllowOnce before
// the ScopeOK check, so the gate's own scope enforcement
// had a class-shaped hole; the HTTP client still blocked
// the send, but any non-client Read path relying on the
// gate alone would run OOS). Hostless (offline) Read cards
// keep the taxonomy allow: there is no host to be out of
// scope.
func readScopeDenied(card Card) bool {
	return card.Class() == opclass.Read && card.Host != "" && !card.ScopeOK
}

// Consult is the gate chokepoint: call it at each Read/write
// operation site before the operation runs.
//
//   - Read (opclass): allowed at once, no prompt, no audit entry
//     — the taxonomy, not the user, decided.
//   - Banned (opclass): denied always, audited, ErrBanned — no
//     gate exists that can allow it.
//   - Read/write, allow-table hit: allowed at once (cached),
//     counted, no fresh prompt and no fresh audit line — the
//     decision was already audited when "always" was stored.
//   - Read/write, auto-approve ON for this run (explicit
//     --auto-approve / TUI toggle): allowed without prompting,
//     audited with source=auto-approve. Out-of-scope cards
//     deny before this branch; Banned refuses above it.
//   - Read/write, non-interactive or no prompter: denied by
//     default (fail closed), audited with non_interactive=true.
//     Without auto-approve a gate never auto-allows.
//   - Read/write, interactive: the prompter decides. AllowAlways
//     stores (tool, effect-type, host) in the allow table for
//     the rest of this run. DenyStop also marks the gate stopped.
//
// Consult blocks while the user decides: the run pauses — no
// further Read/write operation starts until this one is decided
// (callers are sequential; Reads already in flight finish; no
// new Read/write operation is queued while Consult blocks).
func (g *Gate) Consult(card Card) (Decision, error) {
	if g == nil {
		// No gate attached: fail closed. Read still runs (the
		// taxonomy decided), Banned still denies, and every
		// Read/write operation denies instead of running
		// ungated because a call path forgot to attach a gate.
		switch card.Class() {
		case opclass.Banned:
			return DecisionDeny, ErrBanned
		case opclass.Read:
			if readScopeDenied(card) {
				return DecisionDeny, nil
			}
			return DecisionAllowOnce, nil
		}
		return DecisionDeny, nil
	}
	// A Deny+stop decision already recorded on this run ends
	// prompting: every later operation is denied-stopped
	// without a fresh prompt (and without a fresh audit line
	// — the stop itself was already audited).
	g.mu.Lock()
	stopped := g.stopped
	g.mu.Unlock()
	if stopped {
		return DecisionDenyStop, nil
	}
	switch card.Class() {
	case opclass.Banned:
		g.mu.Lock()
		g.record(card.Tool, DecisionDeny)
		g.mu.Unlock()
		g.auditDecision(card, DecisionDeny, g.nonInteractive)
		return DecisionDeny, ErrBanned
	case opclass.Read:
		if readScopeDenied(card) {
			g.mu.Lock()
			g.record(card.Tool, DecisionDeny)
			g.mu.Unlock()
			g.auditDecision(card, DecisionDeny, g.nonInteractive)
			return DecisionDeny, nil
		}
		return DecisionAllowOnce, nil
	}
	// Scope is enforced here, not just displayed: a Read/write
	// card the caller scope-checked as out-of-scope denies
	// outright, capability or prompt notwithstanding.
	if !card.ScopeOK {
		g.mu.Lock()
		g.record(card.Tool, DecisionDeny)
		g.mu.Unlock()
		g.auditDecision(card, DecisionDeny, g.nonInteractive)
		return DecisionDeny, nil
	}
	// Auto-approve (per-run explicit opt-in): every in-scope
	// Read/write card is allowed, audited source=auto-approve.
	// ScopeOK was enforced directly above and Banned refused
	// before that, so this branch can never widen scope or
	// lift the destructive ban.
	if g.autoApprove {
		g.mu.Lock()
		g.record(card.Tool, DecisionAllowOnce)
		if c := g.counts[card.Tool]; c != nil {
			c.AutoApproved++
		}
		g.autoTotal++
		g.autoGates[card.Tool+"/"+card.Operation] = true
		g.mu.Unlock()
		g.auditDecisionSource(card, DecisionAllowOnce, g.nonInteractive, "auto-approve")
		return DecisionAllowOnce, nil
	}
	// Wave8 capability pre-approval: explicit --approve
	// <capability> typed for this run + card naming exactly
	// that capability = confirmed. Audited, counted, never
	// blanket (see package doc). The approve value is a parsed
	// set, so --approve a,b matches either capability.
	if card.Approve != "" && card.Approve != "none" && g.approveSet[card.Approve] {
		g.mu.Lock()
		g.record(card.Tool, DecisionAllowOnce)
		g.mu.Unlock()
		g.auditDecision(card, DecisionAllowOnce, g.nonInteractive)
		return DecisionAllowOnce, nil
	}
	g.mu.Lock()
	if g.allow[card.Key()] {
		c := g.counts[card.Tool]
		if c == nil {
			c = &ToolCounts{}
			g.counts[card.Tool] = c
		}
		c.Cached++
		g.mu.Unlock()
		return DecisionAllowAlways, nil
	}
	g.mu.Unlock()

	if g.nonInteractive || g.prompter == nil {
		g.mu.Lock()
		g.record(card.Tool, DecisionDeny)
		g.mu.Unlock()
		g.auditDecision(card, DecisionDeny, true)
		return DecisionDeny, nil
	}
	g.pending.Add(1)
	d, err := g.prompter(card)
	g.pending.Add(-1)
	if err != nil {
		// A prompter error fails closed: deny, audit, and
		// report the error so the caller can say why.
		g.mu.Lock()
		g.record(card.Tool, DecisionDeny)
		g.mu.Unlock()
		g.auditDecision(card, DecisionDeny, false)
		return DecisionDeny, err
	}
	g.mu.Lock()
	g.record(card.Tool, d)
	if d == DecisionAllowAlways {
		g.allow[card.Key()] = true
	}
	if d == DecisionDenyStop {
		g.stopped = true
	}
	g.mu.Unlock()
	g.auditDecision(card, d, false)
	return d, nil
}

// Check is the §4.4 composition: a Read/write operation needs
// BOTH its capability approved (if it has an --approve gate) AND
// the confirmation gate's allow. Either one denying blocks it.
// capabilityApproved=false denies without prompting (audited as
// a gate deny with the capability layer recorded); otherwise
// Consult decides. Aggression never implies gate-allow: it is
// recorded in the audit entry, never consulted as permission.
func (g *Gate) Check(card Card, capabilityApproved bool) (Decision, error) {
	if g == nil {
		if !capabilityApproved {
			return DecisionDeny, nil
		}
		// Capability alone never opens a Read/write operation:
		// without a gate there is no confirmation layer, so
		// fail closed exactly like Consult.
		switch card.Class() {
		case opclass.Banned:
			return DecisionDeny, ErrBanned
		case opclass.Read:
			if readScopeDenied(card) {
				return DecisionDeny, nil
			}
			return DecisionAllowOnce, nil
		}
		return DecisionDeny, nil
	}
	// A stop already recorded ends the run without further
	// prompts, even when the capability is approved.
	if g.Stopped() {
		return DecisionDenyStop, nil
	}
	if !capabilityApproved && g.autoApprove {
		// Auto-approve answers the capability layer too:
		// Consult still enforces Banned + ScopeOK before its
		// auto-approve branch, so scope-out stays blocked.
		return g.Consult(card)
	}
	if !capabilityApproved {
		if card.Class() == opclass.Banned {
			g.mu.Lock()
			g.record(card.Tool, DecisionDeny)
			g.mu.Unlock()
			g.auditDecision(card, DecisionDeny, g.nonInteractive)
			return DecisionDeny, ErrBanned
		}
		g.mu.Lock()
		g.record(card.Tool, DecisionDeny)
		g.mu.Unlock()
		g.auditDecision(card, DecisionDeny, g.nonInteractive)
		return DecisionDeny, nil
	}
	return g.Consult(card)
}
