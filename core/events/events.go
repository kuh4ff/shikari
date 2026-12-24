// Package events is the plan/83 live event stream: an append-only
// JSONL log (<scan dir>/events.jsonl) that the core writes AS things
// happen, and the TUI tails. One event per line, one line per fact:
// tool runs (argv + exit code), hunter fire, payload probes
// (generator + param + file:line ref — never the payload text),
// every HTTP request the client sends (method + redacted URL +
// status + ms — never headers or bodies), phase changes, validate
// verdicts, correlate rule hits.
//
// Writes are unbuffered line writes under a mutex: the request rate
// is limiter-capped (~5/s), so a write per event is cheap, and the
// TUI sees each event within one poll tick. No fsync per event;
// Close syncs. Callers pass already-redacted values (core.Redact);
// this package only truncates URLs.
//
// The current emitter is process-wide (commands set it per phase);
// Emit is a no-op when none is set, so plain CLI runs, library use
// and unit tests are unaffected.
package events

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FileName is the event log name inside a scan/session directory.
const FileName = "events.jsonl"

// MaxURLLen caps the URL stored in an event (payload values make
// probe URLs long; the full URL stays in the candidate proof).
const MaxURLLen = 200

// Event types.
const (
	TypeToolStart       = "tool_start"
	TypeToolDone        = "tool_done"
	TypeHunterStart     = "hunter_start"
	TypeHunterDone      = "hunter_done"
	TypeModuleDone      = "module_done"
	TypeAltflowDone     = "altflow_done"
	TypePayloadSent     = "payload_sent"
	TypeRequestSent     = "request_sent"
	TypePhase           = "phase_change"
	TypeValidateVerdict = "validate_verdict"
	TypeCorrelateRule   = "correlate_rule"
	TypeStepHeartbeat   = "step_heartbeat"
	TypeWAFBypass       = "waf_bypass"
	// Brain v2 Phase C (C4, DESIGN.md §7.1): the strategy
	// live-update channel. strategy_selected fires at Select
	// time (every engine call site); strategy_outcome fires
	// at record time (recordStrategyOutcome / emitVerdict).
	TypeStrategySelected = "strategy_selected"
	TypeStrategyOutcome  = "strategy_outcome"
	// Resilience Phase C (C1, DESIGN.md §1.6): a proxy
	// rotation. ProxyRotated builds it (Item = to-host,
	// Detail = "p1 -> p2 (reason, target-type)", Verdict =
	// reason). Emitted by the Pool on every rotation (R1–R5).
	TypeProxyRotated = "proxy_rotated"
	// R1 (DESIGN.md §2.5): the live-interception channel.
	// intercept_started fires once when the proxy starts
	// listening (Item = listen addr, Detail = scope target +
	// CA fingerprint); intercept_recorded fires in aggregate
	// every 25 recorded requests (count + in-scope host set,
	// never per-request); replay_done fires once per replay
	// batch (Item = batch id, Detail = verdict counts).
	TypeInterceptStarted  = "intercept_started"
	TypeInterceptRecorded = "intercept_recorded"
	TypeReplayDone        = "replay_done"
	// R6 (DESIGN.md §2.5): the headless-browser capture
	// channel. browser_captured fires once when a browse run
	// finishes (Item = request count, Detail = routes / sinks
	// / JS-endpoint counts). Never per-request: the event
	// stream is not a second copy of the traffic.
	TypeBrowserCaptured = "browser_captured"
	// R4 (DESIGN.md §2.5): the differential channel.
	// diff_candidate fires once per two-signal-confirmed
	// differential candidate (Item = kind, Detail = endpoint
	// + evidence ref, Verdict = "confirmed"). No bodies, no
	// payload text, no session values — the evidence lives in
	// the run dir (diff-candidates.md).
	TypeDiffCandidate = "diff_candidate"
	// R8 (DESIGN.md §2.5): one API-surface finding
	// (GraphQL per-field authz, mass assignment, version
	// diff, REST trust confusion). Emitted by the api
	// engine per finding — never per probe. Item = kind,
	// Detail = endpoint + evidence ref, Verdict =
	// "confirmed" / "needs-review".
	TypeAPIFinding = "api_finding"
	// R2 (DESIGN.md §2.5): one BOLA/BFLA candidate (endpoint,
	// accounts, verdict, evidence ref). Emitted by the authz
	// driver per candidate — never per replay row.
	TypeAuthzCandidate = "authz_candidate"
	// R3 (DESIGN.md §2.5): one flow deviation (step-skip /
	// out-of-order / replay deviation). Emitted by the flow
	// engine per candidate — never per replay row.
	TypeFlowDeviation = "flow_deviation"
	// R5 (DESIGN.md §2.5): one race round verdict
	// (race-won / race-lost / inconclusive). Emitted by the
	// race engine per round — never per request.
	TypeRaceResult = "race_result"
	// R7 (DESIGN.md §2.5): the planner lifecycle.
	// hypothesis_planned fires once per hypothesis when a
	// plan is generated or consumed (Item = hypothesis id,
	// Detail = endpoint + class + engine, Verdict = "open");
	// hypothesis_closed fires when a hypothesis leaves open
	// (Item = hypothesis id, Verdict = the closing status:
	// "confirmed" / "falsified" / "deferred-by-memory",
	// Detail = the reason). No bodies, no payload text, no
	// session values.
	TypeHypothesisPlanned = "hypothesis_planned"
	TypeHypothesisClosed  = "hypothesis_closed"
)

// Event is one line of events.jsonl. Only the fields a type needs
// are set (omitempty); Status is an HTTP status for request_sent
// and payload_sent, Exit is a tool exit code for tool_done.
type Event struct {
	Ts        time.Time `json:"ts"`
	Type      string    `json:"type"`
	Step      string    `json:"step,omitempty"`
	Item      string    `json:"item,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Method    string    `json:"method,omitempty"`
	URL       string    `json:"url,omitempty"`
	Status    int       `json:"status,omitempty"`
	Ms        int64     `json:"ms,omitempty"`
	Probes    int       `json:"probes,omitempty"`
	Generator string    `json:"generator,omitempty"`
	Param     string    `json:"param,omitempty"`
	Ref       string    `json:"ref,omitempty"`
	Encoding  string    `json:"encoding,omitempty"`
	Argv      []string  `json:"argv,omitempty"`
	Exit      *int      `json:"exit,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	Verdict   string    `json:"verdict,omitempty"`
	// HistorySource is the strategy-history lookup rule that
	// supplied the selection ("exact" / "same-type" /
	// "cross-type" / "none", Phase C §6.3). Only the
	// strategy_selected event sets it; omitempty keeps every
	// older event line readable.
	HistorySource string `json:"history_source,omitempty"`
	// Reason (Lane A, 19 Dec 2026) is the human/machine reason
	// behind a strategy_outcome (skip taxonomy code + detail,
	// error line, degraded note), redacted by the caller and
	// capped at MaxReasonLen here. Before this, a skipped
	// tool's event carried only "hash - skipped" and the real
	// reason (tool-missing etc.) never reached the report.
	// omitempty keeps every older event line readable; the
	// events.jsonl format itself is unchanged.
	Reason string `json:"reason,omitempty"`
}

// MaxReasonLen caps Event.Reason (characters, not bytes).
const MaxReasonLen = 200

// CapReason truncates a reason to MaxReasonLen runes and
// strips control characters / newlines so one event stays one
// line of plain text. Callers redact secrets first
// (core.Redact); this package cannot import core (cycle).
func CapReason(r string) string {
	r = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, strings.TrimSpace(r))
	runes := []rune(r)
	if len(runes) > MaxReasonLen {
		r = string(runes[:MaxReasonLen])
	}
	return strings.TrimSpace(r)
}

// TruncateURL cuts a (redacted) URL to MaxURLLen characters.
func TruncateURL(u string) string {
	if len(u) <= MaxURLLen {
		return u
	}
	return u[:MaxURLLen] + "…(truncated)"
}

// Phase builds a phase_change event: step is the pipeline phase
// (discover, hunt, validate, report, correlate), status is
// "running" / "done" / "skipped", detail carries the counts.
func Phase(step, item, status, detail string) Event {
	return Event{Type: TypePhase, Step: step, Item: item, Detail: detail, Verdict: status}
}

// HunterStart builds a hunter_start event for one hunt module.
func HunterStart(module string) Event {
	return Event{Type: TypeHunterStart, Step: "hunt", Item: module}
}

// HunterDone builds a hunter_done event: newCands is how many
// candidates the module added, ran is false when it was skipped
// (missing approval/input).
func HunterDone(module string, newCands int, ran bool, ms int64) Event {
	return HunterResult(module, newCands, ran, ms, "")
}

// HunterResult is HunterDone with a reason (plan/84): for a skipped
// hunter the Detail carries exactly why it could not run (no sink /
// no params / no sessions / no collaborator / env missing / approval
// missing), so the live screen's hunters board can show the brain
// line. For a hunter that ran, a non-empty reason is appended after
// the count. id is the hunter ID (H01, BC07, PSW03) or the module
// slug when the hunter has no separate ID.
// ModuleResult is the module-level completion event
// (module_done). It is NOT a hunter_done: counting it as one
// inflated distinct hunters above the registry (164 events /
// 127 distinct / 121 registry). One layer, one event type.
func ModuleResult(module string, newCands int, ran bool, ms int64, reason string) Event {
	e := HunterResult(module, newCands, ran, ms, reason)
	e.Type = TypeModuleDone
	return e
}

// AltflowResult is the alternate-flow completion event
// (altflow_done), likewise never a hunter_done.
func AltflowResult(id string, ran bool, detail string) Event {
	e := HunterResult(id, 0, ran, 0, detail)
	e.Type = TypeAltflowDone
	return e
}

func HunterResult(id string, newCands int, ran bool, ms int64, reason string) Event {
	verdict := "done"
	if !ran {
		verdict = "skipped"
	}
	detail := fmt.Sprintf("%d new candidate(s)", newCands)
	if reason != "" {
		if ran {
			detail = detail + " - " + reason
		} else {
			detail = reason
		}
	}
	return Event{Type: TypeHunterDone, Step: "hunt", Item: id,
		Detail: detail, Ms: ms, Verdict: verdict}
}

// ToolStart builds a tool_start event: argv[0] is the tool name.
// redactArgv masks secret-bearing argv values before they reach
// the journal (batch10): -H/--header values (nuclei auth header),
// script payloads (bxss OAST marker/token), Authorization/Cookie
// strings anywhere.
func redactArgv(argv []string) []string {
	out := append([]string{}, argv...)
	for i, tok := range out {
		low := strings.ToLower(tok)
		if (tok == "-H" || tok == "--header") && i+1 < len(out) {
			out[i+1] = "[redacted-header]"
		}
		if strings.Contains(low, "<script") || strings.Contains(low, "authorization:") || strings.Contains(low, "cookie:") || strings.Contains(low, "bearer ") {
			out[i] = "[redacted]"
		}
	}
	return out
}

func ToolStart(argv []string) Event {
	item := ""
	if len(argv) > 0 {
		item = argv[0]
	}
	return Event{Type: TypeToolStart, Step: currentStep(), Item: item, Argv: redactArgv(argv)}
}

// ToolDone builds a tool_done event: exit is the process exit code
// (-1 when unknown, e.g. timeout kill).
func ToolDone(argv []string, exit int, ms int64, note string) Event {
	item := ""
	if len(argv) > 0 {
		item = argv[0]
	}
	return Event{Type: TypeToolDone, Step: currentStep(), Item: item,
		Argv: redactArgv(argv), Exit: &exit, Ms: ms, Detail: note}
}

// Request builds a request_sent event. url must already be redacted
// by the caller; it is truncated here.
func Request(method, url string, status int, ms int64) Event {
	return Event{Type: TypeRequestSent, Step: currentStep(),
		Method: method, URL: TruncateURL(url), Status: status, Ms: ms}
}

// Payload builds a payload_sent event. url must already be redacted
// by the caller; it is truncated here. The payload text is never
// stored — ref carries its provenance (file:line or magic:<class>).
func Payload(generator, param, ref, encoding, url string, status int, ms int64) Event {
	return Event{Type: TypePayloadSent, Step: "hunt", Generator: generator,
		Param: param, Ref: ref, Encoding: encoding,
		URL: TruncateURL(url), Status: status, Ms: ms}
}

// Verdict builds a validate_verdict event: verdict is "confirmed"
// or "rejected", reason is the (redacted) rejection reason.
func Verdict(step, id, verdict, reason string) Event {
	return Event{Type: TypeValidateVerdict, Step: step, Item: id, Verdict: verdict, Detail: reason}
}

// Rule builds a correlate_rule event: rule is the rule id (R1–R12),
// detail is the rule title + reason.
func Rule(step, rule, detail string) Event {
	return Event{Type: TypeCorrelateRule, Step: step, Rule: rule, Detail: detail}
}

// Heartbeat builds a step_heartbeat event (Resilience Phase
// A): the watchdog's liveness record - last probe time,
// probes sent, current sub-step. A heartbeat with a stale
// lastProbe IS the stuck signal (the step is alive but
// making no progress).
func Heartbeat(step, item string, probes int, subStep string, lastProbe time.Time) Event {
	// Lane H1 P7: labelled progress, not probe -- steps that
	// send no payload probes (external-tools) still make
	// progress, and "last probe" froze at the previous step.
	last := "no progress yet"
	if !lastProbe.IsZero() {
		last = "last progress " + lastProbe.Format(time.TimeOnly)
	}
	detail := last
	if subStep != "" {
		detail = subStep + " · " + last
	}
	return Event{Type: TypeStepHeartbeat, Step: step, Item: item, Detail: detail, Probes: probes}
}

// WAFBypass builds a waf_bypass event (Resilience Phase B):
// one bypass attempt on a pilot hunter. tool is the pilot
// ("sqli-deep" / "xss-deep"), point is the injectable point
// (target + param, redacted), variant is the bypass variant
// tried ("double-encode", "browser-ua", "retry-same", ...),
// signal is the WAF classification of the response the
// variant produced, outcome is "worked" (the response is
// no longer blocked) or "blocked" (still blocked) or
// "challenge" (JS challenge, 0 retries). status is the HTTP
// status the variant produced (0 when the send failed). The
// payload text is never stored — only the variant id.
func WAFBypass(tool, point, variant, signal, outcome string, status int) Event {
	return Event{Type: TypeWAFBypass, Step: "hunt", Item: tool,
		Detail: fmt.Sprintf("%s: %s -> %s (%s)", point, variant, outcome, signal),
		Status: status, Verdict: outcome}
}

// ProxyRotated builds a proxy_rotated event (Resilience Phase
// C, C1, DESIGN.md §1.6): one proxy rotation, R1–R5. from/to
// are redacted hosts ("" when direct is one side — direct→proxy
// or proxy→direct); reason is one of the closed set
// (rotate-every / rate-limit / ip-reputation / transport-error
// / health-check) and is also the Verdict, so the TUI can count
// it; targetType is the target class ("unknown" when the
// rotation path does not know it). No credentials ever appear:
// hosts only, never userinfo or full URLs.
func ProxyRotated(from, to, reason, targetType string) Event {
	return Event{Type: TypeProxyRotated, Step: currentStep(), Item: to,
		Detail:  fmt.Sprintf("%s -> %s (%s, %s)", from, to, reason, targetType),
		Verdict: reason}
}

// InterceptStarted builds an intercept_started event (R1,
// DESIGN.md §2.5): the proxy is listening. addr is the loopback
// listen address; scopeTarget is the scope target; caFP is the
// local CA fingerprint (first 16 hex of the SHA-256 of the DER).
// No credentials ever appear.
func InterceptStarted(addr, scopeTarget, caFP string) Event {
	return Event{Type: TypeInterceptStarted, Step: currentStep(), Item: addr,
		Detail: fmt.Sprintf("scope %s · CA %s", scopeTarget, caFP)}
}

// InterceptRecorded builds an intercept_recorded event (R1,
// DESIGN.md §2.5): an aggregate every 25 recorded requests.
// count is the total recorded so far; hosts is the in-scope
// host set (sorted, comma-joined in Detail). Never per-request:
// a per-request event would duplicate requests.jsonl and leak
// request detail into the event log.
func InterceptRecorded(count int, hosts []string) Event {
	return Event{Type: TypeInterceptRecorded, Step: currentStep(), Item: fmt.Sprintf("%d", count),
		Detail: fmt.Sprintf("%d recorded · %s", count, strings.Join(hosts, ", ")),
		Probes: count}
}

// ReplayDone builds a replay_done event (R1, DESIGN.md §2.5):
// one replay batch finished. batchID is the batch id;
// verdictCounts is "same=3 differs=1 stale-session=0 ..." in
// Detail; Verdict is the first non-same verdict in the batch
// (or "same" when the batch was all-same, "error" when a send
// failed), so the TUI can count it.
func ReplayDone(batchID string, verdictCounts map[string]int, verdict string) Event {
	parts := make([]string, 0, len(verdictCounts))
	for _, v := range []string{"same", "differs", "stale-session", "error", "inconclusive"} {
		if n, ok := verdictCounts[v]; ok && n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", v, n))
		}
	}
	return Event{Type: TypeReplayDone, Step: currentStep(), Item: batchID,
		Detail:  strings.Join(parts, " "),
		Verdict: verdict}
}

// AuthzCandidate builds an authz_candidate event (R2,
// DESIGN.md §2.5): one BOLA/BFLA candidate. endpoint is
// "METHOD /path"; accounts are the two account labels;
// verdict is "bypassed" or "needs-review"; evidenceRef points
// at the replay file + request id. No response bodies, no
// session values — the evidence lives in the run dir.
func AuthzCandidate(endpoint string, accounts []string, verdict, evidenceRef string) Event {
	return Event{Type: TypeAuthzCandidate, Step: currentStep(), Item: endpoint,
		Detail:  fmt.Sprintf("accounts %s · %s", strings.Join(accounts, "/"), evidenceRef),
		Verdict: verdict}
}

// FlowDeviation builds a flow_deviation event (R3,
// DESIGN.md §2.5): one flow-abuse candidate. flowID is the
// learned/declared flow id; kind is the deviation kind
// ("skip" / "order" / "replay" / "lifecycle" / "value");
// verdict is the candidate verdict ("skip-bypassed",
// "order-accepted", "replay-succeeded", "resurrection",
// "revoke-bypassed", "value-persisted"); evidenceRef points
// at the replay file + request id. No response bodies, no
// session values — the evidence lives in the run dir.
func FlowDeviation(flowID, kind, verdict, evidenceRef string) Event {
	return Event{Type: TypeFlowDeviation, Step: currentStep(), Item: flowID,
		Detail:  fmt.Sprintf("%s · %s", kind, evidenceRef),
		Verdict: verdict}
}

// DiffCandidate builds a diff_candidate event (R4, DESIGN.md
// §2.5): one two-signal-confirmed differential candidate. kind
// is the candidate kind (boolean-blind, time-based,
// reflected-xss, stored-xss, hidden-param, cache-poisoning,
// blind-oast); endpoint is the probed URL (redacted, truncated
// by the event writer); verdict is "confirmed"; evidenceRef is
// the run-dir ref (diff-candidates.md#<id>). No bodies, no
// payload text, no session values.
func DiffCandidate(kind, endpoint, verdict, evidenceRef string) Event {
	return Event{Type: TypeDiffCandidate, Step: currentStep(), Item: kind,
		Detail:  fmt.Sprintf("%s · %s", TruncateURL(endpoint), evidenceRef),
		Verdict: verdict}
}

// RaceResult builds a race_result event (R5, DESIGN.md
// §2.5): one race round. operation is the request ID (or
// the "+"-joined list for a TOCTOU round); burst is the
// requests sent in the round; applied is the pre/post state
// delta (count mode: post-pre; debit mode: pre-post);
// verdict is "race-won" / "race-lost" / "inconclusive";
// evidenceRef points at races.jsonl + the round. No
// response bodies, no session values — the evidence lives
// in the run dir.
func RaceResult(operation string, burst, applied int, verdict, evidenceRef string) Event {
	return Event{Type: TypeRaceResult, Step: currentStep(), Item: operation,
		Detail:  fmt.Sprintf("burst %d · applied %d · %s", burst, applied, evidenceRef),
		Verdict: verdict}
}

// R8 (DESIGN.md §2.5): the API-surface channel.
// TypeAPIFinding is defined with the other event types above.
func APIFinding(kind, endpoint, verdict, evidenceRef string) Event {
	return Event{Type: TypeAPIFinding, Step: currentStep(), Item: kind,
		Detail:  fmt.Sprintf("%s · %s", TruncateURL(endpoint), evidenceRef),
		Verdict: verdict}
}

// R7 (DESIGN.md §2.5): the planner lifecycle channel.
// HypothesisPlanned builds a hypothesis_planned event: one
// hypothesis generated or consumed (Item = hypothesis id,
// Detail = endpoint + class + engine, Verdict = "open").
// HypothesisClosed builds a hypothesis_closed event: one
// hypothesis leaving open (Item = hypothesis id, Verdict =
// the closing status, Detail = the reason). No bodies, no
// payload text, no session values — the plan lives in the
// run dir (plan.json).
func HypothesisPlanned(id, endpoint, class, engine string) Event {
	return Event{Type: TypeHypothesisPlanned, Step: currentStep(), Item: id,
		Detail:  fmt.Sprintf("%s · %s · engine %s", TruncateURL(endpoint), class, engine),
		Verdict: "open"}
}

func HypothesisClosed(id, status, reason string) Event {
	return Event{Type: TypeHypothesisClosed, Step: currentStep(), Item: id,
		Detail:  reason,
		Verdict: status}
}

// BrowserCaptured builds a browser_captured event (R6,
// DESIGN.md §2.5): one headless crawl finished. count is the
// total browser rows recorded; routes / sinks / jsEndpoints
// are the distinct counts from the run summary (Detail carries
// the counts, never request detail).
func BrowserCaptured(count, routes, sinks, jsEndpoints int) Event {
	return Event{Type: TypeBrowserCaptured, Step: currentStep(), Item: fmt.Sprintf("%d", count),
		Detail: fmt.Sprintf("%d captured · %d routes · %d sinks · %d js-endpoints", count, routes, sinks, jsEndpoints),
		Probes: count}
}

// StrategySelected builds a strategy_selected event (Brain v2
// Phase C, C4, DESIGN.md §7.1): one engine selection, at Select
// time. tool is the profile name; variants are variant IDs,
// never payload text (the same rule as the payload_sent event,
// which stores a ref, never the payload text); seed is the
// 16-hex selection seed; budgetUsed is ctx.Index+1 and budget
// the per-tool budget; historySource is the lookup rule that
// supplied the history ("exact" / "same-type" / "cross-type" /
// "none"). Verdict stays "" (pending — the outcome arrives
// later as a strategy_outcome event).
func StrategySelected(tool string, variants []string, seed string, budgetUsed, budget int, historySource string) Event {
	return Event{Type: TypeStrategySelected, Step: currentStep(), Item: tool,
		Detail:        fmt.Sprintf("%s · seed %s · budget %d/%d", strings.Join(variants, "+"), seed, budgetUsed, budget),
		HistorySource: historySource}
}

// StrategyOutcome builds a strategy_outcome event (Brain v2
// Phase C, C4, DESIGN.md §7.1): one recorded strategy outcome,
// at record time (recordStrategyOutcome / emitVerdict). tool is
// the profile name; strategyKey is the Strategy.Key() hash,
// shown truncated to 8 hex + "…" (the full key lives in
// strategy.json); outcome is one of the closed outcome set
// ("confirmed" / "empty" / "rejected" / "error" / "skipped")
// and is also the Verdict, so the TUI can count it.
func StrategyOutcome(tool, strategyKey, outcome string) Event {
	return StrategyOutcomeWithReason(tool, strategyKey, outcome, "")
}

// StrategyOutcomeWithReason is StrategyOutcome with the reason
// the outcome happened (Lane A): a skip's taxonomy code, a
// failure's first error line, a degraded run's byte counts.
// The reason lands in the Reason field AND in Detail, so both
// machine readers (field) and humans tailing the log (detail)
// see why -- never a bare "hash - skipped" again. An empty
// reason keeps the old Detail shape byte-for-byte.
func StrategyOutcomeWithReason(tool, strategyKey, outcome, reason string) Event {
	key := strategyKey
	if len(key) > 8 {
		key = key[:8] + "…"
	}
	reason = CapReason(reason)
	detail := fmt.Sprintf("%s · %s", key, outcome)
	if reason != "" {
		detail += " · " + reason
	}
	return Event{Type: TypeStrategyOutcome, Step: currentStep(), Item: tool,
		Detail: detail, Verdict: outcome, Reason: reason}
}

// Emitter appends events to <dir>/events.jsonl, one line per event.
type Emitter struct {
	mu     sync.Mutex
	f      *os.File
	closed bool
}

// Open creates (or opens for append) the event log in dir.
func Open(dir string) (*Emitter, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, FileName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &Emitter{f: f}, nil
}

// Reset drops every event whose Step is NOT in keep (empty keep =
// drop all). It mirrors the checkpoint log's phase-keeping
// (discoverDoneEvents): a fresh hunt keeps the discover-phase
// events and drops hunt/validate/report ones, so the live screen's
// phase history survives a re-run while stale phase events do not.
// Call only at a phase boundary, with no concurrent emits: the
// file is rewritten under the emitter lock.
func (e *Emitter) Reset(keep ...string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("events: emitter closed")
	}
	keepSet := map[string]bool{}
	for _, s := range keep {
		keepSet[s] = true
	}
	path := e.f.Name()
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue // drop corrupt lines on reset
		}
		if keepSet[ev.Step] {
			kept = append(kept, line)
		}
	}
	// Close + rewrite + reopen: O_APPEND writes always land at the
	// end, so a truncate alone would not move the write offset.
	_ = e.f.Close()
	body := ""
	if len(kept) > 0 {
		body = strings.Join(kept, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	e.f = f
	return nil
}

// Emit appends one event line. Nil-safe and closed-safe: a nil
// emitter or a closed one drops the event silently (best-effort —
// an event failure never fails a scan).
func (e *Emitter) Emit(ev Event) {
	if e == nil {
		return
	}
	if ev.Ts.IsZero() {
		ev.Ts = time.Now()
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	_, _ = e.f.Write(append(line, '\n'))
	e.mu.Unlock()
	NoteEvent(ev) // Lane D
}

// Close syncs and closes the log. Further emits are dropped.
func (e *Emitter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	err := e.f.Sync()
	cerr := e.f.Close()
	if err != nil {
		return err
	}
	return cerr
}

// ReadAll reads every event in dir's events.jsonl (nil when the
// file is absent). Corrupt lines are skipped, never fatal.
func ReadAll(dir string) ([]Event, error) {
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return nil, err
	}
	var out []Event
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

// The current emitter + step are process-wide: each command opens
// its emitter, sets it (and its phase) before its work, and closes
// it after. Deep call sites (the HTTP client, the tool runners,
// the payload probers) emit through Emit, which is a no-op when no
// emitter is set.
var (
	current        atomic.Pointer[Emitter]
	currentStepVal atomic.Value // string; unset = ""
)

// SetCurrent installs e as the process-wide emitter (nil clears it).
func SetCurrent(e *Emitter) { current.Store(e) }

// Current returns the process-wide emitter, or nil.
func Current() *Emitter { return current.Load() }

// SetStep records the pipeline phase the current work belongs to
// ("discover", "hunt", "validate", "report", "correlate"). Event
// constructors that do not take a step read it from here.
func SetStep(step string) { currentStepVal.Store(step) }

func currentStep() string {
	if v := currentStepVal.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// Emit writes one event to the current emitter; a no-op when none
// is set. Never panics, never returns an error.
func Emit(ev Event) {
	if e := current.Load(); e != nil {
		e.Emit(ev)
	}
}
