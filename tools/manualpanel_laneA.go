package tools

// Manual panel core (Lane A, 22 Dec 2026 user order): every
// gate=manual flow (38 flows / 26 tools in the post-delete seed;
// combine2 census 22 Dec 2026: offline-artifact 12,
// gui-interactive 6, evidence-capture 5, exploitation 4,
// raw-socket 4, superseded 4, internal 1, missing-binary 1,
// person-osint 1; runnable 18, task-card 20, sensitive 1) gets an
// operator window in the TUI — what it is, why it is manual,
// exact scope-bound steps, run (runnable subset only) or
// evidence import, and a journal/report row. This file is the
// pure logic; tui/manual_panel_laneA.go is the window.
//
// Safety shape, inherited from flowmanual_laneE.go doctrine:
//   - terminal-manual classes (credential dumping, exploitation,
//     poisoning, internal-network, person-OSINT, cloud-account,
//     raw-socket, credential bruteforce) are task cards only:
//     the panel NEVER executes them, and their templates never
//     embed the hunt target — own account / own artifact only,
//     behind a typed OWN confirmation.
//   - scope guard is a predicate injected by the caller (the
//     TUI passes core.Scope.HostAllowed; tools must not import
//     core). Nil predicate = fail closed. An out-of-scope
//     target generates NO command at all.
//   - runnable subset = offline-artifact + diagnostic-evidence
//     only, argv built token-wise (never a shell), exact argv
//     shown to the operator before launch, destructive tokens
//     and shell metacharacters rejected in every input field.
//   - import goes through ImportManualFlowOutput
//     (parseManualImport: secret lines hash-only, Context
//     records, never auto coverage) and appends an audit row
//     to <runDir>/manual-tasks.jsonl. Empty evidence is
//     degraded, never done. Skip requires a named reason.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core/procguard"
)

// ManualTasksFile is the append-only journal/audit file for
// manual-panel actions inside a run dir. The report bundle
// copies it to journal/manual-tasks.jsonl.
const ManualTasksFile = "manual-tasks.jsonl"

// Manual task statuses (latest journal row per flow wins).
const (
	ManualStatusPending = "pending"
	ManualStatusRunning = "running"
	ManualStatusDone    = "done"
	ManualStatusSkipped = "skipped"
)

// ManualPanelEntry is one manual flow as the panel shows it.
type ManualPanelEntry struct {
	Tool           string
	Flow           ToolFlow
	ReasonHead     string // ManualReason before ":"
	Class          string // ManualFlowClass bucket
	NextAction     string
	Sensitive      bool // credential / person-OSINT: extra confirm
	OwnAccountOnly bool // own account/device/artifact warning
	Runnable       bool // panel may execute (offline/diagnostic only)
}

func reasonHead(reason string) string {
	if i := strings.Index(reason, ":"); i > 0 {
		return reason[:i]
	}
	return reason
}

// ManualPanelEntries lists every gate=manual flow in the
// registry, sorted by tool then flow id (stable panel order).
func ManualPanelEntries(reg *FlowRegistry) []ManualPanelEntry {
	if reg == nil {
		return nil
	}
	var out []ManualPanelEntry
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.Gate != FlowGateManual {
				continue
			}
			head := reasonHead(f.ManualReason)
			class := ManualFlowClass(set.Tool, f)
			e := ManualPanelEntry{
				Tool: set.Tool, Flow: f, ReasonHead: head,
				Class: class, NextAction: ManualFlowNextAction(set.Tool, f),
			}
			switch head {
			case "credential-dumping", "credential-bruteforce", "person-osint-privacy":
				e.Sensitive = true
				e.OwnAccountOnly = true
			case "cloud-account-owner", "internal-network-only",
				"exploitation-framework", "poisoning-mitm", "raw-socket-admin":
				e.OwnAccountOnly = true
			}
			e.Runnable = class == ManualClassOffline || class == ManualClassDiagnostic
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Flow.ID < out[j].Flow.ID
	})
	return out
}

// ManualReasonCounts is reason-head -> flow count, for the
// panel filter chips. Sum always equals len(entries).
func ManualReasonCounts(entries []ManualPanelEntry) map[string]int {
	out := map[string]int{}
	for _, e := range entries {
		out[e.ReasonHead]++
	}
	return out
}

// FilterManualPanel applies the reason filter ("" = all) and a
// case-insensitive substring search over tool/flow/title/reason.
func FilterManualPanel(entries []ManualPanelEntry, query, reason string) []ManualPanelEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []ManualPanelEntry
	for _, e := range entries {
		if reason != "" && e.ReasonHead != reason {
			continue
		}
		if q != "" {
			hay := strings.ToLower(e.Tool + " " + e.Flow.ID + " " + e.Flow.Title + " " + e.Flow.ManualReason + " " + e.Class)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// ManualSteps is the exact operator procedure per class. Steps
// are instructions for the human; only Runnable entries also
// get a panel-executable argv (ManualArgv).
func ManualSteps(e ManualPanelEntry) []string {
	common := []string{
		"1. Confirm the target/artifact is inside the authorised scope (scope.yaml) and is your own account, device or staged artifact where the warning says so.",
	}
	switch e.Class {
	case ManualClassTerminal:
		return append(common,
			"2. Task card only: SHIKARI never runs this flow. Run "+e.Tool+" yourself, outside hunt automation, only where scope and program rules allow it.",
			"3. Keep output minimal: counts, hashes and masked identifiers. Never paste raw secrets or another person's data.",
			"4. Import the evidence here (i = file, p = paste). Secret-bearing lines are stored hash-only.",
			"5. Or skip with a named reason (s) so the report row is honest, never silent.")
	case ManualClassGUI:
		return append(common,
			"2. Launch "+e.Tool+" yourself (GUI/proxy, human in loop) against the in-scope target only.",
			"3. Export the evidence (request/response summary, session capture hash-only).",
			"4. Import the exported evidence here (i = file, p = paste).",
			"5. Or skip with a named reason (s).")
	case ManualClassOffline:
		return append(common,
			"2. Stage your own artifact (capture/file from your own device or account) and put its path in the artifact field.",
			"3. Run from the panel (r) — exact argv is shown first — or run the shown command yourself.",
			"4. Output is parsed by manual-import and journalled; or import a saved output file (i/p).",
			"5. Or skip with a named reason (s).")
	case ManualClassDiagnostic:
		return append(common,
			"2. Single-probe diagnostic against the in-scope target only; keep it to one benign probe.",
			"3. Run from the panel (r) — exact argv is shown first — or run the shown command yourself.",
			"4. Output is parsed by manual-import and journalled; or import a saved output file (i/p).",
			"5. Or skip with a named reason (s).")
	case ManualClassSuperseded:
		return append(common,
			"2. Do not run "+e.Tool+" for this flow: it is superseded by "+e.Flow.SupersededBy+".",
			"3. That superseding flow is the work path; skip this card with that reason (s), or import evidence if you already ran it manually.")
	case ManualClassMissingBin:
		return append(common,
			"2. Install/verify the "+e.Tool+" binary via tools setup (:tools), then re-check this card.",
			"3. Until the binary exists this stays a setup task: import evidence if you ran it elsewhere, or skip with a named reason (s).")
	default:
		return append(common,
			"2. Manual reason has no class; fix the seed before any claim. Import evidence or skip with a named reason (s).")
	}
}

// ManualInputs are the panel's editable fields.
type ManualInputs struct {
	Target   string // host or URL; must be in scope when set
	Artifact string // staged own-artifact path (offline flows)
}

// destructiveTokens may never appear in a generated command or
// an input field. The panel is read/evidence-only.
var destructiveTokens = []string{
	"rm -rf", "mkfs", "shutdown", "reboot", "dd if=", ":(){",
	"--force", "format ", "del /", "rd /s", "wipe", "shred",
}

func validateManualField(name, v string) error {
	if strings.HasPrefix(strings.TrimSpace(v), "-") {
		return fmt.Errorf("%s starts with '-': flag injection rejected", name)
	}
	if strings.ContainsAny(v, ";|&$`<>\\\n\r\"'") {
		return fmt.Errorf("%s contains shell metacharacters; rejected", name)
	}
	low := strings.ToLower(v)
	for _, tok := range destructiveTokens {
		if strings.Contains(low, tok) {
			return fmt.Errorf("%s contains destructive token %q; rejected", name, tok)
		}
	}
	return nil
}

// manualTargetHost extracts the host from a host or URL input.
func manualTargetHost(target string) string {
	h := strings.TrimSpace(strings.ToLower(target))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if i := strings.IndexAny(h, "/:?#"); i >= 0 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// checkManualScope is the scope guard every command/run/import
// passes first. Fail closed: no predicate, no command. A set
// target outside scope blocks generation entirely — the panel
// is bound to the hunt's authorised scope.
func checkManualScope(in ManualInputs, hostAllowed func(string) bool) error {
	if hostAllowed == nil {
		return fmt.Errorf("no scope loaded: fail closed, no command generated")
	}
	if err := validateManualField("target", in.Target); err != nil {
		return err
	}
	if err := validateManualField("artifact", in.Artifact); err != nil {
		return err
	}
	if strings.TrimSpace(in.Target) != "" {
		host := manualTargetHost(in.Target)
		if host == "" || !hostAllowed(host) {
			return fmt.Errorf("target %q is out of scope: no command generated", in.Target)
		}
	}
	return nil
}

// ManualCommand renders the scope-bound command/task-card text
// for one entry. Sensitive entries need confirmed=true (the
// panel's typed OWN confirmation) and never embed the target.
// OOS or unconfirmed returns "" plus a named error.
func ManualCommand(e ManualPanelEntry, in ManualInputs, hostAllowed func(string) bool, confirmed bool) (string, error) {
	if err := checkManualScope(in, hostAllowed); err != nil {
		return "", err
	}
	if e.Sensitive && !confirmed {
		return "", fmt.Errorf("sensitive flow (%s): type OWN to confirm own-account/own-artifact use first", e.ReasonHead)
	}
	target := manualTargetHost(in.Target)
	artifact := strings.TrimSpace(in.Artifact)
	if artifact == "" {
		artifact = "<staged-own-artifact>"
	}
	switch e.Class {
	case ManualClassOffline:
		return e.Tool + " " + artifact, nil
	case ManualClassDiagnostic:
		if target == "" {
			return "", fmt.Errorf("diagnostic flow needs an in-scope target")
		}
		return e.Tool + " " + target, nil
	case ManualClassGUI:
		if target == "" {
			return "", fmt.Errorf("GUI flow needs an in-scope target")
		}
		return "launch " + e.Tool + " manually (GUI/proxy) against " + target + "; export evidence, then import here", nil
	case ManualClassSuperseded:
		return "do not run: superseded by " + e.Flow.SupersededBy, nil
	case ManualClassMissingBin:
		return "install/verify " + e.Tool + " via :tools first, then re-check this card", nil
	default: // terminal-manual task card: own artifact/account only
		return e.Tool + " <own-artifact-or-own-account>  # task card only: run yourself outside hunt automation; import evidence here", nil
	}
}

// ManualArgv builds the executable argv for a Runnable entry.
// Token-wise, never a shell. Non-runnable entries have no argv.
func ManualArgv(e ManualPanelEntry, in ManualInputs, hostAllowed func(string) bool, confirmed bool) ([]string, error) {
	if !e.Runnable {
		return nil, fmt.Errorf("%s is %s (%s): task card only, the panel never runs it", e.Flow.ID, e.Class, e.ReasonHead)
	}
	if _, err := ManualCommand(e, in, hostAllowed, confirmed); err != nil {
		return nil, err
	}
	switch e.Class {
	case ManualClassOffline:
		if strings.TrimSpace(in.Artifact) == "" {
			return nil, fmt.Errorf("offline flow needs a staged artifact path")
		}
		return []string{e.Tool, strings.TrimSpace(in.Artifact)}, nil
	case ManualClassDiagnostic:
		return []string{e.Tool, manualTargetHost(in.Target)}, nil
	}
	return nil, fmt.Errorf("%s has no panel argv", e.Flow.ID)
}

// ManualRunTimeout bounds one panel run; output is capped.
const (
	ManualRunTimeout = 120 * time.Second
	manualOutputCap  = 256 << 10
)

// RunManualTask executes a Runnable entry's argv (binary via
// Resolve, no shell) and returns capped combined output. The
// caller imports the output through ImportManualEvidence so
// parsing/journal rules stay identical to manual import.
func RunManualTask(ctx context.Context, e ManualPanelEntry, in ManualInputs, hostAllowed func(string) bool, confirmed bool) (string, error) {
	argv, err := ManualArgv(e, in, hostAllowed, confirmed)
	if err != nil {
		return "", err
	}
	bin, _, ok := Resolve(argv[0])
	if !ok {
		return "", fmt.Errorf("%s binary not found: install via :tools or run manually and import", argv[0])
	}
	ctx, cancel := context.WithTimeout(ctx, ManualRunTimeout)
	defer cancel()
	// Deepwave: CombinedOutput loaded ALL output into RAM
	// and capped afterwards (jhootha cap -- a chatty tool
	// could OOM the TUI). Stream into a capped buffer that
	// discards past the cap, WaitDelay bounds the pipe wait,
	// procguard kills the tree on timeout.
	cmd := exec.CommandContext(ctx, bin, argv[1:]...)
	cmd.WaitDelay = 5 * time.Second
	buf := &cappedBuffer{cap: manualOutputCap}
	cmd.Stdout = buf
	cmd.Stderr = buf
	runErr := procguard.RunContext(cmd)
	out := buf.Bytes()
	if runErr != nil {
		return string(out), fmt.Errorf("%s exited: %w", argv[0], runErr)
	}
	return string(out), nil
}

// ManualTaskRecord is one journal/audit row. Detail never
// carries raw evidence or secrets (counts + named reasons).
type ManualTaskRecord struct {
	TS      string `json:"ts"`
	FlowID  string `json:"flow_id"`
	Tool    string `json:"tool"`
	Reason  string `json:"reason"`
	Class   string `json:"class"`
	Status  string `json:"status"` // pending|running|done|skipped
	Action  string `json:"action"` // run|import|import-degraded|skip|confirm
	Detail  string `json:"detail,omitempty"`
	Records int    `json:"records,omitempty"`
	Actor   string `json:"actor"`
}

// AppendManualTaskRecord appends one row to the run dir's
// manual journal (0600, append-only).
func AppendManualTaskRecord(runDir string, rec ManualTaskRecord) error {
	if strings.TrimSpace(runDir) == "" {
		return fmt.Errorf("no run dir: manual journal unavailable")
	}
	if rec.TS == "" {
		rec.TS = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.Actor == "" {
		rec.Actor = "operator"
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, ManualTasksFile),
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

func recordFor(e ManualPanelEntry, status, action, detail, actor string, records int) ManualTaskRecord {
	return ManualTaskRecord{
		FlowID: e.Flow.ID, Tool: e.Tool, Reason: e.Flow.ManualReason,
		Class: e.Class, Status: status, Action: action,
		Detail: detail, Records: records, Actor: actor,
	}
}

// LoadManualTaskStates returns the latest row per flow id.
// Missing/corrupt journal = empty map (all pending), never an
// error the panel must die on; corrupt lines are skipped.
func LoadManualTaskStates(runDir string) map[string]ManualTaskRecord {
	out := map[string]ManualTaskRecord{}
	data, err := os.ReadFile(filepath.Join(runDir, ManualTasksFile))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec ManualTaskRecord
		if json.Unmarshal([]byte(line), &rec) == nil && rec.FlowID != "" {
			out[rec.FlowID] = rec
		}
	}
	return out
}

// ImportManualEvidence parses operator evidence through the
// manual-import parser and journals the outcome. Done only
// when records exist; empty/no-record evidence is journalled
// as import-degraded and the flow stays pending.
func ImportManualEvidence(runDir string, e ManualPanelEntry, raw, actor string) (FlowParseResult, error) {
	res := ImportManualFlowOutput(e.Tool, e.Flow, raw)
	if res.Status == FlowParseManualImported && len(res.Records) > 0 {
		err := AppendManualTaskRecord(runDir, recordFor(e, ManualStatusDone, "import",
			"manual-import: "+res.GapReason, actor, len(res.Records)))
		return res, err
	}
	err := AppendManualTaskRecord(runDir, recordFor(e, ManualStatusPending, "import-degraded",
		res.Status+": "+res.GapReason, actor, 0))
	return res, err
}

// SkipManualTask journals a skip. A reason is mandatory: a
// silent skip is exactly what the manual accounting forbids.
func SkipManualTask(runDir string, e ManualPanelEntry, reason, actor string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fmt.Errorf("skip needs a named reason")
	}
	return AppendManualTaskRecord(runDir, recordFor(e, ManualStatusSkipped, "skip", reason, actor, 0))
}

// MarkManualRunning journals the running state before a panel
// run launches, so a crash mid-run still leaves an honest row.
func MarkManualRunning(runDir string, e ManualPanelEntry, argv []string, actor string) error {
	return AppendManualTaskRecord(runDir, recordFor(e, ManualStatusRunning, "run",
		"argv: "+strings.Join(argv, " "), actor, 0))
}

// ManualReportLines summarises the journal for the report:
// distinct flows by latest status, never event totals.
func ManualReportLines(runDir string) []string {
	states := LoadManualTaskStates(runDir)
	counts := map[string]int{}
	for _, rec := range states {
		counts[rec.Status]++
	}
	lines := []string{fmt.Sprintf(
		"manual tasks: %d distinct flow(s) touched — done %d, skipped %d, running %d, pending %d (journal: %s)",
		len(states), counts[ManualStatusDone], counts[ManualStatusSkipped],
		counts[ManualStatusRunning], counts[ManualStatusPending], ManualTasksFile)}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := states[id]
		lines = append(lines, fmt.Sprintf("  %s [%s] %s — %s", id, rec.Status, rec.Action, rec.Detail))
	}
	return lines
}

// cappedBuffer keeps at most cap bytes and discards the
// rest, always reporting a full write so the child never
// blocks on a full pipe.
type cappedBuffer struct {
	buf bytes.Buffer
	cap int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.cap - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }
