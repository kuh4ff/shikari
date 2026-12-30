package main

// Run journal = report truth (18 Dec 2026 root-cause lane A).
//
// Root cause this fixes: the report bundle was generated from
// partial derived state (findings/candidates/checkpoints) while
// tool evidence lived in three disconnected places --
// toolruns.jsonl (only 2 production runners wrote it),
// events.jsonl tool_done (discovery/external runners that bypass
// capture, e.g. nmap via discovery/runToolCmd), and raw/*.out
// files nobody copied into the bundle. A tool that ran clean
// with zero findings therefore left no report row, logs.pdf
// truncated at 2,000 lines, rejected.json rows ({id,reason} only)
// were dropped by a parser expecting module/title, and the
// scorecard parsed events.jsonl with the checkpoint schema
// (status) while events carry type/verdict/exit -- so real
// hunter/tool rows read as no-signal and validate_verdict
// candidate IDs (EV-...) became fake modules.
//
// Design: ONE append-only run journal. Every tool/hunter
// invocation is one immutable record (core.ToolRun in
// toolruns.jsonl going forward; legacy evidence in events.jsonl /
// checkpoints.jsonl is folded in here at report time, deduped,
// with its evidence gap named). The bundle is generated FROM the
// journal: journal/run-journal.jsonl + journal/registry-
// accounting.json + full log artifacts ship in every bundle and
// are covered by manifest/SHA256SUMS. Counts are computed from
// the journal with distinct-count + dedup stated. All 274
// registry rows (152 catalog tools + 122 hunters) are accounted:
// ran / skipped-why / blocked-why / failed / timeout /
// not-applicable-why / no-record-why. Zero silent absence.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/tools"
)

// journalRecord is one unified run-journal row in the bundle.
type journalRecord struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"` // tool | hunter | checkpoint | phase | verdict
	Name           string   `json:"name"`
	Module         string   `json:"module,omitempty"`
	Status         string   `json:"status"` // done|failed|timeout|skipped|blocked|not-applicable|confirmed|rejected|needs-review
	Reason         string   `json:"reason,omitempty"`
	FlowID         string   `json:"flow_id,omitempty"`
	DecisionReason string   `json:"decision_reason,omitempty"`
	TS             string   `json:"ts,omitempty"`
	Argv           []string `json:"argv,omitempty"`
	ExitCode       *int     `json:"exit_code,omitempty"`
	DurationMS     int64    `json:"duration_ms,omitempty"`
	StdoutBytes    int      `json:"stdout_bytes,omitempty"`
	StdoutSHA256   string   `json:"stdout_sha256,omitempty"`
	Artifact       string   `json:"artifact,omitempty"` // bundle-relative full-output artifact
	ParsedCount    *int     `json:"parsed_count,omitempty"`
	Assets         int      `json:"assets_produced,omitempty"`
	Findings       int      `json:"findings_produced,omitempty"`
	Suppressed     bool     `json:"output_suppressed,omitempty"`
	Source         string   `json:"source"` // toolruns.jsonl | events.jsonl | checkpoints.jsonl
	EvidenceGap    string   `json:"evidence_gap,omitempty"`
	// Outcome marks a strategy_outcome final verdict record:
	// the engine's own last word on a tool (error/degraded/
	// skipped/productive). Registry evidence gives it
	// precedence over a generic tool_done "done" (favirecon
	// error + dalfox probe counted ran in 0.160 because
	// outcomes were never folded into the journal).
	Outcome bool `json:"outcome,omitempty"`
	// Output excerpts (capped at capture, redacted): report.md
	// invocation rows print these inline so tool output is
	// visible without hunting raw/ files.
	StdoutExcerpt string `json:"stdout_excerpt,omitempty"`
	StderrExcerpt string `json:"stderr_excerpt,omitempty"`
	ScopeContext  string `json:"scope_context,omitempty"`
}

// registryRow accounts for exactly one registry row
// (152 catalog tools + 122 hunters = 274 post
// delete-catalog; 244+121=365 tha 0.152 par).
type registryRow struct {
	ID   string `json:"id"`   // tool name or hunter ID (H01/BC01/PSW01)
	Kind string `json:"kind"` // tool | hunter
	Name string `json:"name"`
	// Class is the flow class for tools (web-pipeline /
	// catalog-only / offline-analysis / network / wireless),
	// "hunter" for hunters. Lane B: bina class ke report
	// reader ko pata hi nahi chalta tha tool web hunt me
	// kyun nahi chala.
	Class  string `json:"class"`
	Module string `json:"module,omitempty"`
	Status string `json:"status"` // ran|skipped|blocked|failed|timeout|not-applicable|no-record
	Reason string `json:"reason"`
	// NamedState + NextAction: ek named state aur ek user
	// action har row par, class-aware (catalog_class_laneB.go).
	NamedState string `json:"named_state"`
	NextAction string `json:"next_action"`
	Runs       int    `json:"runs"`
	Candidates int    `json:"candidates"`
	Confirmed  int    `json:"confirmed"`
	Rejected   int    `json:"rejected"`
}

type journalData struct {
	Records      []journalRecord
	ToolRuns     []core.ToolRun
	EventLines   int
	CoverageRecs int
	// ArtifactFiles: bundle relpath -> bytes (full logs, raw
	// tool output, journal files). Covered by manifest hashes.
	ArtifactFiles map[string][]byte
	ArtifactNotes []string
	// Epoch is the current-cycle journal window (NEXT122);
	// nil = purana run bina boundary record, cumulative fold
	// named legacy. Previous-hunt lines registry me nahi
	// gin-te, counts me named alag aate hain.
	Epoch *epochWindow
}

const journalArtifactCap = 64 << 20 // 64 MiB per artifact file

var candidateIDRe = regexp.MustCompile(`^(EV-|CAND-|F-\d|C-\d|R-\d)`)

// loadRunJournal folds every journal source in the run dir into
// unified records. Dedup rule (stated in the report): a
// tool_done event whose tool+argv matches a toolruns.jsonl
// record is the same invocation -- the capture record is
// canonical and the event is not double-counted. An unmatched
// tool_done (runner bypassed capture) still becomes a journal
// row, with the missing-stdout gap named. A tool_start with no
// matching tool_done is a killed/interrupted run, never silent.
func loadRunJournal(runDir string) *journalData {
	j := &journalData{ArtifactFiles: map[string][]byte{}}
	// NEXT122: per-hunt epoch window. Previous-cycle toolruns
	// fold nahi hote -- hunt-1 me ran tool hunt-2 ke registry
	// me bina chale ran nahi dikhega.
	j.Epoch = resolveEpochWindow(runDir)
	toolrunSkip := j.Epoch.epochSkipLines(runDir, "toolruns.jsonl")
	toolrunKeys := map[string]int{} // tool|argv -> unconsumed count
	// 1. Capture records (canonical).
	if data, ok := readRunOrJournalBytes(runDir, "toolruns.jsonl"); ok {
		data = epochSliceLines(data, toolrunSkip)
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var tr core.ToolRun
			if json.Unmarshal([]byte(line), &tr) != nil || tr.Tool == "" {
				continue
			}
			j.ToolRuns = append(j.ToolRuns, tr)
			st := tr.Status
			if st == "" {
				st = inferJournalStatus(tr.ExitCode, tr.Error)
			}
			rec := journalRecord{
				ID: tr.ID, Kind: "tool", Name: redactBundleText(canonicalToolName(tr.Tool)),
				Module: redactBundleText(tr.Module), Status: st,
				Reason: redactBundleText(firstNonEmpty(tr.Reason, tr.Error)),
				FlowID: redactBundleText(tr.FlowID), DecisionReason: redactBundleText(tr.DecisionReason),
				TS: tr.TS, Argv: redactArgvBundle(tr.Argv),
				ExitCode: intPtr(tr.ExitCode), DurationMS: tr.DurationMS,
				StdoutBytes: tr.StdoutBytes, StdoutSHA256: tr.StdoutSHA256,
				ParsedCount: tr.ParsedCount, Source: "toolruns.jsonl",
				StdoutExcerpt: redactBundleText(tr.StdoutExcerpt),
				StderrExcerpt: redactBundleText(tr.StderrExcerpt),
				ScopeContext:  redactBundleText(tr.ScopeContext),
			}
			if tr.StdoutArtifact != "" {
				rec.Artifact = "journal/artifacts/" + filepath.Base(tr.StdoutArtifact)
			}
			if tr.Truncated && tr.StdoutArtifact == "" {
				rec.EvidenceGap = "stdout excerpt truncated at capture cap and no full artifact was written (pre-journal capture)"
			}
			if tr.OutputSuppressed {
				rec.Suppressed = true
				rec.EvidenceGap = "output suppressed at capture (secret-bearing tool): byte counts only, no excerpt/hash by design"
			}
			rec.Assets, rec.Findings = tr.AssetsProduced, tr.FindingsProduced
			j.Records = append(j.Records, rec)
			toolrunKeys[journalDedupKey(tr.Tool, tr.Argv)]++
		}
	}
	// 2. Event stream (legacy/bypass evidence + hunter/phase/verdict).
	type rawEvent struct {
		TS      string   `json:"ts"`
		Type    string   `json:"type"`
		Step    string   `json:"step"`
		Item    string   `json:"item"`
		Detail  string   `json:"detail"`
		Argv    []string `json:"argv"`
		Exit    *int     `json:"exit"`
		Ms      int64    `json:"ms"`
		Verdict string   `json:"verdict"`
		Reason  string   `json:"reason"`
		// checkpoint-schema compat (old fixtures / mixed files)
		Status string `json:"status"`
	}
	starts := map[string]int{}
	var startOrder []string
	if data, ok := readRunOrJournalBytes(runDir, "events.jsonl"); ok {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			j.EventLines++
			var ev rawEvent
			if json.Unmarshal([]byte(line), &ev) != nil {
				continue
			}
			switch ev.Type {
			case "tool_start":
				k := journalDedupKey(ev.Item, ev.Argv)
				if starts[k] == 0 {
					startOrder = append(startOrder, k)
				}
				starts[k]++
			case "tool_done":
				k := journalDedupKey(ev.Item, ev.Argv)
				if starts[k] > 0 {
					starts[k]--
				}
				if toolrunKeys[k] > 0 {
					toolrunKeys[k]-- // same invocation as capture record
					continue
				}
				exit := -1
				if ev.Exit != nil {
					exit = *ev.Exit
				}
				st := inferJournalStatus(exit, ev.Detail)
				detail := ev.Detail
				if isProbeArgvMain(ev.Argv) {
					// Version/help probe is not a scan, in the
					// events fold too (dalfox version+--help
					// counted ran; nikto probe did not -- one
					// rule for every tool).
					st = "skipped"
					detail = "version/help probe only -- not a scan, does not count as ran"
				}
				j.Records = append(j.Records, journalRecord{
					ID: fmt.Sprintf("ev-tool-%04d", len(j.Records)+1), Kind: "tool",
					Name: redactBundleText(ev.Item), Module: redactBundleText(ev.Item),
					Status: st, Reason: redactBundleText(detail), TS: ev.TS,
					Argv: redactArgvBundle(ev.Argv), ExitCode: intPtr(exit),
					DurationMS: ev.Ms, Source: "events.jsonl",
					EvidenceGap: "runner bypassed capture: argv/exit/duration recorded, stdout/stderr not captured (see journal/artifacts raw output if present)",
				})
			case "hunter_done":
				st := "done"
				if ev.Verdict == "skipped" {
					st = "skipped"
				}
				j.Records = append(j.Records, journalRecord{
					ID: fmt.Sprintf("ev-hunter-%04d", len(j.Records)+1), Kind: "hunter",
					Name: redactBundleText(ev.Item), Module: redactBundleText(ev.Item),
					Status: st, Reason: redactBundleText(ev.Detail), TS: ev.TS,
					DurationMS: ev.Ms, Source: "events.jsonl",
				})
			case "altflow_done":
				// NEXT17: alternate-flow completion was silently
				// dropped here -- the switch had no altflow_done
				// case, so 43 alternate-ran hunters (NEXT16B lab)
				// never reached the registry: 25 of them read
				// skipped/starved/other-command/blocked although
				// the alternate arm consumed real inventory and
				// benign probes, and degraded:partial was 0.
				// Lane J3's fold assumed altflow records arrive
				// as hunter records; they arrive as their own
				// event type by design (never a hunter_done, so
				// distinct-hunter counting cannot inflate).
				// Fold ONLY a consumed alternate (verdict done +
				// degraded:partial alternate-only detail) as a
				// hunter record with explicit degraded:partial
				// status: rank 4 in the registry fold, so a
				// genuine primary ran (6) still wins and the
				// primary gate/surface reason is replaced by the
				// alternate detail that names the one unblocking
				// action. An alternate that consumed nothing
				// (verdict skipped, no-surface detail) is not
				// evidence of work and mints no record; its
				// detail stays in journal/altflow.json.
				if ev.Verdict == "done" && ev.Item != "" &&
					strings.Contains(strings.ToLower(ev.Detail), "degraded:partial alternate-only") {
					j.Records = append(j.Records, journalRecord{
						ID: fmt.Sprintf("ev-altflow-%04d", len(j.Records)+1), Kind: "hunter",
						Name: redactBundleText(ev.Item), Module: redactBundleText(ev.Item),
						Status: "degraded:partial", Reason: redactBundleText(ev.Detail), TS: ev.TS,
						DurationMS: ev.Ms, Source: "events.jsonl",
					})
				}
			case "strategy_outcome":
				// Final engine verdict per tool. Without this
				// fold favirecon (verdict=error, every base
				// failed) and dalfox (verdict=skipped, no param
				// URLs) both read ran from their probe/0-byte
				// tool_done rows.
				st := ""
				switch ev.Verdict {
				case "productive", "confirmed":
					st = "done"
				case "degraded", "empty":
					st = "degraded-empty"
				case "error":
					st = "failed"
				case "skipped":
					st = core.ClassifyToolSkip(firstNonEmpty(ev.Reason, ev.Detail))
				}
				if st != "" && ev.Item != "" {
					j.Records = append(j.Records, journalRecord{
						ID: fmt.Sprintf("ev-outcome-%04d", len(j.Records)+1), Kind: "tool",
						Name: redactBundleText(ev.Item), Module: "tools_" + redactBundleText(ev.Item),
						Status: st, Reason: redactBundleText(firstNonEmpty(ev.Reason, ev.Detail)),
						TS: ev.TS, Source: "events.jsonl", Outcome: true,
					})
				}
			case "validate_verdict":
				// Candidate verdicts are journal records, NEVER modules.
				j.Records = append(j.Records, journalRecord{
					ID: fmt.Sprintf("ev-verdict-%04d", len(j.Records)+1), Kind: "verdict",
					Name: redactBundleText(ev.Item), Status: redactBundleText(ev.Verdict),
					Reason: redactBundleText(ev.Detail), TS: ev.TS, Source: "events.jsonl",
				})
			case "phase_change":
				// Lane J1: a budget-deferred item is a TOOL record
				// (item=tool, verdict=skipped, detail=budget reason).
				// Folding it as phase/step dropped the tool name, so
				// the registry invented generic not-scheduled /
				// signal-gated reasons for webanalyze/gobuster.
				if ev.Verdict == "skipped" && ev.Item != "" && ev.Item != ev.Step && strings.Contains(ev.Detail, "budget-exhausted") {
					j.Records = append(j.Records, journalRecord{
						ID: fmt.Sprintf("ev-budget-%04d", len(j.Records)+1), Kind: "tool",
						Name: redactBundleText(ev.Item), Module: "tools_" + redactBundleText(ev.Item),
						Status: "skipped", Reason: redactBundleText(ev.Detail),
						TS: ev.TS, Source: "events.jsonl",
					})
					continue
				}
				j.Records = append(j.Records, journalRecord{
					ID: fmt.Sprintf("ev-phase-%04d", len(j.Records)+1), Kind: "phase",
					Name: redactBundleText(ev.Step), Status: redactBundleText(ev.Verdict),
					Reason: redactBundleText(ev.Detail), TS: ev.TS, Source: "events.jsonl",
				})
			}
		}
	}
	// Tool starts never closed = killed/interrupted, visible.
	for _, k := range startOrder {
		for n := 0; n < starts[k]; n++ {
			name := strings.SplitN(k, "|", 2)[0]
			j.Records = append(j.Records, journalRecord{
				ID: fmt.Sprintf("ev-toolopen-%04d", len(j.Records)+1), Kind: "tool",
				Name: redactBundleText(name), Module: redactBundleText(name),
				Status: "failed", Source: "events.jsonl",
				Reason:      "tool_start with no tool_done: run was killed, interrupted, or the process died mid-tool",
				EvidenceGap: "no exit code or output captured for this invocation",
			})
		}
	}
	// 3. Checkpoints (hunter/step outcomes).
	if data, ok := readRunOrJournalBytes(runDir, "checkpoints.jsonl"); ok {
		var cks []ckptLine
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ck ckptLine
			if json.Unmarshal([]byte(line), &ck) != nil || ck.Item == "" {
				continue
			}
			if candidateIDRe.MatchString(ck.Item) {
				continue // candidate IDs are never modules
			}
			cks = append(cks, ck)
		}
		// NEXT13 accounting audit: a "running" checkpoint is a
		// start marker, not an outcome. Folding every running
		// record as failed (rank 5) outranked the same module's
		// real blocked/skipped verdict (rank 3/2), so gated
		// modules that never ran (h06 needs --approve graphql,
		// h08 race, burp-otp needs --har) reported registry
		// "failed" -- 17 running folds vs 14 done + 3 skipped
		// terminal records in the NEXT12 lab journal, every
		// running superseded. A running record with a later
		// terminal checkpoint for the same step+item is
		// superseded and emits no journal record; only an
		// orphan running (no later terminal: killed or
		// interrupted mid-module) is failed, with the reason
		// named instead of blank.
		for i, ck := range cks {
			status := normalizeJournalStatus(ck.Status)
			reason := redactBundleText(ck.Detail)
			if strings.EqualFold(strings.TrimSpace(ck.Status), "running") {
				superseded := false
				for _, later := range cks[i+1:] {
					if later.Step == ck.Step && later.Item == ck.Item &&
						!strings.EqualFold(strings.TrimSpace(later.Status), "running") {
						superseded = true
						break
					}
				}
				if superseded {
					continue
				}
				// Named even when the checkpoint detail is
				// non-empty: the report bundle is generated
				// while the report step itself is still
				// running, so its own running record lands
				// here with detail "md,html,sarif" -- a bare
				// detail reads as a cryptic failure.
				if reason == "" {
					reason = "checkpoint still running at report time: module started but never finished (killed or interrupted mid-module)"
				} else {
					reason += " -- checkpoint still running at report time: step started but no terminal checkpoint yet (killed/interrupted, or this bundle was generated mid-step)"
				}
			}
			j.Records = append(j.Records, journalRecord{
				ID: fmt.Sprintf("ckpt-%04d", len(j.Records)+1), Kind: "checkpoint",
				Name: redactBundleText(ck.Item), Module: redactBundleText(ck.Item),
				Status: status,
				Reason: reason, TS: ck.TS,
				Source: "checkpoints.jsonl",
			})
		}
	}
	if recs, _, _, err := core.ReadCoverageLedger(runDir); err == nil {
		// NEXT122: coverage hisaab bhi current cycle ka;
		// previous-cycle records named counts me alag.
		skip := j.Epoch.epochSkipLines(runDir, "coverage.jsonl")
		if skip > len(recs) {
			skip = len(recs)
		}
		j.CoverageRecs = len(recs) - skip
	}
	// Duplicate record IDs (Lane A: 63 toolruns, 60 distinct
	// IDs -- two capture writers seeded seq from the same
	// line count): keep every record, suffix later duplicates
	// so chapter/journal dedup never drops a real invocation.
	seenID := map[string]int{}
	for i := range j.Records {
		id := j.Records[i].ID
		if id == "" {
			continue
		}
		seenID[id]++
		if seenID[id] > 1 {
			j.Records[i].ID = fmt.Sprintf("%s-dup%d", id, seenID[id])
			j.Records[i].EvidenceGap = strings.TrimSpace(j.Records[i].EvidenceGap + " duplicate record id in source journal (capture seq collision); renamed in bundle, original id " + id)
		}
	}
	j.collectArtifacts(runDir)
	return j
}

// redactArtifactText redacts a bundle artifact WITHOUT
// breaking JSON: .jsonl lines are parsed, every string
// value redacted recursively, and re-marshalled (Lane A:
// text redaction broke 35 JSONL lines -- REDACT markers cut
// through JSON strings). Unparseable lines fall back to text
// redaction and stay visibly unparseable, never silently
// "fixed" into fake JSON.
//
// Lane H1 P1: a .json artifact is ONE document, usually
// pretty-printed (missing-tools.json, deferred-discover.json).
// Line-by-line parsing turned every line into an
// unparseable_source_line_redacted record and destroyed the
// machine-readable proof. .json now parses whole-document
// first and re-marshals indented; only a document that does
// not parse at all falls back to the line mode. .jsonl keeps
// line mode (one record per line by definition).
func redactArtifactText(bundlePath string, data []byte) string {
	redact := func(s string) string { return core.RedactCaptureText(redactBundleText(s)) }
	if !strings.HasSuffix(bundlePath, ".jsonl") && !strings.HasSuffix(bundlePath, ".json") {
		return redact(string(data))
	}
	if strings.HasSuffix(bundlePath, ".json") {
		var v any
		if json.Unmarshal(data, &v) == nil {
			if enc, err := json.MarshalIndent(redactJSONValue(v, redact), "", "  "); err == nil {
				return string(enc) + "\n"
			}
		}
	}
	var out strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out.WriteString(line + "\n")
			continue
		}
		var v any
		if json.Unmarshal([]byte(trimmed), &v) != nil {
			// Source line already broken: ship it as a named
			// JSON record, never as broken JSONL.
			enc, _ := json.Marshal(map[string]string{"unparseable_source_line_redacted": redact(line)})
			out.Write(enc)
			out.WriteByte('\n')
			continue
		}
		enc, err := json.Marshal(redactJSONValue(v, redact))
		if err != nil {
			out.WriteString(redact(line) + "\n")
			continue
		}
		out.Write(enc)
		out.WriteByte('\n')
	}
	return strings.TrimSuffix(out.String(), "\n") + "\n"
}

func redactJSONValue(v any, redact func(string) string) any {
	switch t := v.(type) {
	case string:
		return redact(t)
	case []any:
		for i := range t {
			t[i] = redactJSONValue(t[i], redact)
		}
		return t
	case map[string]any:
		for k := range t {
			// Key-aware: {"Cookie":"session=<value>"} -- the
			// value alone carries no secret marker, the KEY
			// is the marker (canary test caught this).
			lk := strings.ToLower(k)
			if lk == "cookie" || lk == "set-cookie" || lk == "authorization" ||
				lk == "proxy-authorization" || strings.Contains(lk, "token") ||
				strings.Contains(lk, "secret") || strings.Contains(lk, "password") ||
				strings.Contains(lk, "api_key") || strings.Contains(lk, "apikey") ||
				strings.Contains(lk, "session") {
				// NEXT139: sirf string value redact karo.
				// needs_session_pair:true jaisi bool field ko
				// "[REDACTED]" string banane se shipped
				// profiles.jsonl corrupt ho jaati thi (7 row).
				if _, isStr := t[k].(string); isStr {
					t[k] = "[REDACTED]"
					continue
				}
			}
			t[k] = redactJSONValue(t[k], redact)
		}
		return t
	default:
		return v
	}
}

// truncateBundleArtifact caps one bundle artifact WITHOUT
// breaking its format. Report P0 (24 Dec 2026 vercel run):
// exchanges.jsonl was 84.8 MB, over the 64 MiB cap; the old
// text[:cap] cut mid-line and appended a non-JSON marker,
// so assertBundleCounts failed on journal/exchanges.jsonl
// and NO bundle landed at all. JSONL now cuts at the last
// whole line inside the cap and ends with a JSON marker
// record naming the truncation (original size + where the
// full file lives); every shipped line stays valid JSON.
func truncateBundleArtifact(bundlePath, text string, capBytes int, origSize int64) string {
	if strings.HasSuffix(bundlePath, ".jsonl") {
		if len(text) > capBytes {
			cut := strings.LastIndex(text[:capBytes], "\n")
			if cut < 0 {
				cut = 0
			}
			text = text[:cut]
		}
		marker, _ := json.Marshal(map[string]any{
			"shikari_bundle_artifact_cap": map[string]any{
				"file":           bundlePath,
				"cap_bytes":      capBytes,
				"original_bytes": origSize,
				"note":           "truncated in bundle at a whole-line boundary; full file stays in the run dir",
			},
		})
		return strings.TrimSuffix(text, "\n") + "\n" + string(marker) + "\n"
	}
	if len(text) > capBytes {
		text = text[:capBytes]
	}
	return text + "\n[SHIKARI bundle artifact cap: see manifest journal notes]\n"
}

// collectArtifacts copies the FULL journal evidence into the
// bundle: every JSONL journal source plus raw tool output
// (runDir/raw/*.out, discovery/raw/*.out, artifacts/toolruns/*),
// redacted. Per-file cap 64 MiB with an explicit marker + the
// original SHA-256 recorded -- the one place truncation can
// still occur, and it is never silent.
func (j *journalData) collectArtifacts(runDir string) {
	add := func(bundlePath, diskPath string) {
		// Stream with a hard cap: ReadFile of a multi-GB raw
		// tool output OOM-killed bundle generation before the
		// cap below ever applied.
		f, err := os.Open(diskPath)
		if err != nil {
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.Size() == 0 || info.IsDir() {
			return
		}
		data, err := io.ReadAll(io.LimitReader(f, journalArtifactCap+1))
		if err != nil || len(data) == 0 {
			return
		}
		text := redactArtifactText(bundlePath, data)
		if len(text) > journalArtifactCap || info.Size() > journalArtifactCap {
			j.ArtifactNotes = append(j.ArtifactNotes, fmt.Sprintf(
				"%s truncated in bundle at %d bytes (original %d bytes); full file stays in the run dir",
				bundlePath, journalArtifactCap, info.Size()))
			text = truncateBundleArtifact(bundlePath, text, journalArtifactCap, info.Size())
		}
		j.ArtifactFiles[bundlePath] = []byte(text)
	}
	for _, name := range []string{"toolruns.jsonl", "events.jsonl", "checkpoints.jsonl", "coverage.jsonl", "exchanges.jsonl", "altflow.json"} {
		// NEXT122: cumulative ledgers bundle me current-cycle
		// sliced jayein, taaki bundle toolruns/coverage sirf
		// is hunt ke hon. Previous lines run dir me rehti
		// hain, epoch note me named counts ke saath.
		if skip := j.Epoch.epochSkipLines(runDir, name); skip > 0 {
			if data, err := os.ReadFile(filepath.Join(runDir, name)); err == nil {
				sliced := epochSliceLines(data, skip)
				text := redactArtifactText("journal/"+name, sliced)
				j.ArtifactFiles["journal/"+name] = []byte(text)
				j.ArtifactNotes = append(j.ArtifactNotes, fmt.Sprintf(
					"journal/%s epoch-sliced: %d previous-hunt line(s) bundle se bahar (run dir me maujud, is hunt ke hisaab me nahi)", name, skip))
				continue
			}
		}
		if _, err := os.Stat(filepath.Join(runDir, name)); err == nil {
			add("journal/"+name, filepath.Join(runDir, name))
		} else {
			// Bundle regen: journal/ copy hi source hai.
			add("journal/"+name, filepath.Join(runDir, "journal", name))
		}
	}
	for _, sub := range []string{"raw", filepath.Join("discovery", "raw"), filepath.Join("artifacts", "toolruns"), filepath.Join("journal", "artifacts")} {
		entries, err := os.ReadDir(filepath.Join(runDir, sub))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			add("journal/artifacts/"+e.Name(), filepath.Join(runDir, sub, e.Name()))
		}
	}
}

func inferJournalStatus(exit int, detail string) string {
	low := strings.ToLower(detail)
	// Integration: lane B skip/degraded records (and legacy
	// event notes) must not fold to failed/done.
	if strings.Contains(low, "degraded-empty") {
		return "degraded-empty"
	}
	if strings.HasPrefix(low, "skipped:") || strings.Contains(low, " skipped:") {
		return core.ClassifyToolSkip(detail)
	}
	if strings.Contains(low, "not installed") {
		return "blocked"
	}
	if strings.Contains(low, "timeout") || strings.Contains(low, "timed out") ||
		strings.Contains(low, "deadline exceeded") || strings.Contains(low, "context deadline") {
		return "timeout"
	}
	if exit != 0 {
		return "failed"
	}
	return "done"
}

func normalizeJournalStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "done", "ok", "complete", "completed":
		return "done"
	case "skipped", "skip":
		return "skipped"
	case "blocked", "denied", "refused":
		return "blocked"
	case "timeout", "timed-out":
		return "timeout"
	case "degraded-empty", "degraded":
		return "degraded-empty"
	case "failed", "fail", "error":
		return "failed"
	case "running":
		return "failed" // a checkpoint still 'running' at report time never finished
	default:
		if s == "" {
			return "done"
		}
		return strings.ToLower(s)
	}
}

func intPtr(v int) *int { return &v }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func redactArgvBundle(argv []string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = core.RedactCaptureText(redactBundleText(a))
	}
	return out
}

// journalCounts: distinct-count summary computed FROM the journal.
// Distinct = distinct (kind,name) pairs; invocations = records.
// sameModuleKey: NEXT31 H61 join bug -- candidate module
// "share_link" (underscore, Go package) vs brain slug/module
// "share-link" (hyphen, --modules key) never matched, so the
// census row would read no-evidence even when H61 ran and
// produced candidates. Hyphen/underscore are one identity.
func sameModuleKey(a, b string) bool {
	norm := func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	}
	return norm(a) == norm(b)
}

// moduleAliasKeys returns every identity key one module
// string may be counted under: itself, bc_-stripped slug,
// hunter ID for that slug/module, tools_-stripped tool name,
// canonical path basename. Distinct set, lowercase.
func moduleAliasKeys(module string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	add(module)
	low := strings.ToLower(strings.TrimSpace(module))
	// NEXT19: psw_<slug> strips like bc_<slug> (psw rows'
	// candidates arrive as psw_information-disclosure etc).
	slug := strings.TrimPrefix(strings.TrimPrefix(low, "bc_"), "bc-")
	slug = strings.TrimPrefix(strings.TrimPrefix(slug, "psw_"), "psw-")
	add(slug)
	add(strings.ReplaceAll(slug, "_", "-"))
	add(strings.ReplaceAll(slug, "-", "_"))
	add("bc_" + slug)
	add("psw_" + slug)
	add(strings.TrimPrefix(low, "tools_"))
	add("tools_" + canonicalToolName(module))
	add(canonicalToolName(module))
	if reg, err := hunters.LoadEmbedded(); err == nil {
		for _, b := range reg.All() {
			if sameModuleKey(b.Module, slug) || sameModuleKey(b.Slug, slug) || strings.EqualFold(b.ID, module) {
				add(b.ID)
				add(b.Slug)
				add(strings.ReplaceAll(strings.ToLower(b.Slug), "-", "_"))
				add(b.Module)
				add("bc_" + strings.ToLower(b.Module))
			}
		}
	}
	return out
}

// canonicalModuleIdentity is the ONE scorecard identity for a
// module string: hunter ID when it resolves to a hunter
// (BC20, not bc_http-parameter-pollution + BC20 as two rows),
// tools_<tool> for catalog/path tools, else the raw string.
func canonicalModuleIdentity(module string) string {
	low := strings.ToLower(strings.TrimSpace(module))
	// NEXT19: psw_<slug> resolves to its PSW row like
	// bc_<slug> resolves to BCxx (was raw-string identity,
	// so scorecard/registry attribution split PSW rows).
	slug := strings.TrimPrefix(strings.TrimPrefix(low, "bc_"), "bc-")
	slug = strings.TrimPrefix(strings.TrimPrefix(slug, "psw_"), "psw-")
	if reg, err := hunters.LoadEmbedded(); err == nil {
		for _, b := range reg.All() {
			if strings.EqualFold(b.ID, module) || sameModuleKey(b.Module, slug) || sameModuleKey(b.Slug, slug) {
				return b.ID
			}
		}
	}
	if strings.Contains(module, "\\") || strings.Contains(module, "/") {
		return "tools_" + canonicalToolName(module)
	}
	if strings.HasPrefix(low, "tools_") {
		return "tools_" + canonicalToolName(strings.TrimPrefix(low, "tools_"))
	}
	return module
}

// canonicalToolName folds path-form tool names
// (D:\tools\...\gf.exe) to the bare tool name so distinct
// counting does not double-count one tool under two names
// (Lane A audit: 68 distinct = 56 real + 12 path duplicates).
func canonicalToolName(name string) string {
	n := strings.TrimSpace(name)
	n = strings.ReplaceAll(n, "\\", "/")
	if i := strings.LastIndex(n, "/"); i >= 0 {
		n = n[i+1:]
	}
	n = strings.TrimSuffix(strings.ToLower(n), ".exe")
	// Lane Q journal-registry alias: journal binary naam,
	// registry catalog naam - bina alias evidence row se judta
	// hi nahi tha (0.148 cloud_enum/msfconsole journal me,
	// registry me cloud-enum/metasploit alag hisaab).
	switch n {
	case "cloud_enum":
		return "cloud-enum"
	case "msfconsole":
		return "metasploit"
	}
	return n
}

// partialCause is the single disjoint cause label for a
// degraded:partial hunter row (fix20261221: the audit breakup
// 17+8+9+5+1=40 for 38 rows double-counted overlapping
// categories). Priority order makes categories disjoint, so
// the breakup always sums to the partial total.
func partialCause(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "session") || strings.Contains(r, "login") || strings.Contains(r, "account"):
		return "session-blocked"
	case strings.Contains(r, "approve") || strings.Contains(r, "consent") || strings.Contains(r, "gate"):
		return "approve-blocked"
	case strings.Contains(r, "luna") || strings.Contains(r, "key") || strings.Contains(r, "config"):
		return "config-blocked"
	case strings.Contains(r, "alternate") || strings.Contains(r, "altflow") || strings.Contains(r, "local") || strings.Contains(r, "cli"):
		return "alternate-arm-only"
	case strings.Contains(r, "surface") || strings.Contains(r, "input") || strings.Contains(r, "no-"):
		return "input-blocked"
	default:
		return "other"
	}
}

// partialBreakdown counts degraded:partial rows by disjoint cause.
func partialBreakdown(rows []registryRow) (map[string]int, int) {
	out := map[string]int{}
	total := 0
	for _, r := range rows {
		if r.Status == "degraded:partial" {
			out[partialCause(r.Reason)]++
			total++
		}
	}
	return out, total
}

func (j *journalData) counts() map[string]int {
	distinct := map[string]bool{}
	byStatus := map[string]int{}
	tools := map[string]bool{}
	for _, r := range j.Records {
		distinct[r.Kind+"|"+r.Name] = true
		byStatus[r.Status]++
		if r.Kind == "tool" {
			tools[canonicalToolName(r.Name)] = true
		}
	}
	out := map[string]int{
		"journal_records":          len(j.Records),
		"journal_distinct":         len(distinct),
		"journal_distinct_tools":   len(tools),
		"journal_event_lines":      j.EventLines,
		"journal_coverage_records": j.CoverageRecs,
	}
	for st, n := range byStatus {
		out["journal_status_"+strings.ReplaceAll(st, "-", "_")] = n
	}
	if j.Epoch != nil {
		// Previous-hunt hisaab named alag, current me ghula nahi.
		out["journal_previous_toolruns"] = j.Epoch.Previous["toolruns.jsonl"]
		out["journal_previous_coverage"] = j.Epoch.Previous["coverage.jsonl"]
		out["journal_previous_multiflow"] = j.Epoch.Previous["multiflow-accounting.jsonl"]
		out["journal_previous_routing"] = j.Epoch.Previous["flow-decisions.jsonl"]
	}
	return out
}

// ---------------------------------------------------------------------------
// Fix wave lane B (18 Dec 2026): accounting cause classification.
// A registry row with no journal evidence used to read as one
// generic no-record line (120/374 in the 0.135 lab bundle: 114
// tools + 6 hunters), although catalog + contracts already know
// WHY each row did not run. classifyToolNoEvidence /
// classifyHunterNoEvidence name that cause from catalog/contract/
// resolution data, so no-record only survives when nothing at all
// is known about the row (catalog/contract load failure). Every
// classified row still reads as not covered -- classification
// explains the absence, it never upgrades it to coverage.

// toolPhaseFor names the command/phase that normally schedules a
// catalog tool, from its category. Conservative: only categories
// that are unambiguously discovery/report work get a phase name;
// everything else is hunt deep-phase work.
func toolPhaseFor(category string) string {
	switch strings.ToLower(category) {
	case "subdomains", "dns", "ports", "discovery", "osint", "crawl", "crawler", "crawling":
		return "discover"
	case "reporting":
		return "report"
	default:
		return "hunt (deep phase)"
	}
}

// runApprovals is the approval state RECORDED for this run
// (Lane H1 P3). It is read from the run's own artifacts
// (payload-stats.json mode/armed, written by hunt only when
// --payloads --approve payloads armed the run) -- never
// inferred from probes, candidates or the operator's intent.
// A missing/off record means no approval: payload-class tools
// stay approve-gated. Exploit-class gates are NEVER unblocked
// by payload approval.
type runApprovals struct {
	PayloadArmed bool
	Source       string // where the record was read from
	// AutoApprove is the recorded per-run --auto-approve
	// state (run-manifest.json auto_approve, written by
	// hunt/validate/discover only when the explicit flag
	// was passed). When true, every contract approve gate
	// was granted this run, so a no-evidence tool is never
	// classified blocked:approve-gated.
	AutoApprove bool
	// Resolution is the hunt-time binary-resolution snapshot
	// (install-consent.json plan, NEXT14): which catalog tools
	// resolved on the hunt machine under the hunt env. Report
	// regeneration classifies no-evidence rows from THIS, never
	// from the report-time PATH/HOME/SHIKARI_TOOLS_DIR -- NEXT13
	// lab proof: one report re-run under a wrong env moved
	// skipped 46->31 / blocked 61->76 although the hunt journal
	// never changed. Nil (old run, plan-unavailable) falls back
	// to live resolution and the reason says so.
	Resolution *resolutionSnapshot
	// Scheduling is the recorded per-flow scheduling verdict
	// from multiflow-accounting.jsonl (NEXT16B): latest
	// checkpoint per distinct flow, grouped by tool. The
	// ledger existed since lane4 (443 distinct flows, states
	// not-triggered/producer-missing/blocked/deferred/manual)
	// but registry classification never read it, so 22 lab
	// rows (signal 11 + not-scheduled 11) read "verdict
	// journal me recorded nahi (unknown)" although the
	// verdict WAS recorded -- and several statuses were
	// wrong against it (sslscan/whois/openssl/sigsubs flows
	// all not-applicable on an IP-literal plain-http twin,
	// testssl/dnsrecon approve-required, cloud-enum/gotator/
	// s3enum missing-input). Nil/absent ledger (old run,
	// multiflow off) keeps the NEXT15 honest-unknown reason.
	Scheduling map[string]*schedulingVerdict
}

// schedulingFlowVerdict is one distinct seeded flow's latest
// recorded scheduling verdict.
type schedulingFlowVerdict struct {
	FlowID string
	State  string
	Reason string
}

// schedulingVerdict groups one tool's distinct-flow verdicts
// from multiflow-accounting.jsonl (latest checkpoint per flow;
// the ledger appends hunt-start/post-modules/pre-external
// snapshots of the same 443 flows, so last record per flow_id
// wins -- counting every line would triple-count).
type schedulingVerdict struct {
	Tool       string
	Checkpoint string
	Source     string
	Flows      []schedulingFlowVerdict
}

// detail renders every distinct flow verdict, ek-ek, so the
// registry reason carries the recorded cause per flow instead
// of a guessed label.
func (v *schedulingVerdict) detail() string {
	parts := make([]string, 0, len(v.Flows))
	for _, f := range v.Flows {
		parts = append(parts, f.FlowID+" ["+f.State+"] "+f.Reason)
	}
	return strings.Join(parts, "; ")
}

// loadSchedulingVerdicts reads multiflow-accounting.jsonl
// (run dir, then bundle journal/ dir, then discovery/) into
// per-tool latest-checkpoint verdicts. A tool with any
// executed/ran/failed flow gets NO verdict: classify only
// runs on no-journal-evidence rows, and an executed flow
// contradicting that absence must not be papered over by a
// scheduling label. Absent/empty ledger returns nil.
func loadSchedulingVerdicts(runDir string) map[string]*schedulingVerdict {
	for _, rel := range []string{"multiflow-accounting.jsonl", filepath.Join("journal", "multiflow-accounting.jsonl"), filepath.Join("discovery", "multiflow-accounting.jsonl")} {
		data, err := os.ReadFile(filepath.Join(runDir, rel))
		if err != nil || len(data) == 0 {
			continue
		}
		// NEXT122: scheduling verdict current cycle ka hi --
		// previous hunt ka verdict is hunt ki row wajah nahi
		// banega. Bundle journal/ copy pehle se sliced hai,
		// wahan offset dobara nahi lagta (epochSkipLines
		// FromBundle par 0 deta hai).
		if rel == "multiflow-accounting.jsonl" {
			data = epochSliceLines(data, resolveEpochWindow(runDir).epochSkipLines(runDir, rel))
		}
		type rec struct {
			Checkpoint string `json:"checkpoint"`
			FlowID     string `json:"flow_id"`
			Tool       string `json:"tool"`
			State      string `json:"state"`
			Reason     string `json:"reason"`
			Executed   bool   `json:"executed"`
		}
		latest := map[string]rec{}
		var order []string
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var r rec
			if json.Unmarshal([]byte(line), &r) != nil || r.FlowID == "" || r.Tool == "" {
				continue
			}
			if _, ok := latest[r.FlowID]; !ok {
				order = append(order, r.FlowID)
			}
			latest[r.FlowID] = r // append order: last checkpoint wins
		}
		if len(latest) == 0 {
			return nil
		}
		out := map[string]*schedulingVerdict{}
		executed := map[string]bool{}
		for _, flowID := range order {
			r := latest[flowID]
			key := strings.ToLower(strings.TrimSpace(r.Tool))
			if r.Executed || r.State == "ran" || r.State == "failed" {
				executed[key] = true
				continue
			}
			v := out[key]
			if v == nil {
				v = &schedulingVerdict{Tool: r.Tool, Source: rel}
				out[key] = v
			}
			v.Checkpoint = r.Checkpoint
			v.Flows = append(v.Flows, schedulingFlowVerdict{FlowID: r.FlowID, State: r.State, Reason: r.Reason})
		}
		for key := range executed {
			delete(out, key)
		}
		for _, v := range out {
			sort.Slice(v.Flows, func(i, k int) bool { return v.Flows[i].FlowID < v.Flows[k].FlowID })
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}

// resolutionSnapshot is the per-tool hunt-time resolution
// verdict from install-consent.json. A name absent from every
// map has NO verdict (subset plan, pre-present_names record,
// tool added to the catalog after the hunt): classification
// falls back to report-time resolution for that row only and
// names the fallback in the reason.
type resolutionSnapshot struct {
	Present         map[string]bool   // resolved at hunt time (incl. installed during hunt)
	Missing         map[string]bool   // native/wsl/manual lane: binary did not resolve at hunt time
	PlatformBlocked map[string]string // blocked lane: name -> hunt-time platform skip reason
	Source          string            // artifact the snapshot was read from
	Generated       string            // hunt-time timestamp from the record
	GOOS            string            // hunt machine OS
	// CatalogTotal is the snapshot's catalog denominator
	// (NEXT122 full snapshot = 152; subset plan = subset size,
	// 0 on pre-NEXT122 records). Assertion isi se tay karta
	// hai ki report-time inference row 0 honi chahiye ya nahi.
	CatalogTotal int
}

// verdict returns (present, platformReason, known) for a tool.
func (s *resolutionSnapshot) verdict(name string) (bool, string, bool) {
	if s == nil {
		return false, "", false
	}
	key := strings.ToLower(strings.TrimSpace(name))
	if s.Present[key] {
		return true, "", true
	}
	if why, ok := s.PlatformBlocked[key]; ok {
		return false, why, true
	}
	if s.Missing[key] {
		return false, "", true
	}
	return false, "", false
}

// classifyToolNoEvidence returns (status, reason) for a catalog
// tool with no journal record in this run. Order is root-cause
// first: platform, then manual/never-auto contract, then missing
// binary, then approve/payload gate, then signal trigger, then
// other-phase / not-scheduled-this-command.
func classifyToolNoEvidence(t tools.Tool, contract tools.ToolContract, hasContract bool, approvals runApprovals) (string, string) {
	manual := hasContract && (!contract.FeedsHunt || contract.Trigger == "never-auto" || contract.Trigger == "manual")
	manualWhy := ""
	if manual {
		manualWhy = "manual/never-auto"
		if contract.ManualJust != "" {
			manualWhy += " (" + contract.ManualJust + ")"
		}
		if contract.ManualNote != "" {
			manualWhy += ": " + contract.ManualNote
		}
	}
	// NEXT14: hunt-time snapshot verdict wins over report-time
	// env. Known verdict = the hunt machine's truth (present /
	// missing / platform-blocked); live Resolve + WSL probe run
	// only for rows the snapshot does not know.
	snapPresent, snapPlatformWhy, snapKnown := approvals.Resolution.verdict(t.Name)
	resNote := " (no hunt-time resolution snapshot for this tool; binary resolved at report time, so this row can move with PATH/HOME/SHIKARI_TOOLS_DIR)"
	if snapKnown {
		src := approvals.Resolution.Source
		if src == "" {
			src = "install-consent.json"
		}
		resNote = " (hunt-time resolution snapshot: " + src + "; report-time PATH/HOME/SHIKARI_TOOLS_DIR not consulted)"
	}
	if snapKnown && snapPlatformWhy != "" {
		reason := "not-applicable: " + snapPlatformWhy + resNote
		if manualWhy != "" {
			reason += "; also " + manualWhy
		}
		return "not-applicable", reason
	}
	if !snapKnown && !t.SupportsCurrentOS() {
		reason := "not-applicable: " + t.PlatformReason(runtime.GOOS)
		if distro, ok := tools.WSLAvailable(); ok && distro != "" {
			reason += "; WSL route: distro " + distro + " is present, run it inside WSL (wsl -d " + distro + ")"
		} else {
			reason += "; " + tools.WSLWarning()
		}
		if manualWhy != "" {
			reason += "; also " + manualWhy
		}
		return "not-applicable", reason
	}
	if manual {
		return "not-applicable", "not-applicable: " + manualWhy + " -- contract says it never auto-runs; not covered by this run"
	}
	resolved := snapPresent
	if !snapKnown {
		_, _, resolved = tools.Resolve(t.Binary)
	}
	if !resolved {
		note := ""
		if hasContract && contract.ApproveGate == "payload" && approvals.PayloadArmed {
			src := approvals.Source
			if src == "" {
				src = "payload-stats.json"
			}
			note = "payload approval was recorded in this run (" + src + "); approval is not the blocker, the missing binary is; "
		} else if hasContract && contract.ApproveGate != "" && contract.ApproveGate != "none" && approvals.AutoApprove {
			note = "auto-approve was ON this run (gate " + contract.ApproveGate + " auto-approved, source=auto-approve); "
		} else if hasContract && contract.ApproveGate != "" && contract.ApproveGate != "none" {
			note = "also approve-gated (contract approve_gate=" + contract.ApproveGate + ", no approval was recorded in this run); next action: " + approveGateNextAction(contract.ApproveGate) + "; "
		}
		return "blocked", "blocked: missing -- " + note + "binary " + t.Binary + " not installed/resolved on this machine (install: shikari tools install " + t.Name + "); not covered by this run" + resNote
	}
	// Lane H1 P3: payload approval WAS recorded for this run
	// (0.143: 562 payload_sent, yet 8 payload tools read
	// "no approval was recorded"). The gate is satisfied; the
	// honest absence cause is downstream -- signal not fired /
	// not scheduled / no surface / budget -- never the gate.
	// Only the payload gate is satisfied this way; exploit and
	// every other gate stay blocked below.
	approvalNote := ""
	if hasContract && contract.ApproveGate != "" && contract.ApproveGate != "none" && approvals.AutoApprove {
		approvalNote = "auto-approve was ON this run (run-manifest.json auto_approve=true; gate " + contract.ApproveGate + " auto-approved, source=auto-approve); "
	} else if hasContract && contract.ApproveGate == "payload" && approvals.PayloadArmed {
		src := approvals.Source
		if src == "" {
			src = "payload-stats.json"
		}
		approvalNote = "payload approval was recorded in this run (" + src + "); "
	} else if hasContract && contract.ApproveGate != "" && contract.ApproveGate != "none" {
		return "blocked", "blocked: approve-gated -- contract approve_gate=" + contract.ApproveGate + " and no approval was recorded in this run; not covered; next action: " + approveGateNextAction(contract.ApproveGate) + resNote
	}
	// NEXT15: disjunction hatao. "signal did not fire OR was
	// not scheduled" / "(not scheduled / no surface / budget)"
	// ek row par teen wajah ek saath bolta tha -- journal me
	// asal scheduling verdict recorded hi nahi hai, to sach
	// yahi hai ki woh unknown hai; contract deps named hain
	// taaki reader signal surface khud check kar sake
	// (cewl=in-scope crawl base, openssl=fallback-only,
	// gitlab-subdomains=GitLab PAT -- teeno pehle ek jaise
	// signal-gated dikhte the).
	depsNote := ""
	if hasContract && len(contract.Deps) > 0 {
		depsNote = "; contract deps/signal: " + strings.Join(contract.Deps, "; ")
	}
	// NEXT16B: recorded scheduling verdict hai to wahi sach
	// hai, unknown nahi. Status bhi verdict se banta hai:
	// saare flow not-applicable = row not-applicable (IP-
	// literal/plain-http twin par sslscan/whois/openssl/
	// sigsubs skipped nahi the, surface hi nahi thi); koi
	// flow approve-required = blocked approve-gated (gate
	// sacred, scheduling use unlock nahi karta); missing-
	// input = blocked config-missing (placeholder/input
	// named hai); lease-uncovered = skipped lease named
	// (cewl spider lease slice derive nahi hota, chalana
	// per-host lease bypass hota); baaki not-triggered/
	// signal-absent = skipped signal, recorded wajah ke
	// saath. Ran kabhi nahi banta isse: verdict sirf
	// non-run ki wajah hai, coverage nahi.
	if v := approvals.Scheduling[strings.ToLower(strings.TrimSpace(t.Name))]; v != nil && len(v.Flows) > 0 {
		allNA, anyApprove, anyMissing, anyLease, anySignal := true, false, false, false, false
		for _, f := range v.Flows {
			low := strings.ToLower(f.Reason)
			if !strings.HasPrefix(low, "not-applicable:") && f.State != "not-applicable" {
				allNA = false
			}
			switch {
			case strings.Contains(low, "approve-required:"):
				anyApprove = true
			case strings.Contains(low, "missing-input:"):
				anyMissing = true
			case strings.Contains(low, "lease-uncovered:"):
				anyLease = true
			case strings.Contains(low, "not-triggered:") || strings.Contains(low, "signal-absent:"):
				anySignal = true
			}
		}
		src := v.Source
		if src == "" {
			src = "multiflow-accounting.jsonl"
		}
		base := "recorded scheduling verdict (" + src + ", checkpoint " + v.Checkpoint + ", " +
			fmt.Sprintf("%d", len(v.Flows)) + " distinct flow, latest per flow): " + v.detail()
		switch {
		case allNA:
			return "not-applicable", "not-applicable: " + base + depsNote + "; not covered by this run" + resNote
		case anyApprove:
			return "blocked", "blocked: approve-gated -- " + approvalNote + base + depsNote + "; not covered; approve gate sacred hai, scheduling verdict use unlock nahi karta" + resNote
		case anyMissing:
			return "blocked", "blocked: config-missing -- " + base + depsNote + "; not covered" + resNote
		case anyLease:
			return "skipped", "skipped: lease-uncovered -- " + base + depsNote + "; not covered" + resNote
		case anySignal:
			return "skipped", "skipped: signal-gated -- " + approvalNote + base + depsNote + "; not covered" + resNote
		default:
			return "skipped", "skipped: recorded-scheduling-verdict -- " + approvalNote + base + depsNote + "; not covered" + resNote
		}
	}
	if hasContract && contract.Trigger == "signal" {
		return "skipped", "skipped: signal-gated -- " + approvalNote + "contract trigger=signal (flow " + contract.FlowClass + "); this run journal has no record for it, so signal-vs-scheduling verdict journal me recorded nahi hai (unknown, guessed nahi)" + depsNote + "; not covered" + resNote
	}
	phase := toolPhaseFor(t.Category)
	flow := ""
	if hasContract && contract.FlowClass != "" {
		flow = ", flow " + contract.FlowClass
	}
	return "skipped", "skipped: not-scheduled-this-command -- " + approvalNote + "installed, but scheduled by the " + phase + " phase" + flow + "; this run journal has no record for it, so exact scheduling cause (phase/surface/budget) journal me recorded nahi hai (unknown, guessed nahi)" + depsNote + "; treat as not covered" + resNote
}

// approveGateNextAction is the exact operator action that
// unblocks an approve-gated tool (tools-run lane D): the gate
// stays, but it is never a silent skip -- preflight prints the
// queue up front and the registry reason names the flag.
func approveGateNextAction(gate string) string {
	switch strings.ToLower(strings.TrimSpace(gate)) {
	case "payload":
		return "re-run with --payloads --approve payloads (explicit per-run approval; exploitation stays gated)"
	case "exploit":
		return "re-run with the explicit exploit approval for that tool class (e.g. --approve sqlmap-exploit / xsser-exploit / sqli-exploit / msf-exploit as applicable; check-first, own/in-scope only)"
	default:
		return "re-run with the explicit --approve flag for the " + gate + " class if program scope allows it"
	}
}

// hunterOwningCommand names the command that owns a non-hunt
// hunter module (burp/validate/discover/report/truth), or "" for
// hunt-module hunters.
func hunterOwningCommand(module string) string {
	switch strings.ToLower(module) {
	case "burp-otp":
		return "burp (OTPwn runs with the Burp OTP flow, module burp-otp)"
	case "validate":
		return "validate"
	case "discover":
		return "discover"
	case "report":
		return "report"
	case "truth":
		return "truth"
	}
	return ""
}

// classifyHunterNoEvidence returns (status, reason) for a hunter
// with no journal record in this run.
func classifyHunterNoEvidence(b *hunters.Brain) (string, string) {
	if owner := hunterOwningCommand(b.Module); owner != "" {
		return "not-covered:other-command", "skipped: other-command -- " + b.ID + " " + b.Name + " is owned by `shikari " + owner + "`, not by hunt; no hunt record is expected, not covered by this hunt"
	}
	return "skipped", "skipped: not-scheduled-this-command -- module " + b.Module + " was not selected in this run, or its runner did not record; treat as not covered"
}

// registryReasonPreferred reports whether newReason should
// replace oldReason at equal status rank (Lane J1): a
// version-probe or generic not-scheduled/signal label
// never masks the specific skip reason that followed it.
func registryReasonPreferred(oldReason, newReason string) bool {
	if strings.TrimSpace(newReason) == "" {
		return false
	}
	if strings.TrimSpace(oldReason) == "" {
		return true
	}
	generic := func(s string) bool {
		low := strings.ToLower(s)
		return strings.Contains(low, "version/help probe only") ||
			strings.Contains(low, "not-scheduled-this-command") ||
			strings.Contains(low, "signal-gated --")
	}
	return generic(oldReason) && !generic(newReason)
}

// alsoMissingNote (NEXT15): gate-first runners (metasploit
// approve, smuggler twin-proof) binary resolve karne se pehle
// hi ruk jaate hain -- gate sacred hai, woh order sahi hai.
// Par registry row sirf gate bolti thi jabki binary bhi
// hunt-time missing tha: next_action "approve karo" padh kar
// user approve karta, phir bhi tool nahi chalta. Snapshot
// missing verdict + reason me missing ka koi zikr nahi =
// doosra blocker named karo. NA/manual rows par nahi
// (install wahan galat action hai), ran par kabhi nahi.
func alsoMissingNote(status, reason, name string, snap *resolutionSnapshot) string {
	if status != "blocked" && status != "skipped" {
		return ""
	}
	present, platformWhy, known := snap.verdict(name)
	if !known || present || platformWhy != "" {
		return ""
	}
	// Binary-missing ka zikr hi suppress karega, generic
	// "missing" nahi: smuggler ka "twin proof file missing"
	// binary ki baat hi nahi karta.
	low := strings.ToLower(reason)
	for _, marker := range []string{"binary not", "not installed", "not resolved", "binary missing", "missing binary"} {
		if strings.Contains(low, marker) {
			return ""
		}
	}
	return "; also: binary hunt-time snapshot me missing tha (resolution snapshot) -- gate/proof ke baad install bhi lagega (shikari tools install " + name + "), sirf approve se nahi chalega"
}

// buildRegistryAccounting accounts for every registry row:
// catalog tools + hunters (152 + 122 = 274; 244 + 121 = 365 at 0.146; counts
// derive from the live catalog/registry, never hard-coded). Evidence is matched by
// tool name/binary, hunter ID/slug/module, journal records,
// scorecard rows and candidate modules. A row with no evidence
// is no-record WITH the reason -- never silently absent. A
// linux-only tool on Windows with no evidence is not-applicable
// with the platform reason.
func buildRegistryAccounting(m *bundleModel, j *journalData) []registryRow {
	type ev struct {
		status string
		reason string
		runs   int
	}
	evidence := map[string]*ev{}
	rank := map[string]int{"ran": 6, "failed": 5, "timeout": 5, "degraded-empty": 4, "degraded:partial": 4, "blocked": 3, "starved:no-surface": 3, "blocked:approve": 3, "blocked:config": 3, "blocked:session": 3, "blocked:luna-off": 3, "skipped": 2, "not-covered:other-command": 2, "not-applicable": 1}
	put := func(key, status, reason string, runs int) {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			return
		}
		e, ok := evidence[key]
		if !ok {
			e = &ev{}
			evidence[key] = e
		}
		e.runs += runs
		if rank[status] > rank[e.status] {
			e.status = status
			// Tools-run lane D: reason must describe the winning
			// status (dalfox ran with a degraded-empty probe
			// reason; gf/amass similar). Replace, never keep a
			// lower-ranked row's reason under a higher status.
			e.reason = reason
		} else if rank[status] == rank[e.status] && registryReasonPreferred(e.reason, reason) {
			// Lane J1: equal-rank specific reason beats a probe/
			// generic label (dalfox probe vs signal skip).
			e.reason = reason
		}
	}
	statusOf := func(s string) string {
		if s == "done" {
			return "ran"
		}
		return s
	}
	// Strategy-outcome final verdicts (nextwave): latest
	// outcome per tool + latest real done + parsed evidence,
	// applied after the rank fold below.
	type outcomeEv struct{ status, reason, ts string }
	outcomes := map[string]outcomeEv{}
	lastDoneTS := map[string]string{}
	parsedEvidence := map[string]bool{}
	for _, r := range j.Records {
		if r.Kind == "tool" || r.Kind == "hunter" || r.Kind == "checkpoint" {
			st := statusOf(r.Status)
			if r.Outcome {
				for _, k := range []string{r.Name, canonicalToolName(r.Name), r.Module, "tools_" + r.Name} {
					outcomes[strings.ToLower(k)] = outcomeEv{st, r.Reason, r.TS}
				}
				continue
			}
			if st == "ran" {
				for _, k := range []string{r.Name, canonicalToolName(r.Name), r.Module, "tools_" + r.Name} {
					if r.TS > lastDoneTS[strings.ToLower(k)] {
						lastDoneTS[strings.ToLower(k)] = r.TS
					}
				}
			}
			// Hunt-next5: a done record with real stdout bytes
			// is answered evidence too. bxss/x8/gitleaks ran
			// with output in the lab hunt but a degraded-empty
			// outcome overrode ran because only parsed/assets/
			// findings counted here.
			// Hunt-next7: secret-suppressed done (gitleaks
			// --report-path file, stdout suppressed/0) bhi
			// answered evidence hai -- pehle empty-unproven
			// outcome us done ko degraded dabaa deta tha.
			if (r.ParsedCount != nil && *r.ParsedCount > 0) || r.Assets > 0 || r.Findings > 0 || (st == "ran" && r.StdoutBytes > 0) || (st == "ran" && r.Suppressed) {
				for _, k := range []string{r.Name, canonicalToolName(r.Name), r.Module, "tools_" + r.Name} {
					parsedEvidence[strings.ToLower(k)] = true
				}
			}
			if r.Kind == "hunter" {
				// Lane J3: primary and altflow hunter records
				// both arrive as status done; derive the real
				// state from the reason so degraded:partial
				// alternate-ran (rank 4) outranks primary
				// starved:no-surface (rank 3) while a genuine
				// primary ran (rank 6) still wins. 0.144
				// showed starved 10 although altflow ran 43/43.
				st = normalizeHunterRowState(st, r.Reason)
			}
			put(r.Name, st, r.Reason, 1)
			put(canonicalToolName(r.Name), st, r.Reason, 0)
			put(r.Module, st, r.Reason, 0)
			put("tools_"+r.Name, st, r.Reason, 0)
		}
	}
	for _, s := range m.Scorecard {
		st := s.Status
		if st == "no-signal" {
			continue
		}
		put(s.Module, statusOf(st), s.Reason, 0)
	}
	// NEXT21 stale not-installed supersede: track the latest
	// record per evidence key; after the rank fold, a winning
	// blocked "not installed" reason with a strictly later
	// record of another status is replaced by that later
	// verdict, named as superseding. A later blocked
	// not-installed (still missing) keeps the blocked row.
	type latestEv struct{ status, reason, ts string }
	latest := map[string]latestEv{}
	for _, r := range j.Records {
		if r.Kind != "tool" && r.Kind != "hunter" && r.Kind != "checkpoint" {
			continue
		}
		if r.Outcome || r.TS == "" {
			continue
		}
		st := statusOf(r.Status)
		for _, k := range []string{r.Name, canonicalToolName(r.Name), r.Module, "tools_" + r.Name} {
			key := strings.ToLower(k)
			if cur, ok := latest[key]; !ok || r.TS >= cur.ts {
				latest[key] = latestEv{st, r.Reason, r.TS}
			}
		}
	}
	for key, e := range evidence {
		if e.status != "blocked" || !strings.Contains(strings.ToLower(e.reason), "not installed") {
			continue
		}
		lat, ok := latest[key]
		if !ok || lat.status == "blocked" || lat.status == "" {
			continue
		}
		e.status = lat.status
		e.reason = lat.reason + " (supersedes earlier blocked not-installed record; install state changed in this run dir, NEXT21)"
	}
	// Outcome precedence: error/degraded/skipped final verdict
	// beats a generic done (favirecon/dalfox/nuclei class),
	// unless a real done landed AFTER the outcome (budget-tail
	// re-run: unfurl/cloud-enum/gowitness) or parsed evidence
	// proves the tool answered. Skipped never overrides a
	// recorded failed/timeout (whois/openssl exit proof).
	for key, oc := range outcomes {
		e := evidence[key]
		if e == nil {
			e = &ev{}
			evidence[key] = e
		}
		switch oc.status {
		case "ran":
			if e.status != "ran" {
				e.status, e.reason = "ran", oc.reason
			}
		case "failed":
			if e.status == "ran" || e.status == "degraded-empty" || e.status == "skipped" || e.status == "blocked" || e.status == "" {
				e.status, e.reason = "failed", oc.reason
			}
		case "degraded-empty":
			if e.status == "ran" && !parsedEvidence[key] {
				e.status, e.reason = "degraded-empty", oc.reason
			} else if e.status == "" {
				e.status, e.reason = "degraded-empty", oc.reason
			}
		case "skipped", "blocked", "not-applicable":
			if (e.status == "ran" || e.status == "") && lastDoneTS[key] <= oc.ts {
				e.status, e.reason = oc.status, oc.reason
			}
		}
	}
	candByModule := map[string][3]int{}
	// Lane C: candidate modules arrive as bc_<slug> /
	// bc-<slug> / tools_<tool> / path-form, registry rows key
	// by hunter ID+slug+module and tool name. Count under
	// EVERY alias so BC20/BC38/BC41 registry rows carry their
	// real cand/conf instead of 0/0/0 (373/374 zero audit).
	addCand := func(module string, dc, df, dr int) {
		for _, key := range moduleAliasKeys(module) {
			v := candByModule[key]
			v[0] += dc
			v[1] += df
			v[2] += dr
			candByModule[key] = v
		}
	}
	// NEXT122: candidate-attributed ran. Candidate row khud
	// saboot hai ki module ki kam se kam ek producing
	// invocation chali -- runs wahi 1 gin-ta hai (candidate
	// count nahi, journal invocation count ka daava nahi),
	// wajah me attribution named hai. Pehle BC02/BC17 har
	// hunt ran+runs=0 padhte the. Journal record pehle se
	// runs gin chuka ho to +1 nahi hota (max, sum nahi).
	putCandidateRan := func(module, reason string) {
		key := strings.ToLower(strings.TrimSpace(module))
		if key == "" {
			return
		}
		e, ok := evidence[key]
		if !ok {
			e = &ev{}
			evidence[key] = e
		}
		if e.runs < 1 {
			e.runs = 1
		}
		if rank["ran"] > rank[e.status] {
			e.status = "ran"
			e.reason = reason
		}
	}
	for _, c := range m.Candidates {
		addCand(c.Module, 1, 0, 0)
		putCandidateRan(c.Module, "produced candidate(s) in this run (candidate-attributed: candidate row hi producing invocation ka saboot hai, runs=1 wahi gin-ta hai; alag journal invocation record is module ka nahi mila)")
	}
	for _, f := range m.Findings {
		addCand(f.Module, 1, 1, 0)
		putCandidateRan(f.Module, "produced confirmed finding(s) in this run (candidate-attributed: finding row hi producing invocation ka saboot hai, runs=1 wahi gin-ta hai; alag journal invocation record is module ka nahi mila)")
	}
	for _, r := range m.Rejected {
		addCand(r.Module, 0, 0, 1)
	}
	for _, r := range m.NeedsReview {
		addCand(r.Module, 1, 0, 0)
	}

	// Contracts loaded once for cause classification
	// (ContractByName per row would rebuild the whole set).
	contractsByName := map[string]tools.ToolContract{}
	if all, err := tools.Contracts(); err == nil {
		for _, c := range all {
			contractsByName[strings.ToLower(c.Name)] = c
		}
	}
	var rows []registryRow
	approvals := m.approvals()
	if cat, err := tools.DefaultCatalog(); err == nil {
		for _, t := range cat.Tools {
			row := registryRow{ID: t.Name, Kind: "tool", Name: t.Name, Module: "tools_" + t.Name}
			e := evidence[strings.ToLower(t.Name)]
			if e == nil {
				e = evidence[strings.ToLower(t.Binary)]
			}
			if e == nil {
				e = evidence["tools_"+strings.ToLower(t.Name)]
			}
			if v, ok := candByModule["tools_"+strings.ToLower(t.Name)]; ok {
				row.Candidates, row.Confirmed, row.Rejected = v[0], v[1], v[2]
			}
			switch {
			case e != nil && e.status == "blocked" &&
				strings.Contains(strings.ToLower(e.reason), "not installed") &&
				approvals.Resolution != nil && approvals.Resolution.Present[strings.ToLower(t.Name)]:
				// NEXT21: snapshot (install-consent.json) says
				// the binary resolved/was installed this hunt;
				// the blocked record predates that install.
				// Honest row: installed, not re-run this hunt.
				row.Status = "skipped"
				row.Reason = "skipped: binary installed/resolved during this hunt after an earlier not-installed skip (install-consent.json snapshot); tool was not re-run in this hunt - next hunt runs it (supersedes stale blocked not-installed record, NEXT21)"
				row.Runs = e.runs
			case e != nil && e.status != "":
				row.Status, row.Reason, row.Runs = e.status, e.reason, e.runs
				if row.Reason == "" {
					row.Reason = "journal record present (see journal/run-journal.jsonl)"
				}
			default:
				// Lane B: classify the absence from catalog +
				// contract + resolution data instead of one
				// generic no-record line.
				contract, hasContract := contractsByName[strings.ToLower(t.Name)]
				row.Status, row.Reason = classifyToolNoEvidence(t, contract, hasContract, approvals)
			}
			// NEXT15: doosra blocker (missing binary) named,
			// pehla blocker (gate/proof) named_state me rehta hai.
			if note := alsoMissingNote(row.Status, row.Reason, t.Name, approvals.Resolution); note != "" {
				row.Reason += note
			}
			// Lane B catalog hisaab: class + named state +
			// one user action on every tool row, ran or not.
			// Also-missing action suffix stamp ke andar hai
			// (reconcile re-stamp use udata nahi).
			stampRegistryRowClass(&row, contractsByName[strings.ToLower(t.Name)].FlowClass)
			rows = append(rows, row)
		}
	}
	if reg, err := hunters.LoadEmbedded(); err == nil {
		for _, b := range reg.All() {
			row := registryRow{ID: b.ID, Kind: "hunter", Name: b.Name, Module: b.Module}
			var e *ev
			// Lane E3 pack-copy rok: module evidence is pack-level
			// (pack-live/pack-inventory/ai-pack ran + its candidate
			// reason). Matching a hunter row by module copied that
			// into every member row (21 hunters in run-2). Hunter
			// rows match by ID/slug aliases only; a pack member
			// with no own record is honestly not-covered/starved.
			for _, key := range hunterEvidenceKeys(b.ID, b.Slug) {
				got := evidence[strings.ToLower(key)]
				// NEXT19: equal rank par zyada runs wala
				// evidence jeete. Scorecard-key record
				// (module=H01, runs=0) pehle checkpoint
				// record (name=a01, runs=1) ko hara deta
				// tha, isliye ran H01/H16 rows runs=0
				// dikhate the. Sum nahi: wahi record kai
				// alias key par hai, sum double-count hoga.
				if got != nil && (e == nil || rank[got.status] > rank[e.status] ||
					(rank[got.status] == rank[e.status] && got.runs > e.runs)) {
					e = got
				}
			}
			for _, key := range hunterEvidenceKeys(b.ID, b.Slug) {
				if v, ok := candByModule[strings.ToLower(key)]; ok && (v[0]+v[1]+v[2] > 0) {
					row.Candidates, row.Confirmed, row.Rejected = v[0], v[1], v[2]
					break
				}
			}
			if e != nil && e.status != "" {
				row.Status, row.Reason, row.Runs = e.status, e.reason, e.runs
				if row.Reason == "" {
					row.Reason = "journal record present (see journal/run-journal.jsonl)"
				}
			} else {
				row.Status, row.Reason = classifyHunterNoEvidence(b)
			}
			// Lane E3: re-label ran/failed rows whose own reason
			// says no-surface/config/approve/session/luna/partial.
			row.Status = normalizeHunterRowState(row.Status, row.Reason)
			stampRegistryRowClass(&row, "")
			rows = append(rows, row)
		}
	}
	sort.Slice(rows, func(i, k int) bool {
		if rows[i].Kind != rows[k].Kind {
			return rows[i].Kind < rows[k].Kind
		}
		return rows[i].ID < rows[k].ID
	})
	return rows
}

func registryCounts(rows []registryRow) map[string]int {
	out := map[string]int{"registry_rows": len(rows)}
	for _, r := range rows {
		out["registry_"+strings.NewReplacer("-", "_", ":", "_").Replace(r.Status)]++
		out["registry_"+r.Kind+"s"]++
	}
	return out
}

// registryStatusHeadline renders EVERY registry status present
// (Lane H1 P2). The hand-written format strings omitted
// starved:no-surface, so the 0.143 headline summed 361 of 374
// rows. Core statuses always print (zeros included, as
// before); any other status present (degraded:partial,
// blocked:approve, not-covered:other-command, ...) is appended
// in sorted order. Sum of the printed numbers == len(rows)
// by construction; the laneH1 test asserts it.
func registryStatusHeadline(rows []registryRow) string {
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Status]++
	}
	core := []string{"ran", "degraded-empty", "skipped", "blocked",
		"failed", "timeout", "starved:no-surface", "not-applicable", "no-record"}
	seen := map[string]bool{}
	var parts []string
	for _, st := range core {
		seen[st] = true
		parts = append(parts, fmt.Sprintf("%s %d", st, counts[st]))
	}
	var extra []string
	for st := range counts {
		if !seen[st] {
			extra = append(extra, st)
		}
	}
	sort.Strings(extra)
	for _, st := range extra {
		parts = append(parts, fmt.Sprintf("%s %d", st, counts[st]))
	}
	return strings.Join(parts, ", ")
}

// journalJSONL renders the unified journal as JSONL bundle bytes.
func journalJSONL(records []journalRecord) []byte {
	var b strings.Builder
	for _, r := range records {
		data, err := json.Marshal(r)
		if err != nil {
			continue
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// nonModuleJournalItem: phase/format checkpoint items are journal
// records, never scorecard modules (audit: candidates/formats/
// validate/report appeared as fake modules).
func nonModuleJournalItem(item string) bool {
	switch strings.ToLower(item) {
	case "candidates", "formats", "validate", "report", "hunt",
		"discover", "correlate", "payloads", "plan", "setup":
		return true
	}
	return false
}

// journalDedupKey normalizes a tool invocation identity for the
// capture-record vs tool_done-event dedup (integration): argv[0]
// may be a resolved Windows path in one record and the bare tool
// name in the other, and capture redacts argv while events may
// carry the raw form. Key = lowercase tool + redacted argv with
// argv[0] reduced to the bare tool name. Same invocation counted
// once; distinct argv stays distinct.
func journalDedupKey(tool string, argv []string) string {
	norm := make([]string, len(argv))
	for i, a := range argv {
		norm[i] = core.RedactCaptureText(redactBundleText(a))
	}
	if len(norm) > 0 {
		norm[0] = core.ToolNameFromArgv0(norm[0])
	}
	return strings.ToLower(strings.TrimSpace(tool)) + "|" + strings.Join(norm, "\x00")
}

// hunterEvidenceKeys (Lane H3): evidence keys for one hunter
// row. Pack hunters carry a generic slug (pack-live /
// pack-inventory / ai-pack) in brains.json, so matching by
// slug copied the pack checkpoint reason and candidate count
// into every member row (0.143 real test: 18 skipped
// no-surface hunters labelled ran with the pack reason).
// Generic module slugs are never hunter evidence; the hunter
// ID and its own slug are.
func hunterEvidenceKeys(id, slug string) []string {
	keys := []string{id}
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "", "pack-live", "pack-inventory", "ai-pack", "bugclasses", "psw":
		return keys
	}
	return append(keys, slug, strings.ReplaceAll(slug, "-", "_"),
		"bc_"+slug, "bc-"+slug, "psw_"+slug, "psw-"+slug)
}

// isProbeArgvMain mirrors core.isProbeArgv for the journal
// fold: version/help argv is a probe, never a scan.
func isProbeArgvMain(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	for i, tok := range argv[1:] {
		switch tok {
		case "-version", "--version", "--help":
			return true
		case "version", "help":
			// Subcommand position only: a later bare
			// "version"/"help" is a path/arg value.
			if i == 0 {
				return true
			}
		case "-h":
			// Hunt-next4: nikto `-h <host>` is the HOST
			// flag, not help -- the old rule journalled
			// every nikto scan "version/help probe only"
			// and the registry skipped it. -h is help
			// only when nothing (or another flag) follows.
			if i+2 >= len(argv) || strings.HasPrefix(argv[i+2], "-") {
				return true
			}
		}
	}
	return false
}
