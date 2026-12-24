package discovery

// Lane A (19 Dec 2026): outcome truth helpers shared by every
// discovery/external runner -- skip summaries that always
// exist, the missing-tool aggregate for setup, and the
// post-parse status refinement that keeps DEGRADED-EMPTY
// honest. Evidence: 0.139.0 live run -- 38 distinct skipped
// tools with reason "skipped", whatweb/sslscan/testssl summary
// files missing entirely (NO-FILE), nextr4y labelled degraded
// with 46,053B of real output, favirecon 0B with no label.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// SkipSummary is the generic <tool>.json written when a tool
// did not run and its runner wrote no richer summary. Same
// tool/found/ran/note shape the per-tool summaries use, plus
// the taxonomy reason, so report readers need no special case.
type SkipSummary struct {
	Tool      string `json:"tool"`
	Found     bool   `json:"found"`
	Ran       bool   `json:"ran"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	Note      string `json:"note"`
	Generated string `json:"generated"`
}

// WriteSkipSummary guarantees <dir>/<tool>.json exists for a
// skipped/missing tool. An existing summary (the runner's own
// richer file) is NEVER overwritten. Returns true when a file
// exists afterwards (written now or already present).
func WriteSkipSummary(dir string, st ToolStatus) bool {
	if dir == "" || st.Tool == "" {
		return false
	}
	path := filepath.Join(dir, st.Tool+".json")
	if _, err := os.Stat(path); err == nil {
		return true
	}
	status := st.Status
	if status == "" {
		status = "skipped"
	}
	reason := st.Reason
	if reason == "" {
		reason = core.OutcomeReason("skipped", st.Note)
	}
	sum := SkipSummary{
		Tool: st.Tool, Found: st.Found, Ran: st.Ran, Status: status,
		Reason: reason, Note: core.Redact(st.Note),
		Generated: time.Now().UTC().Format(time.RFC3339),
	}
	return WriteJSON(dir, st.Tool+".json", sum) == nil
}

// MissingTool is one entry of the missing-tool aggregate:
// everything setup needs to offer ONE install action (a single
// WSL apt line / download list) instead of per-tool surprises
// mid-run.
type MissingTool struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"` // taxonomy code, e.g. tool-missing-wsl:kali-linux
	Note   string `json:"note"`
}

// MissingToolsFile is the aggregate file name under discovery/.
const MissingToolsFile = "missing-tools.json"

// RecordMissingTool appends one missing/skipped tool to
// <dir>/missing-tools.json, deduped by tool name (distinct
// count: the same tool reported by two paths is ONE entry,
// first reason wins). Only tool-missing reasons aggregate;
// approve-gated/scope/covered-by skips are not install actions.
// Returns the distinct missing count after recording.
func RecordMissingTool(dir string, st ToolStatus) int {
	if dir == "" || st.Tool == "" {
		return 0
	}
	code := core.ClassifySkipReason(st.Note)
	if st.Reason != "" {
		// Reason is "<code>: <note>"; the code is the prefix.
		if i := strings.Index(st.Reason, ": "); i > 0 {
			code = st.Reason[:i]
		}
	}
	lowNote := strings.ToLower(st.Note + " " + st.Reason)
	if !strings.HasPrefix(code, "tool-missing") && !strings.Contains(lowNote, "wsl") &&
		!strings.Contains(lowNote, "linux-only") && !strings.Contains(lowNote, "not installed") {
		return CountMissingTools(dir)
	}
	if !strings.HasPrefix(code, "tool-missing") {
		code = "tool-missing-wsl"
	}
	entries := readMissingTools(dir)
	for _, e := range entries {
		if e.Tool == st.Tool {
			return len(entries)
		}
	}
	entries = append(entries, MissingTool{
		Tool: st.Tool, Reason: code, Note: core.Redact(st.Note),
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].Tool < entries[j].Tool })
	_ = WriteJSON(dir, MissingToolsFile, entries)
	return len(entries)
}

func readMissingTools(dir string) []MissingTool {
	data, err := os.ReadFile(filepath.Join(dir, MissingToolsFile))
	if err != nil {
		return nil
	}
	var entries []MissingTool
	if json.Unmarshal(data, &entries) != nil {
		return nil
	}
	return entries
}

// CountMissingTools is the distinct missing-tool count in the
// aggregate (0 when no file yet).
func CountMissingTools(dir string) int {
	return len(readMissingTools(dir))
}

// RefineParsed stamps the runner's parsed/new counts onto the
// status and re-judges degraded with full channel knowledge:
// parsed > 0 clears a choke-point degraded-empty label (the
// output arrived through a channel the choke point could not
// see); parsed == 0 with every channel at 0 bytes sets it.
// A failed/timeout status is never rewritten here -- partial
// parsed output on a failure stays failed, with the counts
// recorded so the outcome layer can call it productive-partial
// or error honestly.
func RefineParsed(st ToolStatus, parsed, newItems int) ToolStatus {
	// Lane G: reaching RefineParsed means the runner parsed its
	// declared channel -- stamp the empty-truth proof piece.
	st.ParserRan = true
	if parsed > st.Parsed {
		st.Parsed = parsed
	}
	if newItems > st.NewItems {
		st.NewItems = newItems
	}
	if st.Status == "failed" || st.Status == "timeout" || st.Status == "skipped" {
		return st
	}
	summaryBytes := 0
	if st.OutputChannel == string(core.ChannelSummary) {
		summaryBytes = 1 // a summary verdict was delivered
	}
	if core.DegradedEmpty(st.ExitCode, st.StdoutBytes, st.StderrBytes, st.FileBytes, summaryBytes, st.EffectiveParsed(), true) {
		st.Status = "degraded-empty"
		if st.Reason == "" {
			st.Reason = core.DegradedDetail(st.StdoutBytes, st.StderrBytes, st.FileBytes, summaryBytes, st.EffectiveParsed())
		}
	} else if st.Status == "degraded-empty" {
		// Output existed on some channel (or parsed > 0): the
		// choke-point label was wrong, clear it.
		st.Status = "ok"
		st.Reason = ""
	}
	return st
}

// EnsureSkipRecord is the one call every skip path makes:
// taxonomy reason on the status, summary json guaranteed, and
// missing tools aggregated for setup. dir is the discovery
// dir the summary belongs in.
func EnsureSkipRecord(dir string, st ToolStatus) ToolStatus {
	if st.Status == "" {
		st.Status = "skipped"
	}
	if st.Reason == "" {
		st.Reason = core.OutcomeReason("skipped", st.Note)
	}
	WriteSkipSummary(dir, st)
	RecordMissingTool(dir, st)
	return st
}
