package discovery

// Root-cause lane B (18 Dec 2026): gau and waybackurls were
// installed and DAG-wired, but production cmdDiscover never ran
// them, and in auto mode their DAG output was discarded after a
// count print. Archived URLs (old params, forgotten routes) are
// exactly the surface hunters need. They now run in discover
// --deep beside urlfinder, merge through the same scope gate,
// and journal/lease through runToolCmd like every discovery tool.
// Passive: both query public archives, neither touches the target.

import (
	"fmt"
	"net"
	"strings"

	"shikari/core"
)

const archiveTimeoutSec = 180
const maxArchiveURLs = 5000

// RunArchiveTool runs one archive tool (gau | waybackurls) with
// the target host on stdin and merges in-scope URLs into inv.
func RunArchiveTool(s *core.Scope, bus *core.Bus, inv *Inventory, outDir, tool string) ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		st := ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " skipped: no target host"}
		core.RecordToolSkipClassified(tool, st.Note)
		return st
	}
	if net.ParseIP(s.Target) != nil || strings.EqualFold(s.Target, "localhost") {
		st := ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " skipped: loopback/IP target — public archives hold no URLs for it"}
		writeCrawlSummary(outDir, tool+".json", KatanaSummary{Tool: tool, Found: false, Ran: false, Note: st.Note})
		return st
	}
	var args []string
	switch tool {
	case "gau":
		args = []string{"--subs", "--threads", "1", "--timeout", "15", "--retries", "1"}
	case "waybackurls":
		args = nil
	default:
		st := ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " skipped: not an archive tool"}
		core.RecordToolSkipClassified(tool, st.Note)
		return st
	}
	out, st := runToolStdin(outDir, tool, archiveTimeoutSec, s.Target+"\n", args...)
	if !st.Found {
		writeCrawlSummary(outDir, tool+".json", KatanaSummary{Tool: tool, Found: false, Ran: false, Note: st.Note})
		if bus != nil {
			bus.Publish(core.Event{Kind: "discovery." + tool, Summary: tool + " not on PATH; step skipped"})
		}
		return st
	}
	urls, err := ParseCrawlLines(out)
	if err != nil {
		st.Ran = true
		st.Status = "failed"
		st.Note = "parse failed: " + err.Error() + " — raw output streamed to raw/" + tool + ".out"
		writeCrawlSummary(outDir, tool+".json", KatanaSummary{Tool: tool, Found: true, Ran: true, Note: st.Note})
		return st
	}
	capped := false
	if len(urls) > maxArchiveURLs {
		urls = urls[:maxArchiveURLs]
		capped = true
	}
	added := mergeCrawlURLs(s, inv, tool, urls)
	fin := finishCrawlSummary(outDir, tool, tool+".json", bus, []string{s.Target}, urls, added, capped || added >= maxCrawlAdded, nil, st)
	fin.Funnel = honestCrawlFunnel(s, []string{s.Target}, urls, added)
	if len(urls) == 0 {
		fin.Status = "degraded-empty"
		fin.Note = fmt.Sprintf("ran OK, 0 archived URLs for %s (DEGRADED-EMPTY: archive has nothing or sources unreachable; not proof of no surface)", s.Target)
	}
	return fin
}
