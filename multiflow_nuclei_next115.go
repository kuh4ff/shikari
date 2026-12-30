package main

// NEXT115: multiflow nuclei shard wiring. The five shard
// flows (tech/exposure/dast/f4/f5) no longer hand nuclei the
// whole provision template directory: each job is priced by
// the legacy ledger planner (modules/external) into a -t
// list file whose summed request cost fits
// rate x timeout x 0.5, severity-priority packed, per-flow
// filter signature, clean-exit-only done marks. Planner
// failure blocks the job by name -- whole-dir fallback is
// the NEXT113 timeout bug and never returns. After the run
// the -o partial file is merged into the parse input
// (timeout/kill findings are candidates, not lost), the
// ledger commits the real outcome, and a parsed-count
// journal amendment carries dispatched/runnable coverage:
// a clean 0-finding shard is proven-clean (done), never
// degraded-empty, and a timeout shard is never done.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/modules/external"
)

// multiflowNucleiShardFlows are the ledger-sharded nuclei
// flows. f6 reconfirm is one named template, no shard.
var multiflowNucleiShardFlows = map[string]bool{
	"nuclei.tech-shard":             true,
	"nuclei.exposure-shard":         true,
	"nuclei.dast-fuzz":              true,
	"nuclei.f4-oast-shard":          true,
	"nuclei.f5-authenticated-shard": true,
}

type multiflowNucleiShard struct {
	plan    *external.NucleiShardPlan
	outFile string
}

// multiflowPlanNucleiShard prices one shard job and stamps
// template=<list file> + output_file=<jsonl> on the job.
// Returns (shard, "") on success, (nil, "") when the flow is
// not a shard flow or a producer already proved a single
// template file, (nil, blockedReason) on a named planner
// failure. rate is the runner rate; the planner prices at
// the same cap the argv builder enforces (5, dast 2).
func multiflowPlanNucleiShard(runDir string, job *multiflow.Job, rate int) (*multiflowNucleiShard, string) {
	if !multiflowNucleiShardFlows[job.FlowID] {
		return nil, ""
	}
	tmpl := strings.TrimSpace(job.Attrs["template"])
	if tmpl == "" {
		return nil, "" // argv builder names the missing input
	}
	if st, err := os.Stat(tmpl); err == nil && !st.IsDir() {
		// Producer-proved single template/list file: not a
		// directory universe, no ledger to price. Named in
		// attrs so the ledger never claims shard coverage.
		job.Attrs["nuclei_coverage"] = "producer-file (ledger planner skipped, single proved template)"
		return nil, ""
	}
	if runDir == "" {
		return nil, "argv-gap:nuclei-shard:" + job.FlowID + " needs a run dir for the shard list file"
	}
	raw := strings.TrimSpace(job.Attrs["url"])
	if raw == "" {
		raw = strings.TrimSpace(job.Attrs["base_url"])
	}
	if raw == "" {
		raw = job.Target
	}
	r := rate
	if r <= 0 {
		r = 1
	}
	if r > 5 {
		r = 5
	}
	req := external.NucleiShardRequest{
		FlowID:      job.FlowID,
		TemplateDir: tmpl,
		TargetURL:   raw,
		Rate:        r,
		Timeout:     time.Duration(multiflowJobTimeout(job.Cost)) * time.Second,
		Auth:        strings.TrimSpace(job.Attrs["header"]) != "",
		ListDir:     runDir,
	}
	switch job.FlowID {
	case "nuclei.tech-shard":
		req.Tags = job.Attrs["tags"]
		if strings.TrimSpace(req.Tags) == "" {
			req.Tags = job.Attrs["tech"]
		}
	case "nuclei.exposure-shard":
		req.Severity = "info,low,medium"
	case "nuclei.dast-fuzz":
		req.DAST = true
		if req.Rate > 2 {
			req.Rate = 2
		}
	}
	plan, err := external.PlanNucleiMultiflowShard(req)
	if err != nil {
		return nil, fmt.Sprintf("blocked:nuclei-shard:%s planner refused whole-dir fallback: %s (dispatched 0 of %d runnable, %d raw)",
			job.FlowID, err.Error(), plan.Runnable, plan.Raw)
	}
	outFile := runDir + string(os.PathSeparator) +
		"multiflow-" + job.FlowID + "-" + job.ID() + ".jsonl"
	job.Attrs["template"] = plan.ListFile
	job.Attrs["output_file"] = outFile
	job.Attrs["nuclei_coverage"] = plan.Summary
	return &multiflowNucleiShard{plan: plan, outFile: outFile}, ""
}

// multiflowNucleiMergePartial merges the -o JSONL file into
// the stdout parse input, exact-line deduped, and counts
// parsed finding records (JSON objects carrying a
// template-id) across the merged set. A missing/unreadable
// -o file on a clean exit is unproven (-1): the caller must
// not claim proven-clean. On timeout the file is the partial
// harvest; missing file = 0 partial records, still named.
func multiflowNucleiMergePartial(stdout []byte, outFile string, cleanExit bool) ([]byte, int) {
	seen := map[string]bool{}
	var lines []string
	for _, line := range strings.Split(string(stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		if cleanExit {
			return stdout, -1
		}
		return []byte(strings.Join(lines, "\n")), multiflowNucleiParsedCount(lines)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return []byte(strings.Join(lines, "\n")), multiflowNucleiParsedCount(lines)
}

func multiflowNucleiParsedCount(lines []string) int {
	n := 0
	for _, line := range lines {
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		if _, ok := obj["template-id"]; ok {
			n++
		} else if _, ok := obj["template_id"]; ok {
			n++
		}
	}
	return n
}

// multiflowNucleiCommitOutcome maps the choke-point status
// to the ledger outcome: clean exit only marks done;
// timeout/stalled halves the next shard; failed changes no
// coverage. A clean exit whose -o file could not be read is
// unproven, not clean.
func multiflowNucleiCommitOutcome(st discovery.ToolStatus, parsed int) string {
	switch {
	case st.Status == "timeout":
		return "timeout"
	case st.Status == "stalled":
		return "stalled"
	case st.ExitCode == 0 && parsed >= 0:
		return "clean"
	default:
		return "failed"
	}
}

// multiflowNucleiJournalAmendment records the parsed-count
// proof row for a shard run: dispatched/runnable coverage in
// scopeContext, parsed finding count, real exit. The choke
// point journals the raw run first (stdout-only judgement:
// a clean 0-finding shard reads degraded-empty there); this
// amendment is the runner's parsed verdict, the same shape
// the legacy nuclei lane journals as its final row. Clean +
// parsed>=0 records done; timeout/failed keep their status
// with the partial parsed count named.
func multiflowNucleiJournalAmendment(argv []string, st discovery.ToolStatus, merged []byte, parsed int, coverage string) {
	errStr := ""
	if st.Status == "timeout" || st.Status == "stalled" || st.ExitCode != 0 || parsed < 0 {
		errStr = st.Note
		if parsed < 0 && errStr == "" {
			errStr = "degraded-empty: exit 0 but nuclei -o output file unreadable, shard unproven"
		}
	}
	p := parsed
	core.JournalToolRunParsed("nuclei", argv, st.ExitCode, st.DurationMS,
		merged, nil, errStr, &p,
		"multiflow nuclei shard NEXT115 parsed-amendment: "+coverage)
}
