package external

// Lane D nuclei coverage truth (fix-wave 19 Dec 2026).
//
// Live fact: 995 templates selected, 994 filtered, ~1 runnable,
// 0 findings - and no warning, because the only warning fired
// when the selected dir itself held <=1 template. Coverage was
// nominal and the journal could not reconstruct why. Now the
// filter reason breakdown is counted per template, carried in
// the ledger + summary + a coverage_cap journal record, and a
// runnable-ratio COVERAGE-WARNING fires whenever runnable is a
// small fraction of raw.

import (
	"fmt"
	"sort"
	"strings"
)

// nucleiFilterReason names why a template is not runnable under
// filter f, or "" when it is runnable. First matching reason
// wins, in nuclei's own exclusion order, so reason counts sum
// exactly to FilteredOut.
func (m nucleiTemplateMeta) filterReason(f nucleiTemplateFilter) string {
	if m.SelfContained {
		return "self-contained"
	}
	hasAllowed := false
	for _, p := range m.Protocols {
		if nucleiExcludedProtocols[p] {
			return "excluded-protocol:" + p
		}
		if nucleiAllowedProtocols[p] {
			hasAllowed = true
		}
	}
	if len(m.Protocols) > 0 && !hasAllowed {
		return "no-allowed-protocol"
	}
	if f.Severity != "" && m.Severity != "" && !nucleiSeverityIn(f.Severity, m.Severity) {
		return "severity:" + m.Severity
	}
	tagSet := map[string]bool{}
	for _, t := range m.Tags {
		tagSet[t] = true
		if nucleiExcludeTagSet[t] {
			return "excluded-tag:" + t
		}
	}
	if !f.DAST && tagSet["dast"] {
		return "dast"
	}
	if len(f.Tags) > 0 && len(m.Tags) > 0 {
		any := false
		for _, t := range f.Tags {
			if tagSet[t] {
				any = true
				break
			}
		}
		if !any {
			return "tag-mismatch"
		}
	} else if f.Tag != "" && len(m.Tags) > 0 && !tagSet[f.Tag] {
		return "tag-mismatch"
	}
	return ""
}

// nucleiReasonBreakdown renders reason counts deterministically:
// "severity:low=400, excluded-tag:intrusive=12, ..." sorted by
// count desc, then reason asc. Empty map renders "none".
func nucleiReasonBreakdown(reasons map[string]int) string {
	if len(reasons) == 0 {
		return "none"
	}
	type kv struct {
		k string
		v int
	}
	var rows []kv
	for k, v := range reasons {
		if v > 0 {
			rows = append(rows, kv{k, v})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].v != rows[j].v {
			return rows[i].v > rows[j].v
		}
		return rows[i].k < rows[j].k
	})
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, fmt.Sprintf("%s=%d", r.k, r.v))
	}
	return strings.Join(parts, ", ")
}

// nucleiCoverageWarning is the runnable-ratio warning. It fires
// when the selected set is large but almost nothing in it can
// run (995 raw / ~1 runnable live), not only when the dir itself
// is tiny. "" means coverage is not nominal by this measure.
func nucleiCoverageWarning(raw, runnable int) string {
	if raw <= 1 {
		return "COVERAGE-WARNING: bundled 1-template set only, coverage is minimal"
	}
	if raw >= 50 && runnable*10 < raw {
		pct := float64(runnable) * 100 / float64(raw)
		return fmt.Sprintf("COVERAGE-WARNING: only %d of %d templates runnable (%.1f%%) - nuclei coverage is nominal, 0 findings proves almost nothing",
			runnable, raw, pct)
	}
	return ""
}

// nucleiCoverageLine is the one-line journal/report record from
// which "995 selected, 994 filtered (<reasons>), 1 runnable,
// N findings" is reconstructable without any other file.
func nucleiCoverageLine(raw, filtered, runnable, shard, findings int, reasons map[string]int) string {
	line := fmt.Sprintf("nuclei coverage: %d selected, %d filtered (%s), %d runnable, shard %d dispatched, %d finding(s)",
		raw, filtered, nucleiReasonBreakdown(reasons), runnable, shard, findings)
	if w := nucleiCoverageWarning(raw, runnable); w != "" {
		line += " - " + w
	}
	return line
}

// nucleiSeverityIn reports whether sev is in a comma-separated
// severity filter ("critical,high" from the relax ladder).
func nucleiSeverityIn(csv, sev string) bool {
	for _, p := range strings.Split(csv, ",") {
		if strings.TrimSpace(p) == sev {
			return true
		}
	}
	return false
}

// nucleiNeedsRelax decides whether the planned filter universe
// is nominal and the relax ladder should widen it. Two live
// proofs: (a) runnable ratio under 5% of raw (0.149 sev-low:
// 464 of 14507 = 3.2%); (b) the severity pick excludes a
// critical pool at least half the runnable pool (0.148
// sev-high: 2138 runnable, 2020 critical filtered out - the
// highest-value templates never entered the shard universe).
// A filter already containing critical never relaxes for (b).
func nucleiNeedsRelax(led *nucleiLedger, f nucleiTemplateFilter) bool {
	if led == nil || led.Total <= 0 {
		return false
	}
	if led.RawTotal >= 100 && led.Total*20 < led.RawTotal &&
		nucleiCoverageWarning(led.RawTotal, led.Total) != "" {
		return true
	}
	if !nucleiSeverityIn(f.Severity, "critical") &&
		led.FilterReasons["severity:critical"]*2 >= led.Total {
		return true
	}
	return false
}
