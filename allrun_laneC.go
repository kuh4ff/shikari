package main

// Lane C (ALLRUN, 25 Dec 2026): hunt scheduling audit fix.
//
// Audit finding: default hunt/auto scheduled only 9 of the 13
// top-level modules (targets.DefaultModules). h05, h06, h08 and
// burp-otp were never scheduled by default, so their rows read
// not-scheduled-this-command even though each already has an
// honest named gate/input skip inside cmdHunt (h06 --approve
// graphql, h08 --approve race + race-targets, h05/burp-otp
// --har). Scheduling is not approval: this lane schedules every
// module by default and lets each module's own named gate decide
// run vs named-skip. No gate is granted here, scope guard is
// untouched, and an explicit --modules list still overrides.
//
// Tools: the multiflow worklist (the all-tools scheduler) defaulted
// to SHIKARI_MULTIFLOW=observe, i.e. jobs recorded, nothing
// executed -- the single biggest not-scheduled wajah for catalog
// tools in a default hunt. --all-tools is the explicit per-run
// opt-in that turns the worklist ON (and forces the external
// tail). An operator-set SHIKARI_MULTIFLOW=off is respected and
// named, never silently overridden. Approve gates inside the
// worklist (payloads/bruteforce/exploit/portscan) and the scope
// fail-closed checks stay exactly as they were: --all-tools
// schedules, it does not approve.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"shikari/tools"
)

// allRunModules is the canonical all-modules schedule: every
// top-level cmdHunt module, gated ones included (their gates
// decide). bugclasses/psw expand to their full hunter sets
// inside cmdHunt, so single slugs need no separate scheduling.
func allRunModules() []string {
	return []string{
		"a01", "a05", "h02", "h05", "burp-otp", "h06", "h08",
		"h16_clientside", "pack-live", "pack-inventory", "ai-pack",
		"share-link", "bugclasses", "psw",
	}
}

// allRunRequested reports whether args ask for the all-modules
// schedule: --all-modules, --all-tools, or --modules all|*.
func allRunRequested(args []string) bool {
	if hasFlag(args, "--all-modules") || hasFlag(args, "--all-tools") {
		return true
	}
	m := strings.TrimSpace(strings.ToLower(flagVal(args, "--modules", "")))
	return m == "all" || m == "*"
}

// resolveAllRunModules expands an all-modules request to the full
// schedule. Any other module list (default or explicit) is
// returned unchanged -- explicit --modules always wins.
func resolveAllRunModules(args []string, mods []string) []string {
	if !allRunRequested(args) {
		return mods
	}
	return allRunModules()
}

// applyAllToolsMode arms the multiflow worklist for --all-tools.
// Returns true when the worklist will execute. Scheduling only:
// per-gate approvals and scope checks inside the worklist are
// unchanged. An explicit SHIKARI_MULTIFLOW=off wins and is named.
func applyAllToolsMode(args []string) bool {
	if !hasFlag(args, "--all-tools") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SHIKARI_MULTIFLOW"))) {
	case "on":
		fmt.Println("hunt: --all-tools: multiflow worklist already ON (SHIKARI_MULTIFLOW=on); approve gates + scope guard unchanged")
		return true
	case "off":
		fmt.Println("hunt: --all-tools: SHIKARI_MULTIFLOW=off is set by the operator -- respected, worklist stays OFF; unset it to let --all-tools execute tool flows (named, not silent)")
		return false
	default: // unset / observe / invalid: the flag is the explicit opt-in
		_ = os.Setenv("SHIKARI_MULTIFLOW", "on")
		fmt.Println("hunt: --all-tools: multiflow worklist ON for this run (was observe: jobs recorded, nothing executed); approve gates (payloads/bruteforce/exploit/portscan) + scope guard unchanged -- scheduling is not approval")
		return true
	}
}

// scheduleAuditLines is the hunt-start scheduling hisaab: which
// modules are scheduled, which scheduled modules are gate/input
// held (named, with the exact unblock), and the catalog-tool
// denominator split by contract trigger/gate. Counts derive from
// the live contracts, never hard-coded.
func scheduleAuditLines(mods []string, args []string) []string {
	scheduled := map[string]bool{}
	for _, m := range mods {
		scheduled[strings.TrimSpace(m)] = true
	}
	var missing []string
	for _, m := range allRunModules() {
		if !scheduled[m] {
			missing = append(missing, m)
		}
	}
	lines := []string{fmt.Sprintf("schedule: %d/%d top-level modules scheduled (%s)",
		len(allRunModules())-len(missing), len(allRunModules()), strings.Join(mods, ","))}
	if len(missing) > 0 {
		lines = append(lines, "schedule: NOT scheduled (explicit --modules): "+strings.Join(missing, ",")+
			" -- pass --all-modules (or drop --modules) to schedule every module; gated modules then named-skip on their own gate")
	}
	// Gate/input holds on scheduled modules: named up front so a
	// later skip is never read as not-scheduled.
	if scheduled["h06"] && !approveWithConsent(args, ".", "graphql") {
		lines = append(lines, "schedule: h06 scheduled, gate-held: needs --approve graphql (named skip, not not-scheduled)")
	}
	if scheduled["h08"] && !approveWithConsent(args, ".", "race") {
		lines = append(lines, "schedule: h08 scheduled, gate-held: needs --approve race + config/race-targets.json (named skip, not not-scheduled)")
	}
	if scheduled["burp-otp"] && flagVal(args, "--har", "") == "" {
		lines = append(lines, "schedule: burp-otp scheduled, input-held: needs --har <trace.har> (named skip, not not-scheduled)")
	}
	if contracts, err := tools.Contracts(); err == nil {
		feeds, signal, neverAuto := 0, 0, 0
		gates := map[string]int{}
		for _, c := range contracts {
			if c.FeedsHunt {
				feeds++
			}
			switch c.Trigger {
			case "signal":
				signal++
			case "never-auto":
				neverAuto++
			}
			if c.ApproveGate != "" && c.ApproveGate != "none" {
				gates[c.ApproveGate]++
			}
		}
		mode := multiflowMode()
		lines = append(lines, fmt.Sprintf(
			"schedule: catalog tools %d (feeds-hunt %d, signal-triggered %d, manual/never-auto %d named not-applicable); approve-gated %v; multiflow worklist mode=%s%s",
			len(contracts), feeds, signal, neverAuto, gates, mode,
			map[bool]string{true: " -- pass --all-tools to execute tool flows (gates/scope unchanged)", false: ""}[mode != "on"]))
	}
	return lines
}

var allRunRawLinkRe = regexp.MustCompile(`\]\((raw/[^)]+|chapters/[^)]+)\)`)

// verifyReportToolExcerpts is the on-disk report verify: every
// registry row in report.md must carry a non-empty output excerpt
// and raw/chapter links whose targets exist non-empty in the
// bundle dir. assertBundleCounts checks the in-memory file map
// before writing; this checks what actually landed on disk, so a
// truncated/partial write cannot pass as a complete report.
func verifyReportToolExcerpts(bundleDir string) error {
	data, err := os.ReadFile(filepath.Join(bundleDir, "report.md"))
	if err != nil {
		return fmt.Errorf("report verify: %w", err)
	}
	rows := 0
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "registry-row ") {
			continue
		}
		rows++
		i := strings.Index(line, "output excerpt:")
		if i < 0 {
			return fmt.Errorf("report verify: registry row %d has no output excerpt: %.120s", rows, line)
		}
		excerpt := line[i+len("output excerpt:"):]
		if j := strings.Index(excerpt, " | output:"); j >= 0 {
			excerpt = excerpt[:j]
		}
		if strings.TrimSpace(excerpt) == "" {
			return fmt.Errorf("report verify: registry row %d has an empty output excerpt: %.120s", rows, line)
		}
		links := allRunRawLinkRe.FindAllStringSubmatch(line, -1)
		if len(links) == 0 {
			return fmt.Errorf("report verify: registry row %d has no raw/chapter link: %.120s", rows, line)
		}
		for _, l := range links {
			fi, err := os.Stat(filepath.Join(bundleDir, filepath.FromSlash(l[1])))
			if err != nil || fi.Size() == 0 {
				return fmt.Errorf("report verify: registry row %d link %s missing/empty on disk", rows, l[1])
			}
		}
	}
	if rows == 0 {
		return fmt.Errorf("report verify: report.md has no registry rows (har tool/hunter ka hisaab missing)")
	}
	return nil
}
