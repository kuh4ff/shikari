package main

// Hunt-start install consent (NEXT5, 26 Dec 2026).
//
// Before: fresh-HOME `hunt --all-tools` printed a missing-tools
// preflight line and then hunted anyway — 83 tool-missing skips
// surfaced only in the report, no consent question, no install.
// User goal: SHIKARI khud sab kare, user bas target+login de,
// consent ek baar clear.
//
// Now, before the first target request, cmdHunt runs this flow:
//   1. Plan: distinct missing installable tools + size estimate
//      (tools.PlanInstallConsent; manual/blocked named, never
//      auto-installed).
//   2. ONE consent: interactive prompt, or --yes typed for this
//      run. --yes is INSTALL consent only — it grants no
//      approve gate, no payloads, no auto-approve (those stay
//      exactly as gated as before).
//   3. Bina consent download 0: --no-install, prompt-no,
//      non-interactive/no-TTY/TUI (cannot ask) all download
//      nothing and name every skip in install-consent.json +
//      discovery/missing-tools.json, so the report carries the
//      wajah, not a silent gap.
//   4. Consent ke baad: sequential install with [i/N] progress,
//      resumable downloads (tools/download_resume_next5.go),
//      checksum-verified routes, failures named and the hunt
//      continues degraded — install failure never kills a hunt
//      the user already authorised, and never fakes coverage.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// installConsentRecord is install-consent.json in the run dir:
// the audit trail the report bundle ships (journal/
// install-consent.json). Counts are distinct tools.
type installConsentRecord struct {
	Generated string               `json:"generated"`
	Decision  string               `json:"decision"` // nothing-missing|yes-flag|prompt-yes|prompt-no|no-install-flag|env-off|not-asked-non-interactive|not-asked-tui
	Plan      tools.ConsentPlan    `json:"plan"`
	Installed []string             `json:"installed,omitempty"`
	Failed    map[string]string    `json:"failed,omitempty"`
	Skipped   []installConsentSkip `json:"skipped,omitempty"`
	Downloads int                  `json:"downloads_started"`
	Note      string               `json:"note"`
}

type installConsentSkip struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
}

// installConsentForwardArgs carries the install-consent flags
// from auto's args into the hunt phase args.
func installConsentForwardArgs(args []string) []string {
	var out []string
	if hasFlag(args, "--yes") {
		out = append(out, "--yes")
	}
	if hasFlag(args, "--no-install") {
		out = append(out, "--no-install")
	}
	if v := flagVal(args, "--install-tools", ""); v != "" {
		out = append(out, "--install-tools", v)
	}
	return out
}

// huntInstallConsent is the cmdHunt entry point. A returned
// error refuses the hunt BEFORE any target request (flag
// conflict / unknown --install-tools name); every other outcome
// (declined, not-asked, partial install failure) returns nil
// and the hunt proceeds with named skips.
func huntInstallConsent(args []string, runDir string) error {
	// term.IsTerminal, not a char-device stat: /dev/null is a
	// character device too, and a hunt with stdin </dev/null
	// must be not-asked (0 downloaded), never prompt-no.
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && !hasFlag(args, "--non-interactive") && huntSource != "tui"
	_, err := runInstallConsentFlow(args, runDir, os.Stdin, os.Stdout, interactive, nil, nil)
	return err
}

func runInstallConsentFlow(args []string, runDir string, in io.Reader, out io.Writer,
	interactive bool,
	installOne func(name string) error,
	installWSL func(ctx context.Context, names []string) (map[string]string, error),
) (installConsentRecord, error) {
	yes := hasFlag(args, "--yes")
	noInstall := hasFlag(args, "--no-install")
	if yes && noInstall {
		return installConsentRecord{}, fmt.Errorf("hunt refuses: --yes (install consent) and --no-install contradict each other - pass exactly one")
	}
	subset := flagVal(args, "--install-tools", "")
	plan, unknown, err := tools.PlanInstallConsent(nil, nil, subset)
	if err != nil {
		// Catalog unreadable: named, hunt continues (preflight
		// and per-tool skips still tell the truth downstream).
		fmt.Fprintf(out, "install-consent: plan unavailable (%s) - 0 downloaded, missing tools will named-skip in the report\n", core.Redact(err.Error()))
		return installConsentRecord{Decision: "plan-unavailable"}, nil
	}
	if len(unknown) > 0 {
		return installConsentRecord{}, fmt.Errorf("hunt refuses: --install-tools names not in the catalog: %s - nothing downloaded, fix the name(s) and re-run", strings.Join(unknown, ", "))
	}
	rec := installConsentRecord{
		Generated: time.Now().UTC().Format(time.RFC3339),
		Plan:      plan,
		Note:      "size is a method-based estimate (catalog carries no byte sizes; no network probe before consent); actual bytes in download progress lines. --yes/prompt-yes is install consent only, never an approve gate.",
	}
	installable := plan.Installable()
	fmt.Fprintf(out, "install-consent: catalog %d distinct tool(s): present %d, missing installable %d (native %d, wsl %d), manual/catalog-only %d, blocked %d\n",
		plan.CatalogTotal, plan.Present, installable, len(plan.Native), len(plan.WSL), len(plan.Manual), len(plan.Blocked))
	for _, r := range append(append([]tools.ConsentTool{}, plan.Manual...), plan.Blocked...) {
		rec.Skipped = append(rec.Skipped, installConsentSkip{Tool: r.Name, Reason: r.SkipReason})
	}
	if installable == 0 {
		rec.Decision = "nothing-missing"
		fmt.Fprintln(out, "install-consent: nothing installable missing - no download needed")
		writeInstallConsentRecord(runDir, rec)
		return rec, nil
	}
	var names []string
	for _, r := range append(append([]tools.ConsentTool{}, plan.Native...), plan.WSL...) {
		names = append(names, r.Name)
	}
	sort.Strings(names)
	shown := names
	more := ""
	if len(shown) > 20 {
		shown, more = shown[:20], fmt.Sprintf(" ... +%d more (full list in install-consent.json)", len(names)-20)
	}
	fmt.Fprintf(out, "install-consent: %d tool(s) to install, ~%s estimated download+disk (estimate, actual varies): %s%s\n",
		installable, tools.HumanBytes(plan.EstBytes), strings.Join(shown, ", "), more)
	fmt.Fprintf(out, "install-consent: destination %s (per-user, no admin/sudo); checksum-verified install routes; interrupted downloads resume from .part\n", plan.Bundled)

	decision := ""
	switch {
	case noInstall:
		decision = "no-install-flag"
	case os.Getenv("SHIKARI_INSTALL_CONSENT") == "off":
		decision = "env-off"
	case yes:
		decision = "yes-flag"
	case !interactive:
		if huntSource == "tui" {
			decision = "not-asked-tui"
		} else {
			decision = "not-asked-non-interactive"
		}
	default:
		decision = askInstallConsent(in, out, installable, plan.EstBytes)
	}
	rec.Decision = decision

	if decision != "yes-flag" && decision != "prompt-yes" {
		// Bina consent download 0. Every installable tool gets
		// a named skip reason in the record + missing-tools
		// aggregate the report already ships.
		reason := map[string]string{
			"prompt-no":                 "install-consent-declined: user answered no at hunt start",
			"no-install-flag":           "install-consent-disabled: --no-install given",
			"env-off":                   "install-consent-disabled: SHIKARI_INSTALL_CONSENT=off",
			"not-asked-non-interactive": "install-consent-not-asked: non-interactive/no TTY, consent cannot be asked and is never assumed",
			"not-asked-tui":             "install-consent-not-asked: TUI hunt cannot prompt on stdin; run `shikari tools install all --yes` once, or hunt from CLI with --yes",
		}[decision]
		for _, n := range names {
			rec.Skipped = append(rec.Skipped, installConsentSkip{Tool: n, Reason: reason})
			recordConsentMissing(runDir, n, reason)
		}
		fmt.Fprintf(out, "install-consent: %s - 0 downloaded, %d tool(s) will named-skip (wajah install-consent.json + report me). Install raasta: re-run hunt with --yes, or `shikari tools install all --yes` once.\n",
			decision, installable)
		writeInstallConsentRecord(runDir, rec)
		return rec, nil
	}

	// Consent clear: install sab, ek-ek, progress ke saath.
	// The consent also covers the per-user Go/Node bootstrap
	// fallbacks an install may need (pinned, checksum-verified,
	// no sudo) — same rule as `tools install --yes`.
	tools.SetGoBootstrapConsent(true)
	fmt.Fprintf(out, "install-consent: consent clear (%s) - installing %d tool(s), then hunt. Approve gates unchanged: --yes grants no payload/exploit approval.\n",
		decision, installable)
	missingPlan := tools.MissingPlan{Manual: map[string]string{}, Unknown: map[string]string{}}
	byName := map[string]tools.ConsentTool{}
	for _, r := range plan.Native {
		missingPlan.Windows = append(missingPlan.Windows, r.Name)
		byName[r.Name] = r
	}
	for _, r := range plan.WSL {
		missingPlan.WSL = append(missingPlan.WSL, r.Name)
		byName[r.Name] = r
	}
	rec.Downloads = installable
	idx := 0
	res := tools.InstallMissingProgress(context.Background(), missingPlan, installOne, installWSL,
		func(name, status, detail string) {
			switch status {
			case "start":
				idx++
				r := byName[name]
				fmt.Fprintf(out, "install-consent: [%d/%d] %s (%s, ~%s est) ...\n",
					idx, installable, name, r.Method, tools.HumanBytes(r.EstBytes))
			case "ok":
				fmt.Fprintf(out, "install-consent: ok %s\n", name)
			case "fail":
				fmt.Fprintf(out, "install-consent: FAIL %s: %s (named skip, hunt continues; retry resumes)\n",
					name, core.Redact(detail))
			}
		})
	rec.Installed = res.Installed
	rec.Failed = map[string]string{}
	for name, why := range res.Failed {
		rec.Failed[name] = core.Redact(why)
		rec.Skipped = append(rec.Skipped, installConsentSkip{
			Tool: name, Reason: "install-failed: " + core.Redact(why)})
		recordConsentMissing(runDir, name, "install-failed after consent: "+core.Redact(why))
	}
	if len(rec.Failed) == 0 {
		rec.Failed = nil
	}
	fmt.Fprintf(out, "install-consent: done - %d installed, %d failed (distinct, of %d consented); hunt ab shuru\n",
		len(rec.Installed), len(res.Failed), installable)
	writeInstallConsentRecord(runDir, rec)
	return rec, nil
}

// askInstallConsent asks the ONE question. Default is No:
// Enter, EOF, or an unrecognised answer after one re-ask all
// decline — consent is never assumed.
func askInstallConsent(in io.Reader, out io.Writer, n int, estBytes int64) string {
	reader := bufio.NewReader(in)
	for attempt := 0; attempt < 2; attempt++ {
		fmt.Fprintf(out, "install-consent: install all %d missing tool(s) now (~%s est), then hunt? [y/N]: ",
			n, tools.HumanBytes(estBytes))
		line, err := reader.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		switch ans {
		case "y", "yes":
			return "prompt-yes"
		case "", "n", "no":
			return "prompt-no"
		}
		if err != nil {
			return "prompt-no"
		}
		fmt.Fprintln(out, "install-consent: not recognised - type y to install all, or n/Enter to hunt without them.")
	}
	return "prompt-no"
}

// recordConsentMissing feeds the existing missing-tools
// aggregate (report bundle + setup consume it), deduped by
// tool, first reason wins.
func recordConsentMissing(runDir, name, reason string) {
	discovery.RecordMissingTool(filepath.Join(runDir, "discovery"), discovery.ToolStatus{
		Tool: name,
		Note: "tool-missing-" + runtime.GOOS + ": " + reason,
	})
}

func writeInstallConsentRecord(runDir string, rec installConsentRecord) {
	if runDir == "" {
		runDir = "."
	}
	sort.Slice(rec.Skipped, func(i, j int) bool { return rec.Skipped[i].Tool < rec.Skipped[j].Tool })
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(runDir, "install-consent.json"), append(data, '\n'), 0o644)
}
