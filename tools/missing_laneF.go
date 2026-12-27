package tools

// Lane F (19 Dec 2026 NO-SKIP wave): consume
// discovery/missing-tools.json (Lane A aggregate) as ONE setup
// install action. Before: missing tools skipped per-hunt with
// a reason and nothing ever installed them. Now setup/doctor
// plan the whole distinct list once, the user approves once,
// windows tools install via Install, linux-only tools install
// inside the WSL distro via InstallWSLPack list pack, and
// catalog-only/manual tools get a named state instead of a
// skip. Stdlib only (tools package rule).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// MissingEntry mirrors discovery.MissingTool (duplicated shape:
// tools must not import discovery).
type MissingEntry struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
	Note   string `json:"note"`
}

// ReadMissingTools loads a missing-tools.json aggregate.
// Missing file = empty list, not an error.
func ReadMissingTools(path string) ([]MissingEntry, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []MissingEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("missing-tools %s does not parse: %w", path, err)
	}
	return entries, nil
}

// MissingPlan is the distinct, deduped install plan for one
// missing-tools list. Counts are distinct tools.
type MissingPlan struct {
	Windows []string          `json:"windows"` // install/repair on this OS
	WSL     []string          `json:"wsl"`     // install inside the distro
	Manual  map[string]string `json:"manual"`  // catalog-only/manual: named state
	Unknown map[string]string `json:"unknown"` // not in catalog: named state
}

// ManualNeverAutoTools is the hardware/manual class that must
// never be auto-installed-and-run: radio/device tools and
// exploitation frameworks. Kept small and explicit; the
// contracts table (contracts_wave9.go) carries the full
// manual-never-auto notes per tool.
var ManualNeverAutoTools = map[string]string{
	"msfconsole": "metasploit framework: manual approve-gated exploitation tier, never auto-run",
	"metasploit": "manual approve-gated exploitation tier, never auto-run",
	"adb":        "own/lab Android device only",
}

// PlanMissingInstall classifies each distinct missing tool.
// A tool already resolvable is dropped from the plan (stale
// aggregate from an older session must not reinstall).
func PlanMissingInstall(cat *Catalog, missing []MissingEntry) MissingPlan {
	plan := MissingPlan{Manual: map[string]string{}, Unknown: map[string]string{}}
	byName := map[string]*Tool{}
	for i := range cat.Tools {
		byName[cat.Tools[i].Name] = &cat.Tools[i]
		byName[cat.Tools[i].Binary] = &cat.Tools[i]
	}
	seen := map[string]bool{}
	for _, m := range missing {
		name := strings.TrimSpace(m.Tool)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if why, manual := ManualNeverAutoTools[name]; manual {
			plan.Manual[name] = why
			continue
		}
		t, ok := byName[name]
		if !ok {
			plan.Unknown[name] = "not in the installable catalog (strategy-profile-only or renamed): named state, not a skip"
			continue
		}
		if _, _, resolved := Resolve(t.Binary); resolved && t.SupportsCurrentOS() {
			continue // stale aggregate: already present
		}
		if t.SupportsCurrentOS() {
			plan.Windows = append(plan.Windows, t.Name)
		} else {
			plan.WSL = append(plan.WSL, t.Name)
		}
	}
	sort.Strings(plan.Windows)
	sort.Strings(plan.WSL)
	return plan
}

// MissingInstallResult is the distinct-count outcome.
type MissingInstallResult struct {
	Installed []string          `json:"installed"`
	Failed    map[string]string `json:"failed"`
	Manual    map[string]string `json:"manual"`
	Unknown   map[string]string `json:"unknown"`
	// Partial names failed tools with a resumable .part kept
	// on disk (tool -> .part path), PartialSize its bytes.
	Partial     map[string]string `json:"partial,omitempty"`
	PartialSize map[string]int64  `json:"partial_size,omitempty"`
	// Summary is InstallSummaryLines: every distinct tool
	// named once with its final state.
	Summary []string `json:"summary,omitempty"`
}

// InstallMissing executes a plan after the ONE setup approval.
// Installers are injectable for tests; nil = real Install /
// InstallWSLPack. WSL tools go as one list pack so apt runs
// once inside the distro, not per tool.
func InstallMissing(ctx context.Context, plan MissingPlan,
	installOne func(name string) error,
	installWSL func(ctx context.Context, names []string) (map[string]string, error),
) MissingInstallResult {
	return InstallMissingProgress(ctx, plan, installOne, installWSL, nil)
}

// InstallMissingProgress is InstallMissing with a per-tool
// progress callback (NEXT5 install-consent): onEvent(name,
// status, detail) with status start|ok|fail, so a hunt-start
// consent install shows [i/N] movement instead of silence.
// A failure never stops the rest; every outcome is named in
// the result (distinct counts).
func InstallMissingProgress(ctx context.Context, plan MissingPlan,
	installOne func(name string) error,
	installWSL func(ctx context.Context, names []string) (map[string]string, error),
	onEvent func(name, status, detail string),
) MissingInstallResult {
	res := MissingInstallResult{Failed: map[string]string{}, Manual: plan.Manual, Unknown: plan.Unknown, Partial: map[string]string{}, PartialSize: map[string]int64{}}
	if installOne == nil {
		installOne = func(name string) error {
			_, err := Install(name)
			return err
		}
	}
	if installWSL == nil {
		installWSL = func(ctx context.Context, names []string) (map[string]string, error) {
			r, err := InstallWSLPack(ctx, WSLPackOptions{Pack: "list:" + strings.Join(names, ",")})
			if err != nil {
				return nil, err
			}
			return r.Blocked, nil
		}
	}
	emit := func(name, status, detail string) {
		if onEvent != nil {
			onEvent(name, status, detail)
		}
	}
	// NEXT32 preflight: estimate vs free named before the
	// first download byte, and every outcome persisted
	// per-tool (install-state.json) as it lands.
	{
		var all []string
		all = append(all, plan.Windows...)
		all = append(all, plan.WSL...)
		emit("", "preflight", PlanPreflightLine(all))
		for name, why := range plan.Manual {
			_ = RecordInstallState(name, "manual", why, "")
		}
		for name, why := range plan.Unknown {
			_ = RecordInstallState(name, "unknown", why, "")
		}
	}
	recordOutcome := func(name string) {
		if why, failed := res.Failed[name]; failed {
			if part, size := PartialPartFor(name); part != "" {
				res.Partial[name] = part
				res.PartialSize[name] = size
				_ = RecordInstallState(name, "partial", why, part)
			} else {
				delete(res.Partial, name)
				delete(res.PartialSize, name)
				_ = RecordInstallState(name, "failed", why, "")
			}
			return
		}
		delete(res.Partial, name)
		delete(res.PartialSize, name)
		_ = RecordInstallState(name, "installed", "", "")
	}
	diskFullStreak := 0
	for i, name := range plan.Windows {
		emit(name, "start", "")
		if err := installOne(name); err != nil {
			res.Failed[name] = err.Error()
			emit(name, "fail", err.Error())
			if IsDiskFullError(err) {
				diskFullStreak++
			} else {
				diskFullStreak = 0
			}
			// NEXT20 live evidence: quota filled mid-install
			// and the loop ground through 65 sequential
			// doomed installs (apt closures, go fallbacks,
			// pip) for ~25 minutes, each failing the same
			// named way. Three consecutive disk-full
			// failures prove the destination cannot accept
			// bytes: abort the rest named, immediately.
			// Partial downloads/.deb caches stay, so freeing
			// space and re-running resumes where this stopped.
			if diskFullStreak >= 3 && i+1 < len(plan.Windows) {
				for _, rest := range plan.Windows[i+1:] {
					emit(rest, "start", "")
					res.Failed[rest] = "install-aborted-disk-full: destination full/quota after 3 consecutive disk-full failures; free space and re-run (partial downloads resume)"
					recordOutcome(rest)
					emit(rest, "fail", res.Failed[rest])
				}
				break
			}
		} else {
			diskFullStreak = 0
			res.Installed = append(res.Installed, name)
			emit(name, "ok", "")
		}
		recordOutcome(name)
	}
	// NEXT20: one retry pass for transient-shaped failures
	// only (network reset / 5xx / timeout — see
	// IsTransientInstallError). A fresh-HOME Yes install runs
	// ~95 sequential installs; one network blip used to leave
	// that tool missing for the whole hunt even though the
	// same install succeeds seconds later (downloads resume
	// from .part). Deterministic failures (checksum, verify,
	// disk-full, catalog) are never retried: identical input,
	// identical outcome, named once.
	for _, name := range plan.Windows {
		why, failed := res.Failed[name]
		if !failed || !IsTransientInstallError(fmt.Errorf("%s", why)) {
			continue
		}
		emit(name, "retry", why)
		if err := installOne(name); err != nil {
			res.Failed[name] = err.Error() + " (after 1 transient retry)"
			recordOutcome(name)
			emit(name, "fail", res.Failed[name])
		} else {
			delete(res.Failed, name)
			res.Installed = append(res.Installed, name)
			recordOutcome(name)
			emit(name, "ok", "after transient retry")
		}
	}
	if len(plan.WSL) > 0 {
		for _, name := range plan.WSL {
			emit(name, "start", "wsl pack")
		}
		blocked, err := installWSL(ctx, plan.WSL)
		if err != nil {
			for _, name := range plan.WSL {
				res.Failed[name] = "wsl pack: " + err.Error()
				recordOutcome(name)
				emit(name, "fail", res.Failed[name])
			}
		} else {
			for _, name := range plan.WSL {
				if why, bad := blocked[name]; bad {
					res.Failed[name] = why
					recordOutcome(name)
					emit(name, "fail", why)
				} else {
					res.Installed = append(res.Installed, name)
					recordOutcome(name)
					emit(name, "ok", "wsl")
				}
			}
		}
	}
	sort.Strings(res.Installed)
	res.Summary = InstallSummaryLines(res)
	for _, line := range res.Summary {
		emit("", "summary", line)
	}
	return res
}
