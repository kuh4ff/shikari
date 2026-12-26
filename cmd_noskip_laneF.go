package main

// Lane F (19 Dec 2026 NO-SKIP wave): setup/doctor/hunt wiring
// for core/noskip + tools.PlanMissingInstall.
//
//   - setup step "noskip": default configs generated, latest
//     missing-tools.json consumed as ONE install approval
//     (windows + WSL list pack), one-time consents asked once
//     for the saveable gates and saved per target+scope.
//   - doctor check "noskip": missing list + consent + config
//     state on one honest line (doctor never mutates).
//   - approveWithConsent: --approve flag OR saved consent.
//     Exploitation gates are never in the consent store, so
//     they stay per-run approve-gated by construction.
//   - huntStartNoSkip: first-hunt default configs from the
//     real inventory (spec snapshot + race candidates).
//
// Wiring snippets (setupStepDefs, setupStepFuncs, doctor,
// h05/h06/h08 call sites) are in patch/SNIPPETS.md.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/noskip"
	"shikari/tools"
)

// consentGatesAskedOnce is the setup/target-choice ask list:
// detect/payload-class only, each with its plain consequence.
var consentGatesAskedOnce = []struct{ Gate, What string }{
	{"graphql", "GraphQL introspection on in-scope endpoints (schema read, own session when present)"},
	{"race", "bounded race bursts on YOUR confirmed race-targets, own account, state reverted"},
	{"payloads", "payload probes within the per-host rate budget (scope-guarded)"},
	{"osint", "passive OSINT lookups for in-scope hosts"},
	{"enum", "bounded enumeration within the rate budget"},
}

// latestMissingTools finds the newest session
// discovery/missing-tools.json under home (Lane A aggregate).
func latestMissingTools(home string) (string, []tools.MissingEntry, error) {
	matches, _ := filepath.Glob(filepath.Join(home, "sessions", "*", "discovery", "missing-tools.json"))
	if len(matches) == 0 {
		matches, _ = filepath.Glob(filepath.Join(home, "*", "discovery", "missing-tools.json"))
	}
	if len(matches) == 0 {
		return "", nil, nil
	}
	sort.Slice(matches, func(i, j int) bool {
		fi, _ := os.Stat(matches[i])
		fj, _ := os.Stat(matches[j])
		if fi == nil || fj == nil {
			return matches[i] < matches[j]
		}
		return fi.ModTime().After(fj.ModTime())
	})
	entries, err := tools.ReadMissingTools(matches[0])
	return matches[0], entries, err
}

// setupStepNoSkip is the setup step. Interactive: one approval
// for the whole missing list + one consent question per gate.
// Non-interactive: generates configs, reports the plan, and
// installs only when --tools-install/--wsl-install already
// carry the operator's consent (no silent downloads).
func setupStepNoSkip(home string, opts setupOpts, sio *setupIO) setupSignal {
	var notes []string
	// 1. Default configs (h05/h42/h08): never overwrite user files.
	if gen, err := noskip.EnsureDefaultConfigs(home, nil, nil); err != nil {
		return setupSignal{"noskip", "FAIL", "default config generation failed: " + core.Redact(err.Error()),
			"fix home permissions, then `shikari setup --only noskip`"}
	} else {
		created := 0
		for _, g := range gen {
			if g.Created {
				created++
			}
		}
		notes = append(notes, fmt.Sprintf("default configs: %d generated, %d kept", created, len(gen)-created))
	}

	// 2. Missing tools: one plan, one approval.
	path, missing, err := latestMissingTools(home)
	if err != nil {
		return setupSignal{"noskip", "WARN", strings.Join(notes, "; ") + "; missing-tools unreadable: " + core.Redact(err.Error()),
			"delete the corrupt " + path + "; the next hunt regenerates it"}
	}
	cat, cerr := tools.DefaultCatalog()
	if cerr != nil {
		return setupSignal{"noskip", "FAIL", "tool catalog does not load: " + core.Redact(cerr.Error()), "reinstall SHIKARI"}
	}
	plan := tools.PlanMissingInstall(cat, missing)
	notes = append(notes, fmt.Sprintf("missing plan (distinct): %d windows, %d wsl, %d manual/catalog-only, %d unknown",
		len(plan.Windows), len(plan.WSL), len(plan.Manual), len(plan.Unknown)))
	approved := opts.toolsInstall != "" || opts.wslInstall != ""
	if !approved && sio.interactive && (len(plan.Windows)+len(plan.WSL) > 0) {
		sio.printf("  %d missing tool(s) from the last hunt can install now (windows: %s; wsl: %s). Manual/catalog-only stay named, never auto-run.\n",
			len(plan.Windows)+len(plan.WSL), strings.Join(plan.Windows, ","), strings.Join(plan.WSL, ","))
		// NEXT22: askYesNo, not ask — in the setup TUI a plain
		// ask is a text field, so pressing n just typed "n"
		// into the box and the consent looked dead (every
		// other setup yes/no is single-key). Default No.
		approved = sio.askYesNo("  install all missing tools now? [y/N]: ", false)
	}
	if approved && (len(plan.Windows)+len(plan.WSL) > 0) {
		res := tools.InstallMissing(context.Background(), plan, nil, nil)
		notes = append(notes, fmt.Sprintf("install run: %d installed, %d failed (distinct)", len(res.Installed), len(res.Failed)))
		for name, why := range res.Failed {
			sio.printf("  install %s failed: %s\n", name, core.Redact(why))
		}
		if len(res.Failed) > 0 {
			return setupSignal{"noskip", "WARN", strings.Join(notes, "; "),
				"re-run `shikari setup --only noskip` to retry failures (resume: present tools drop out of the plan)"}
		}
	}

	// 3. One-time consents, bound to target+scope.
	target, scopeHash := "", ""
	if s, err := core.LoadScope(filepath.Join(home, "config", "scope.yaml")); err == nil {
		target, scopeHash = s.Target, noskip.ScopeHash(s.InScope)
	}
	if target == "" {
		notes = append(notes, "consents: no target yet, asked at target choice instead")
		return setupSignal{"noskip", "WARN", strings.Join(notes, "; "),
			"pick a target (`shikari setup --only target`), then `shikari setup --only noskip` asks consents once"}
	}
	store, err := noskip.LoadConsents(filepath.Join(home, "config", "consents.json"))
	if err != nil {
		return setupSignal{"noskip", "FAIL", core.Redact(err.Error()), "fix config/consents.json, then re-run setup"}
	}
	asked, saved := 0, 0
	for _, g := range consentGatesAskedOnce {
		if store.HasHosts(g.Gate, target, scopeHosts(home), time.Now()) {
			saved++
			continue
		}
		if !sio.interactive {
			continue
		}
		asked++
		sio.printf("  one-time consent [%s]: %s. Saved for %s only; exploitation stays per-run approve-gated.\n", g.Gate, g.What, target)
		if sio.askYesNo("  allow "+g.Gate+" for this target on future hunts? [y/N]: ", false) {
			if err := store.GrantWithHosts(g.Gate, target, scopeHash, scopeHosts(home), 0, time.Now()); err != nil {
				return setupSignal{"noskip", "FAIL", core.Redact(err.Error()), "consent store refused the grant; see error"}
			}
			saved++
		}
	}
	notes = append(notes, fmt.Sprintf("consents: %d/%d saved for %s (asked %d)", saved, len(consentGatesAskedOnce), target, asked))
	if len(plan.Windows)+len(plan.WSL) > 0 && !approved {
		return setupSignal{"noskip", "WARN", strings.Join(notes, "; "),
			"approve the one install prompt in `shikari setup --only noskip`, or pass --tools-install all --wsl-install all"}
	}
	return setupSignal{"noskip", "PASS", strings.Join(notes, "; ") + " - no skip without a named raasta", ""}
}

// doctorNoSkipCheck is the read-only doctor line.
func doctorNoSkipCheck(home string) doctorCheck {
	path, missing, err := latestMissingTools(home)
	if err != nil {
		return doctorCheck{"noskip", "WARN", "missing-tools.json unreadable: " + core.Redact(err.Error()),
			"delete it; next hunt regenerates, then `shikari setup --only noskip`"}
	}
	cat, cerr := tools.DefaultCatalog()
	if cerr != nil {
		return doctorCheck{"noskip", "FAIL", "tool catalog does not load", "reinstall SHIKARI"}
	}
	if path == "" {
		// NEXT23 fresh user: no hunt yet, so no
		// missing-tools.json and the plan is empty by
		// construction. Calling that PASS "nothing
		// installable is missing" contradicted the tools
		// line on the same doctor screen (117 missing).
		// Count the catalog directly instead.
		present, miss, linuxOnly := 0, 0, 0
		for i := range cat.Tools {
			t := &cat.Tools[i]
			if !t.SupportsCurrentOS() {
				linuxOnly++
				continue
			}
			if _, _, ok := tools.Resolve(t.Binary); ok {
				present++
			} else {
				miss++
			}
		}
		detail := fmt.Sprintf("no hunt yet (no missing-tools.json); catalog %d, %d present, %d missing, %d linux-only",
			len(cat.Tools), present, miss, linuxOnly)
		if miss > 0 {
			return doctorCheck{"noskip", "WARN", detail,
				"install with `shikari tools install all`, or say Yes on the hunt install card; missing tools skip honestly"}
		}
		return doctorCheck{"noskip", "PASS", detail + " - nothing installable is missing", ""}
	}
	plan := tools.PlanMissingInstall(cat, missing)
	detail := fmt.Sprintf("missing plan (distinct): %d windows, %d wsl, %d manual/catalog-only, %d unknown",
		len(plan.Windows), len(plan.WSL), len(plan.Manual), len(plan.Unknown))
	if len(plan.Windows)+len(plan.WSL) > 0 {
		return doctorCheck{"noskip", "WARN", detail,
			"one approval installs them all: `shikari setup --only noskip`"}
	}
	return doctorCheck{"noskip", "PASS", detail + " - nothing installable is missing", ""}
}

// approveWithConsent: explicit --approve flag OR a saved
// one-time consent for this gate+target+scope. Exploitation
// gates can never be in the store (Grant refuses them), so
// this helper cannot widen exploitation approval.
func approveWithConsent(args []string, home, gate string) bool {
	if approveHas(args, gate) {
		return true
	}
	if !noskip.SaveableGates[gate] {
		return false
	}
	// fix20261221: scope load was cwd/home-only, so a hunt
	// launched with --base outside the session tree failed the
	// load and saved consent never applied (h06/h08). Try home,
	// --base and exe ancestors; first loadable scope wins.
	var s *core.Scope
	scopeDirs := consentSearchDirs(home)
	if base := flagVal(args, "--base", ""); base != "" {
		scopeDirs = append(scopeDirs, consentSearchDirs(base)...)
	}
	if exe, err := os.Executable(); err == nil {
		scopeDirs = append(scopeDirs, consentSearchDirs(filepath.Dir(exe))...)
	}
	for _, d := range scopeDirs {
		if sc, err := core.LoadScope(filepath.Join(d, "config", "scope.yaml")); err == nil {
			s = sc
			break
		}
	}
	if s == nil {
		return false
	}
	// Lane C run-2: hunt runs chdir'd into the SESSION dir,
	// consent was saved in the HOME config at setup/target
	// choice -- "." alone never found it (h06/h08 skipped
	// missing-approval). Search home and its ancestors
	// (session -> sessions -> home), subset-scope aware.
	dirs := consentSearchDirs(home)
	// laneN6: cwd alone missed saved consent when the hunt was
	// launched outside the session/home tree. Also search the
	// --base home and the executable's ancestors
	// (dist/shikari.exe -> home), same subset-scope rule.
	if base := flagVal(args, "--base", ""); base != "" {
		dirs = append(dirs, consentSearchDirs(base)...)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, consentSearchDirs(filepath.Dir(exe))...)
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		p := filepath.Join(dir, "config", "consents.json")
		store, err := noskip.LoadConsents(p)
		if err != nil {
			continue
		}
		if store.HasHosts(gate, s.Target, s.InScope, time.Now()) {
			fmt.Printf("consent [%s] saved consent applied from %s (target %s)\n", gate, p, s.Target)
			return true
		}
	}
	return false
}

// consentSearchDirs: dir, then up to 4 ancestors (absolute).
func consentSearchDirs(home string) []string {
	abs, err := filepath.Abs(home)
	if err != nil {
		return []string{home}
	}
	var out []string
	for d := abs; ; d = filepath.Dir(d) {
		out = append(out, d)
		if len(out) >= 5 || filepath.Dir(d) == d {
			break
		}
	}
	return out
}

func scopeHosts(home string) []string {
	s, err := core.LoadScope(filepath.Join(home, "config", "scope.yaml"))
	if err != nil {
		return nil
	}
	return s.InScope
}

// promptTargetConsents asks the saveable one-time consents
// (graphql/race) at TARGET CHOICE -- the TUI path never ran
// setup noskip, so nothing was ever saved. Default No, TTY
// only, saved to home + session config. Exploitation gates
// are never asked here and stay per-run approve-gated.
// Also offers promoting a previous hunt's race-target
// candidates (user confirms the list; SHIKARI never races a
// URL it picked by itself).
func promptTargetConsents(home, sessionDir, host string) {
	if !isTTYStdin() {
		return
	}
	scope, err := core.LoadScope(filepath.Join(sessionDir, "config", "scope.yaml"))
	hosts := []string{host}
	target := host
	if err == nil {
		hosts, target = scope.InScope, scope.Target
	}
	in := bufio.NewReader(os.Stdin)
	for _, g := range consentGatesAskedOnce {
		if g.Gate != "graphql" && g.Gate != "race" {
			continue
		}
		if approveWithConsent(nil, sessionDir, g.Gate) {
			continue
		}
		step := 2
		if g.Gate == "race" {
			step = 3
		}
		fmt.Printf("\nHunt setup %d/7 — %s consent · Enter = safe No · y = Yes\n", step, g.Gate)
		fmt.Printf("  one-time consent [%s]: %s. Saved for %s only; exploitation stays per-run approve-gated.\n", g.Gate, g.What, target)
		fmt.Printf("  allow %s for this target on future hunts? [y/N] (Enter = No): ", g.Gate)
		ans, _ := in.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "y" && ans != "yes" {
			// NEXT24 live: typing z + Enter here was a
			// silent No - the card just moved on. Name
			// the answer and the safe outcome.
			if ans == "" || ans == "n" || ans == "no" {
				fmt.Printf("  %s consent: No - nothing saved (asked again next hunt)\n", g.Gate)
			} else {
				fmt.Printf("  answer %q not recognised - treated as No (safe): %s consent NOT saved; type y for Yes\n", ans, g.Gate)
			}
			continue
		}
		for _, dir := range []string{home, sessionDir} {
			if dir == "" {
				continue
			}
			store, err := noskip.LoadConsents(filepath.Join(dir, "config", "consents.json"))
			if err != nil {
				fmt.Println("  consent save failed:", core.Redact(err.Error()))
				continue
			}
			if err := store.GrantWithHosts(g.Gate, target, noskip.ScopeHash(hosts), hosts, 0, time.Now()); err != nil {
				fmt.Println("  consent save failed:", core.Redact(err.Error()))
			}
		}
		fmt.Printf("  consent [%s] saved for %s (config/consents.json)\n", g.Gate, target)
	}
	promoteRaceCandidates(home, sessionDir, in)
}

// promoteRaceCandidates: user-confirmed promotion of
// config/race-targets.candidates.json -> race-targets.json.
func promoteRaceCandidates(home, sessionDir string, in *bufio.Reader) {
	for _, dir := range []string{sessionDir, home} {
		cand := filepath.Join(dir, "config", "race-targets.candidates.json")
		dest := filepath.Join(dir, "config", "race-targets.json")
		data, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		if _, err := os.Stat(dest); err == nil {
			return
		}
		var urls []string
		if json.Unmarshal(data, &urls) != nil || len(urls) == 0 {
			continue
		}
		fmt.Printf("  race targets: %d state-changing candidate(s) from inventory in %s\n", len(urls), cand)
		for _, u := range urls {
			fmt.Println("   ", u)
		}
		fmt.Print("  confirm these as YOUR race targets (own account, bounded bursts)? [y/N]: ")
		ans, _ := in.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "y" && ans != "yes" {
			if ans == "" || ans == "n" || ans == "no" {
				fmt.Println("  race targets: No - candidates not promoted, nothing raced")
			} else {
				fmt.Printf("  answer %q not recognised - treated as No (safe): race targets NOT promoted; type y for Yes\n", ans)
			}
			return
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			fmt.Println("  race-targets save failed:", core.Redact(err.Error()))
			return
		}
		fmt.Println("  race targets saved:", dest)
		return
	}
}

func isTTYStdin() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// synthesizeHARFromExchanges builds a HAR trace from this
// run's captured exchanges.jsonl (observed method/url/status
// sequence) so h05 runs without a hand-supplied --har.
// Returns path + entry count; error when no trace exists.
func synthesizeHARFromExchanges(runDir string) (string, int, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "exchanges.jsonl"))
	if err != nil {
		return "", 0, err
	}
	type entry struct {
		Request struct {
			Method string `json:"method"`
			URL    string `json:"url"`
		} `json:"request"`
		Response struct {
			Status int `json:"status"`
		} `json:"response"`
	}
	var entries []entry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ex struct {
			Method   string `json:"method"`
			URL      string `json:"url"`
			FinalURL string `json:"final_url"`
			Status   int    `json:"status"`
		}
		if json.Unmarshal([]byte(line), &ex) != nil || ex.URL == "" {
			continue
		}
		var e entry
		e.Request.Method = ex.Method
		if e.Request.Method == "" {
			e.Request.Method = "GET"
		}
		e.Request.URL = ex.URL
		if ex.FinalURL != "" {
			e.Request.URL = ex.FinalURL
		}
		e.Response.Status = ex.Status
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return "", 0, fmt.Errorf("no captured exchanges in %s", runDir)
	}
	har := map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]string{"name": "SHIKARI captured exchanges (observed sequence, not a browser HAR)"}, "entries": entries}}
	out, err := json.Marshal(har)
	if err != nil {
		return "", 0, err
	}
	path := filepath.Join(runDir, "h05-trace.har.json")
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		return "", 0, err
	}
	return path, len(entries), nil
}

// huntStartNoSkip generates first-hunt defaults from the real
// inventory and writes coverage-holes.json + banner for the
// report. Called once per hunt after inventory exists.
func huntStartNoSkip(home, runDir string, inventoryPaths, stateChanging []string) string {
	// Configs go to HOME config/ (h05/h08 read config/...
	// relative to the hunt cwd); the old code wrote them
	// under runDir where nothing reads them -- and had no
	// caller at all. Holes file goes to runDir for the bundle.
	gen, err := noskip.EnsureDefaultConfigs(home, inventoryPaths, stateChanging)
	if err != nil {
		fmt.Println("hunt: default config generation failed:", core.Redact(err.Error()))
	} else {
		for _, g := range gen {
			if g.Created {
				fmt.Printf("hunt: generated default config %s (%s)\n", g.Path, g.Note)
			}
		}
	}
	banner, err := noskip.WriteCoverageHoles(runDir, nil)
	if err != nil {
		fmt.Println("hunt: coverage-holes.json write failed:", core.Redact(err.Error()))
	}
	return banner
}
