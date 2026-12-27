package main

// `shikari doctor` (wave-2 Worker Q; setup wizard wave3-W1 in
// cmd_setup_wizard.go),
// professional-CLI research item 6): one honest screen for a
// fresh user - version, home/data dir, config parse, keys
// presence (count only, values never shown), tool catalog
// counts, WSL, AI status, disk space, PATH. Doctor never
// mutates anything (no tools repair/prune, no live AI probe
// unless --probe) and never prints a secret. Exit code is
// honest: 1 only when a check FAILs (broken config, unwritable
// home, corrupt key store); a fresh user gets WARNs with the
// exact fix command and exit 0.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"shikari/core"
	"shikari/core/env"
	"shikari/core/keys"
	"shikari/modules/bugclasses"
	"shikari/modules/psw"
	"shikari/tools"
)

type doctorCheck struct {
	Name   string
	Status string // PASS | WARN | FAIL
	Detail string
	Fix    string
}

func doctorFailures(checks []doctorCheck) int {
	n := 0
	for _, c := range checks {
		if c.Status == "FAIL" {
			n++
		}
	}
	return n
}

func renderDoctor(checks []doctorCheck) string {
	var b strings.Builder
	b.WriteString("SHIKARI doctor\n")
	pass, warn, fail := 0, 0, 0
	for _, c := range checks {
		switch c.Status {
		case "PASS":
			pass++
		case "WARN":
			warn++
		case "FAIL":
			fail++
		}
		fmt.Fprintf(&b, "[%s] %-8s %s\n", c.Status, c.Name, c.Detail)
		if c.Fix != "" && c.Status != "PASS" {
			fmt.Fprintf(&b, "       fix: %s\n", c.Fix)
		}
	}
	fmt.Fprintf(&b, "doctor: %d pass, %d warning(s), %d failure(s)\n", pass, warn, fail)
	if fail > 0 {
		b.WriteString("doctor: fix the FAIL line(s) above, then re-run `shikari doctor`\n")
	} else if warn > 0 {
		b.WriteString("doctor: usable - warnings are optional setup (see fix lines)\n")
	} else {
		b.WriteString("doctor: all checks pass\n")
	}
	return b.String()
}

// doctorChecks runs every check against home. probeAI runs
// the wizard-parity live tests (Chrome browse, proxy MITM
// chain, OAST callback, keys test, AI ping both shapes, WSL
// tool probe); by default doctor makes no network call.
func doctorChecks(home, source string, probeAI bool) []doctorCheck {
	return doctorChecksProgress(home, source, probeAI, nil)
}

// doctorChecksProgress streams each check to progress as soon as
// it completes (ship0132 hang fix): doctor probes WSL/Chrome/CA/
// OAST sequentially and can take tens of seconds on a cold
// machine; printing only at the end read as a hang with zero
// output (Lane A, 17 Dec). Progress goes to stderr in cmdDoctor
// so stdout stays the clean final report.
func doctorChecksProgress(home, source string, probeAI bool, progress func(doctorCheck)) []doctorCheck {
	return doctorChecksWithDiskFree(home, source, probeAI, progress, diskFreeBytesAt)
}

// NEXT12: disk-free provider is injected so tests are isolated
// from the ambient volume (t.TempDir on a 512MB tmpfs flaked
// the fresh-home test when parallel packages filled it; a real
// user on a near-full volume must still FAIL).
func doctorChecksWithDiskFree(home, source string, probeAI bool, progress func(doctorCheck), freeFn func(string) (uint64, error)) []doctorCheck {
	var checks []doctorCheck
	add := func(name, status, detail, fix string) {
		c := doctorCheck{name, status, detail, fix}
		checks = append(checks, c)
		if progress != nil {
			progress(c)
		}
	}

	add("version", "PASS", fmt.Sprintf("shikari %s (build %s, %s), hunters %d (%d H + %d BC + %d PSW)",
		version, buildCommit, buildDate,
		len(env.HunterSpecs)+len(bugclasses.All)+len(psw.All),
		len(env.HunterSpecs), len(bugclasses.All), len(psw.All)), "")

	// Update: cached GitHub-release notice (24h cache, doctor
	// refreshes a stale cache once, bounded; offline is a named
	// WARN with the stale result, never a FAIL).
	{
		c := doctorUpdateCheck()
		add(c.Name, c.Status, c.Detail, c.Fix)
	}

	// Home / data dir.
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		add("home", "WARN", fmt.Sprintf("%s does not exist yet (source: %s)", home, source),
			"run `shikari setup` to create it")
	} else if f, err := os.CreateTemp(home, ".doctor-write-*"); err != nil {
		add("home", "FAIL", fmt.Sprintf("%s exists but is not writable: %v", home, err),
			"fix directory permissions, or point SHIKARI_HOME / --home at a writable dir")
	} else {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		add("home", "PASS", fmt.Sprintf("%s (source: %s), writable", home, source), "")
	}

	// Scope config.
	scopePath := filepath.Join(home, "config", "scope.yaml")
	if _, err := os.Stat(scopePath); err != nil {
		add("scope", "WARN", "no config/scope.yaml - no target is in scope yet",
			"run `shikari setup --target <your-host> --authorize` or `shikari init --target <your-host>` (only hosts you own or are authorized to test)")
	} else if s, err := core.LoadScope(scopePath); err != nil {
		add("scope", "FAIL", "config/scope.yaml does not parse: "+core.Redact(err.Error()),
			"fix config/scope.yaml, then re-run `shikari doctor`")
	} else if err := s.Validate(); err != nil {
		add("scope", "FAIL", "config/scope.yaml is invalid: "+core.Redact(err.Error()),
			"fix config/scope.yaml, then re-run `shikari doctor`")
	} else {
		detail := fmt.Sprintf("target %s, %d in-scope host(s), rate %d/s", s.Target, len(s.InScope), s.RateLimitPerSec)
		if user, _ := core.ResolveH1User(s.H1User); user == "" {
			detail += "; h1_user unset (no X-Bug-Bounty header will be sent)"
		}
		add("scope", "PASS", detail, "")
	}

	// Keys: presence count only, never a value.
	st := keys.NewStore(filepath.Join(home, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		add("keys", "FAIL", "config/keys.yaml does not parse: "+core.Redact(err.Error()),
			"fix or remove config/keys.yaml, then re-add keys with `shikari keys add <identity>`")
	} else if len(st.Entries) == 0 {
		add("keys", "WARN", fmt.Sprintf("0 of %d identities stored (optional - hunters needing a key skip with a reason)", len(keys.Registry)),
			"add one with `shikari keys add <identity>` (see `shikari keys list`)")
	} else if probeAI {
		// --probe parity with the wizard keys step: live-test
		// every stored identity.
		sig := keysSignal(home, true, nil)
		add("keys", sig.Status, sig.Detail, sig.Fix)
	} else {
		add("keys", "PASS", fmt.Sprintf("%d of %d identities stored (values never shown)", len(st.Entries), len(keys.Registry)), "")
	}

	// Tools: light presence count only. Doctor must not run the
	// repair/prune/verify pass `tools status` runs.
	if cat, err := tools.DefaultCatalog(); err != nil {
		add("tools", "FAIL", "tool catalog does not load: "+core.Redact(err.Error()),
			"reinstall SHIKARI (catalog is embedded; this build is damaged)")
	} else {
		present, missing, linuxOnly := 0, 0, 0
		for i := range cat.Tools {
			t := &cat.Tools[i]
			if !t.SupportsCurrentOS() {
				linuxOnly++
				continue
			}
			if _, _, ok := tools.Resolve(t.Binary); ok {
				present++
			} else {
				missing++
			}
		}
		detail := fmt.Sprintf("%d catalog, %d present, %d missing, %d linux-only on %s (present = resolves on disk; `shikari tools status` verifies each binary runs)",
			len(cat.Tools), present, missing, linuxOnly, runtime.GOOS)
		if missing > 0 {
			add("tools", "WARN", detail, "install with `shikari tools install all` (or one category); missing tools skip honestly")
		} else {
			add("tools", "PASS", detail, "")
		}
	}

	{
		c := doctorNoSkipCheck(home)
		add(c.Name, c.Status, c.Detail, c.Fix)
	}

	// WSL (linux-only tools on Windows).
	if runtime.GOOS != "windows" {
		add("wsl", "PASS", "not needed on "+runtime.GOOS+" (linux-only tools run natively or are unsupported here)", "")
	} else {
		sig := wslSignal(probeAI)
		add("wsl", sig.Status, sig.Detail, sig.Fix)
	}

	// AI: same signal as the wizard ai step. Without --probe
	// it is config + key presence only (no network); with
	// --probe both API shapes are live-pinged.
	{
		sig := aiSignal(home, probeAI)
		add("ai", sig.Status, sig.Detail, sig.Fix)
	}

	// Setup wizard state + external subsystems (wave3-W1
	// parity): same signals the wizard reports. --probe runs
	// the live tests (Chrome browse, proxy MITM chain, OAST
	// callback); without it they are honest WARN-not-probed.
	if setupIncomplete(home) {
		add("setup", "WARN", "setup wizard incomplete (config/setup-state.json missing or a step PENDING/FAIL)",
			"run `shikari setup` (interactive wizard) or `shikari setup --non-interactive --probe`")
	} else {
		add("setup", "PASS", "setup wizard complete (skips are operator choices)", "")
	}
	{
		sig := chromeSignal(home, "", probeAI)
		add("chrome", sig.Status, sig.Detail, sig.Fix)
	}
	{
		sig := caSignal(home, probeAI)
		add("ca", sig.Status, sig.Detail, sig.Fix)
	}
	// Wave8-A: no sessions/IDOR check. Test accounts are
	// per-target and are reported in the target flow, so
	// doctor/setup completeness never waits on them.
	{
		sig := oastSignal(home, probeAI)
		add("oast", sig.Status, sig.Detail, sig.Fix)
	}
	{
		chk := dnsDoctorCheck(home, probeAI)
		add(chk.Name, chk.Status, chk.Detail, chk.Fix)
	}

	// Disk space on the home volume. NEXT32: fresh HOME may
	// have several missing levels (~/.local/share/shikari);
	// one parent hop still statfs'd a nonexistent dir and
	// doctor WARNed "could not be measured" while the
	// dashboard PASSed. Measure the nearest existing ancestor
	// (same filesystem the home will be created on).
	free, freeErr := freeFn(nearestExistingAncestor(home))
	chk := doctorDiskCheck(free, freeErr)
	add(chk.Name, chk.Status, chk.Detail, chk.Fix)

	// PATH contains the exe dir (bare `shikari` in a new shell).
	exe, _ := os.Executable()
	exeDir := ""
	if exe != "" {
		if abs, err := filepath.Abs(exe); err == nil {
			exeDir = filepath.Dir(abs)
		}
	}
	if exeDir != "" && pathContainsDir(os.Getenv("PATH"), exeDir) {
		add("path", "PASS", "exe dir is on PATH ("+exeDir+") - bare `shikari` works in a new terminal", "")
	} else if launcher := pathShikariLauncher(os.Getenv("PATH")); launcher != "" {
		// npm install: the binary lives in node_modules, the
		// `shikari` command on PATH is npm's launcher shim.
		// Bare `shikari` resolves, so no warn (fresh-user test).
		add("path", "PASS", "`shikari` launcher is on PATH ("+launcher+") - bare `shikari` works in a new terminal", "")
	} else {
		add("path", "WARN", "exe dir ("+exeDir+") is not on PATH - bare `shikari` will not resolve in a new terminal",
			"run `shikari install-path` and follow the printed steps")
	}
	return checks
}

// pathShikariLauncher returns the first `shikari` command found
// in a PATH dir (npm shim, symlink or exe), or "".
func pathShikariLauncher(pathEnv string) string {
	names := []string{"shikari"}
	if runtime.GOOS == "windows" {
		names = []string{"shikari.cmd", "shikari.exe", "shikari.ps1", "shikari"}
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				if runtime.GOOS == "windows" || st.Mode()&0o111 != 0 {
					return cand
				}
			}
		}
	}
	return ""
}

func pathContainsDir(pathEnv, dir string) bool {
	want := filepath.Clean(dir)
	for _, p := range filepath.SplitList(pathEnv) {
		if p == "" {
			continue
		}
		got := filepath.Clean(p)
		if runtime.GOOS == "windows" {
			if strings.EqualFold(got, want) {
				return true
			}
		} else if got == want {
			return true
		}
	}
	return false
}

func cmdDoctor(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	source := resolvedHomeSource
	if source == "" {
		source = "cwd"
	}
	fmt.Fprintln(os.Stderr, "SHIKARI doctor: running checks (wsl/chrome/ca/oast probes can take a while on a cold machine)...")
	checks := doctorChecksProgress(home, source, hasFlag(args, "--probe"), func(c doctorCheck) {
		fmt.Fprintf(os.Stderr, "  [%s] %s\n", c.Status, c.Name)
	})
	fmt.Print(renderDoctor(checks))
	if n := doctorFailures(checks); n > 0 {
		return fmt.Errorf("doctor: %d check(s) failed", n)
	}
	return nil
}

const (
	doctorDiskFailBytes = 200 * 1024 * 1024
	doctorDiskWarnBytes = 2 * 1024 * 1024 * 1024
)

// doctorDiskCheck is the pure disk classifier (NEXT12):
// FAIL <200MiB, WARN <2GiB, unmeasurable WARN (never PASS).
func doctorDiskCheck(free uint64, err error) doctorCheck {
	if err != nil {
		return doctorCheck{"disk", "WARN", "free space could not be measured: " + core.Redact(err.Error()), ""}
	}
	if free < doctorDiskFailBytes {
		return doctorCheck{"disk", "FAIL", fmt.Sprintf("only %d MB free on the home volume - scans and tool installs will fail", free/(1024*1024)), "free disk space, or move the home with SHIKARI_HOME / --home"}
	}
	if free < doctorDiskWarnBytes {
		return doctorCheck{"disk", "WARN", fmt.Sprintf("%d MB free on the home volume (tool installs need headroom)", free/(1024*1024)), "free disk space before `shikari tools install all`"}
	}
	return doctorCheck{"disk", "PASS", fmt.Sprintf("%d MB free on the home volume", free/(1024*1024)), ""}
}

// nearestExistingAncestor returns dir itself when it exists,
// else the closest existing parent ("." as last resort). Same
// truth for doctor and dashboard on a fresh HOME.
func nearestExistingAncestor(dir string) string {
	for dir != "" && dir != "." {
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "."
}
