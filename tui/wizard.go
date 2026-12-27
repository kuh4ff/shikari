package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"charm.land/huh/v2"

	"shikari/core"
)

// WriteScopeFile writes config/scope.yaml in dir in the SAME
// format `shikari init` writes (see cmdInit in main.go): target,
// in_scope (target + extras), payments.<target> out of scope,
// rate 5, test accounts, destructive off, GET/HEAD allowed,
// payment/delete paths blocked. It refuses to overwrite an
// existing scope.yaml unless force is set. Pure function —
// testable without a terminal.
func WriteScopeFile(dir, target string, extraHosts []string, force bool) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("target host is required")
	}
	if strings.ContainsAny(target, " /:") {
		return fmt.Errorf("target must be a bare hostname, got %q", target)
	}
	inScope := []string{target}
	seen := map[string]bool{target: true}
	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		inScope = append(inScope, h)
	}
	path := filepath.Join(dir, "config", "scope.yaml")
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("config/scope.yaml already exists in %s (use --force to overwrite)", dir)
	}
	var b strings.Builder
	b.WriteString("# SHIKARI scope.yaml — OWN WEBSITES ONLY.\n")
	b.WriteString("# Accounts are NAMES ONLY. Never put a password, token or secret here.\n")
	fmt.Fprintf(&b, "target: %s\n", target)
	b.WriteString("in_scope:\n")
	for _, h := range inScope {
		fmt.Fprintf(&b, "  - %s\n", h)
	}
	b.WriteString("out_of_scope:\n")
	fmt.Fprintf(&b, "  - payments.%s\n", target)
	b.WriteString("rate_limit: 5\n")
	b.WriteString("accounts:\n  - test-a\n  - test-b\n  - test-admin\n")
	b.WriteString("destructive_tests: false\n")
	b.WriteString("allowed:\n  - GET\n  - HEAD\n")
	b.WriteString("blocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n")
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// RunWizard runs the Huh init wizard (target host, in-scope
// hosts, confirm --safe) and writes config/scope.yaml. It needs
// a TTY; on a non-TTY it returns an error instead of hanging.
// A declined --safe confirmation writes nothing.
func RunWizard(dir string) error {
	if !IsTTY() {
		return fmt.Errorf("wizard needs a terminal (stdout is not a TTY) — use `shikari init --target <host>` instead")
	}
	var target, extra string
	var safe bool
	// Batch 6: per-run aggression toggle. It is a CHOICE, not a
	// setting — it is printed, never written to scope.yaml or
	// any config file (DESIGN.md §4.1).
	var aggressive bool
	form := huh.NewForm(
		huh.NewGroup(
			// NEXT27-FE: validate with the same normalizer the
			// hunt flow uses — a typed URL (https://example.com)
			// used to pass this check, answer every question,
			// then die in WriteScopeFile ("bare hostname").
			huh.NewInput().Title("Target host (your own website — host or URL)").Value(&target).
				Validate(func(s string) error {
					if _, err := core.NormalizeTargetInput(s); err != nil {
						return err
					}
					return nil
				}),
			huh.NewInput().Title("Extra in-scope hosts (comma-separated, optional)").Value(&extra).
				Validate(func(s string) error {
					for _, h := range strings.Split(s, ",") {
						if strings.TrimSpace(h) == "" {
							continue
						}
						if _, err := core.NormalizeTargetInput(h); err != nil {
							return err
						}
					}
					return nil
				}),
		),
		huh.NewGroup(
			huh.NewConfirm().Title("Confirm: scans run with --safe only (destructive tests OFF, scope enforced)?").
				Affirmative("Yes, safe mode").Negative("No, abort").Value(&safe),
		),
		huh.NewGroup(
			huh.NewConfirm().Title("Aggressive mode for the next run? (default: No — full depth: more payloads, full recon, sqlmap level 2; scope, rate cap and gates unchanged; per-run only, never saved)").
				Affirmative("Yes, aggressive depth").Negative("No, normal depth").Value(&aggressive),
		),
	)
	if err := runObservedForm("setup.wizard", form); err != nil {
		return err
	}
	if !safe {
		return fmt.Errorf("wizard aborted: --safe not confirmed, no scope file written")
	}
	host, err := core.NormalizeTargetInput(target)
	if err != nil {
		return err
	}
	var extras []string
	for _, h := range strings.Split(extra, ",") {
		if strings.TrimSpace(h) == "" {
			continue
		}
		eh, err := core.NormalizeTargetInput(h)
		if err != nil {
			return err
		}
		extras = append(extras, eh)
	}
	if err := WriteScopeFile(dir, host, extras, false); err != nil {
		return err
	}
	fmt.Println("wrote config/scope.yaml for target:", host)
	// Batch 6: the aggression choice is per-run only — it is
	// printed here and NOT written to scope.yaml. The next run
	// passes --aggressive on the command line (or answers the
	// TUI toggle again) to get it.
	if aggressive {
		fmt.Println("aggressive mode: ON for the next run only — pass --aggressive to hunt/discover/validate; it is not saved anywhere")
	} else {
		fmt.Println("aggressive mode: off (normal depth)")
	}
	return nil
}
