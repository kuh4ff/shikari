// `shikari env` — environment setup for hunters (core/env).
//
//	shikari env list            per-class readiness (ready / needs
//	                            session / needs tool / needs config /
//	                            needs payloads / identification-only)
//	shikari env setup <class>   provision one class: load its payload
//	                            set, seed its twin route (twin only),
//	                            check its session / tool / config file.
//	                            Prints what was loaded/seeded/checked.
//	                            When the environment cannot be set up
//	                            it prints the structured skip reason
//	                            and exits non-zero — never silently,
//	                            never faked as ready.
//
// Wiring (main.go) is NOT in this file: see core/env/WIRING.md for
// the exact 3-line snippet the integration step applies. This file
// only defines cmdEnv; it does not touch main.go, hunt, or auto.
package main

import (
	"fmt"
	"os"
	"strings"

	"shikari/core/env"
)

const envUsage = `Usage: shikari env list | shikari env setup <class>

Environment setup for hunters (core/env): before a hunter probes,
the environment it needs must exist — payload set, seeded twin
route, session, external tool, or config file.
  env list            readiness for every class (46 bug classes +
                      60 hunters + sqli/ssti): ready / needs session /
                      needs tool / needs config / needs payloads /
                      identification-only, with the reason.
  env setup <class>   provision one class (<class> is a BC slug like
                      xxe-injection, a BC id like BC45, an H id like
                      H07, or sqli/ssti). Prints what was loaded /
                      seeded / checked. When the environment cannot
                      be set up it reports "skipped — environment
                      missing: <reason>" and exits non-zero.
Scope guard respected: setup refuses when scope.yaml is missing,
destructive_tests is true, or rate_limit exceeds 5/sec. Twin routes
are seeded only when the target is the twin (127.0.0.1).
`

// cmdEnv runs `shikari env <list|setup>`.
func cmdEnv(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(envUsage)
		return nil
	}
	switch args[0] {
	case "list":
		return cmdEnvList(args[1:])
	case "setup":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return fmt.Errorf("usage: shikari env setup <class> (e.g. xxe-injection, BC45, H07, sqli)")
		}
		return cmdEnvSetup(args[1])
	default:
		return fmt.Errorf("unknown env subcommand %q\n\n%s", args[0], envUsage)
	}
}

// envProvisioner builds the provisioner for the current run dir.
// Scope load failure is tolerated for `list` (readiness then
// reports "needs config"); `setup` refuses without a scope.
func envProvisioner(requireScope bool) (*env.Provisioner, error) {
	scope, err := loadScope(nil)
	if err != nil {
		if requireScope {
			return nil, fmt.Errorf("env needs a scope: %w (run `shikari init` first)", err)
		}
		fmt.Fprintf(os.Stderr, "env: warning: no scope loaded (%s) — readiness assumes no scope\n", err)
	}
	isTwin := scope != nil && scope.Target == "127.0.0.1"
	return env.NewProvisioner(".", resolvedVendorRoot(), scope, isTwin, 0), nil
}

func cmdEnvList(_ []string) error {
	p, err := envProvisioner(false)
	if err != nil {
		return err
	}
	rows := p.ReadinessAll()
	fmt.Printf("%-28s %-32s %-20s %s\n", "class", "name", "readiness", "reason")
	for _, r := range rows {
		fmt.Printf("%-28s %-32s %-20s %s\n", r.Key, r.Name, string(r.State), r.Reason)
	}
	counts := map[env.ReadinessState]int{}
	for _, r := range rows {
		counts[r.State]++
	}
	fmt.Printf("\nenv list: %d class(es): %d ready, %d needs session, %d needs tool, %d needs config, %d needs payloads, %d identification-only, %d unknown\n",
		len(rows), counts[env.StateReady], counts[env.StateNeedsSession], counts[env.StateNeedsTool],
		counts[env.StateNeedsConfig], counts[env.StateNeedsPayloads], counts[env.StateIdentificationOnly], counts[env.StateUnknown])
	return nil
}

func cmdEnvSetup(class string) error {
	p, err := envProvisioner(true)
	if err != nil {
		return err
	}
	res, err := p.Provision(class)
	if err != nil {
		// Structured skip: the message IS the outcome. Return it
		// wrapped (main prints "error: ..." once) — printing it
		// here as well duplicated the line on stdout + stderr
		// (plan/61). The exit code stays non-zero so scripts and
		// the hunt/auto hooks can tell "skipped" from "ready".
		return fmt.Errorf("env setup %s: %w", class, err)
	}
	fmt.Printf("env setup %s: ready (%s)\n", res.Key, res.Name)
	for _, l := range res.Loaded {
		fmt.Printf("  loaded: %s\n", l)
	}
	for _, s := range res.Seeded {
		fmt.Printf("  seeded: %s\n", s)
	}
	for _, c := range res.Checked {
		fmt.Printf("  checked: %s\n", c)
	}
	return nil
}
