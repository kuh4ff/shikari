package tools

// Flow execution wiring helpers (integration lane, 19 Dec 2026).
//
// BuildFlowArgv + ValidateFlowArgv prove a flow's OWN argv. The
// hunt runner, however, execs the argv it assembled itself; the
// selected flow is the contract that launch runs under. This
// file is the check the lease choke point applies to the
// runner's actual argv before exec, under SHIKARI_ROUTING=flows:
//
//   - DENY (fail-closed): shell argv0 / shell operator tokens /
//     newline-NUL tokens, always-dangerous flags (os-shell,
//     file-write class), dump-class flags without
//     approve:exploit, a manual flow, an approve flow whose
//     exact class was not granted, and credential-spray /
//     offline-crack tools without their exact approval. These
//     turn a detection flow into exploitation or bypass a gate;
//     no runner argv may carry them under a selected flow.
//   - ALLOW but name: rate/parallelism above the derived flow
//     budget and URL hosts outside the flow scope roots are
//     reported by ValidateFlowArgv as gaps on the BUILT argv;
//     on the runner's legacy argv they are journalled by the
//     caller, not denied here, because the aggregate per-host
//     lease (core.AcquireArgvLease) already reserves the actual
//     rate slice and the scope guard already vetted target
//     traffic. Denying legacy parallelism (httpx -t 50 under a
//     parallelism-5 budget) would break every flag-ON hunt
//     without making traffic safer: the lease is the enforcer.
//
// The dangerous sets are the same package-private sets
// ValidateFlowArgv uses, so the two checks cannot drift.

import (
	"strconv"
	"strings"
)

// DangerousFlowArgvCheck returns a *FlowArgvGap when the
// runner's actual argv must not exec under flow f, else nil.
// approvals are the exact approve classes granted for this hunt.
func DangerousFlowArgvCheck(tool string, f ToolFlow, argv []string, approvals map[string]bool) error {
	if len(argv) == 0 {
		return gap("dangerous-flag", f, "empty argv")
	}
	argv0 := strings.ToLower(argv[0])
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		argv0 = argv0[i+1:]
	}
	argv0 = strings.TrimSuffix(argv0, ".exe")
	if shellArgv0[argv0] {
		return gap("dangerous-flag", f, "shell argv0 "+argv[0]+" (argv array only, never a shell string)")
	}
	// NEXT40 argv0 identity parity (ValidateFlowArgv
	// wala hi sach): env/python3/dusra tool flow ke naam
	// par exec nahi hoga.
	if detail := argv0IdentityGap(tool, argv); detail != "" {
		return gap("dangerous-flag", f, detail)
	}
	if f.Gate == FlowGateManual || f.ArgvBuilder == "manual.taskCard" {
		return gap("manual", f, "manual flow never auto-executes: "+f.ManualReason)
	}
	// NEXT37: gate typo / approve-contract yaha bhi
	// fail-closed hai (flowGateGap, ledger/bridge parity).
	if kind, detail := flowGateGap(f, approvals); kind != "" {
		return gap(kind, f, detail)
	}
	// NEXT43 tool-case parity: "Hydra" par bruteforce
	// gate gayab tha (Validate wala hi probe sach).
	switch strings.ToLower(tool) {
	case "hydra":
		if !approvals["bruteforce"] {
			return gap("approve-required", f, tool+" requires approve:bruteforce")
		}
	case "hashcat", "john":
		if !approvals["offline-crack"] {
			return gap("approve-required", f, tool+" requires approve:offline-crack")
		}
	}
	for _, tok := range argv {
		// NEXT43 tab/control/empty token parity:
		// tab-strip URL scope bypass Validate par
		// band tha, runner argv par bhi wahi sach.
		if detail := argvTokenGap(tok); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if shellOperatorTokens[tok] {
			return gap("dangerous-flag", f, "shell operator token "+strconv.Quote(tok))
		}
		// NEXT42 placeholder parity: ValidateFlowArgv
		// unresolved {target} refuse karta tha, runner
		// argv wala ye check use literal exec kar deta
		// tha (probe) -- tool placeholder ko hi target
		// samajhta, journal sach jhooth banta.
		if unresolvedPlaceholder(tok) {
			return gap("missing-input", f, "unresolved placeholder in "+strconv.Quote(tok))
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		// NEXT40 abbreviation parity: --dump-a/--os-cm
		// exact-match se bach jata tha (shared helper).
		if detail := dangerousFlagGap(name, approvals); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
	}
	return nil
}

// FlowSeedInconsistencies counts distinct flows whose gate and
// argv builder disagree about manual execution: builder
// manual.taskCard with a non-manual gate can never build argv
// yet selection could pick it. After the integration seed fix
// this must stay 0; ValidateFlowRegistry enforces it at load.
func FlowSeedInconsistencies(reg *FlowRegistry) []string {
	var out []string
	if reg == nil {
		return out
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.ArgvBuilder == "manual.taskCard" && f.Gate != FlowGateManual {
				out = append(out, f.ID+"("+f.Gate+")")
			}
		}
	}
	return out
}
