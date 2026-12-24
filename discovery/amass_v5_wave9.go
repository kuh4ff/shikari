package discovery

// Wave9 Amass v5 adapter (research lane A, S6).
//
// Amass v5 is a breaking change from v4: `amass enum` drives a
// background engine (127.0.0.1:4000) and stores results in an
// asset DB (SQLite, Open Asset Model). Enum no longer prints
// names to stdout and no longer takes -o/-json; names are read
// back with `amass subs -d <domain> -names` (-ip adds addresses).
// Passive enumeration is the default; -active touches the target
// and is approve-gated, never part of the default argv.
//
// The old runner (`amass enum -d <target> -silent`, parse stdout
// lines) is therefore broken against the catalogued v5 package
// (github.com/owasp-amass/amass/v5/cmd/amass): it parses engine
// chatter / nothing and reports a silent 0-yield union member.
//
// Honesty bounds:
//   - Exact v5 flag spellings beyond enum/subs/-d/-names/-ip/-active
//     are verify-fixture: laptop worker must capture `amass -h`,
//     `amass enum -h`, `amass subs -h`, `amass -version` from the
//     installed binary before this adapter is called VERIFIED-LIVE.
//   - The asset DB persists across runs, so `subs` can return
//     names from earlier runs/targets. Callers MUST scope-filter
//     every returned name (subdomainInScope) and label provenance
//     "amass" only for in-scope names; stale-DB contamination is
//     counted as scope drops, never hunted. If v5 offers a
//     per-run config/DB dir flag (verify-fixture), isolate per run.
//   - Engine lifecycle: enum may leave the background engine
//     running. SHIKARI does not kill a possibly-shared engine;
//     timeouts bound the enum call, subs is a readback.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// AmassV5EnumArgs is the enum argv (passive by default).
// activeApproved must come from the approve gate; false is the
// only value the default hunt path may pass.
func AmassV5EnumArgs(target string, activeApproved bool) []string {
	args := []string{"enum", "-d", target}
	if activeApproved {
		args = append(args, "-active")
	}
	return args
}

// AmassV4EnumArgs is the v4 argv verified live 16 Dec 2026
// against installed amass v4.2.0 (enum -h: -passive, -silent,
// -active exist; no subs subcommand). Passive + silent stdout
// names, parsed by ParseAmassSubsNames (host-lines shape).
func AmassV4EnumArgs(target string) []string {
	return []string{"enum", "-passive", "-silent", "-d", target}
}

// AmassV5SubsArgs is the readback argv: names only, one per line.
func AmassV5SubsArgs(target string) []string {
	return []string{"subs", "-d", target, "-names"}
}

var amassHostRe = regexp.MustCompile(`^(?:[a-z0-9-]+\.)+[a-z]{2,}$`)

// ParseAmassSubsNames parses `amass subs -names` output (and the
// -ip form "name ip...") into distinct lowercase hostnames.
// Engine chatter, blank lines and non-hostname tokens are dropped
// and counted by the caller via len(lines)-len(names) if needed;
// scope filtering is the caller's job (stale DB, see header).
func ParseAmassSubsNames(out []byte) []string {
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(fields[0], "."))
		if !amassHostRe.MatchString(name) || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// AmassMajorVersion extracts the major version from `amass
// -version` / `amass version` output ("v5.x.y", "5.x.y", ...).
// Returns 0 when unparseable. The v5 adapter must refuse a v4
// binary loudly (BLOCKED:amass-version) instead of silently
// parsing the wrong output shape, and vice versa.
func AmassMajorVersion(out string) int {
	m := regexp.MustCompile(`v?(\d+)\.\d+\.\d+`).FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}
