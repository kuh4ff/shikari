// ApplyFragments appends rendered strategy argv fragments to a
// runner's base argv (Brain v2 Phase C C2, DESIGN.md §4.2
// H1/H2/H3). The fragments are the profile-dimension
// contributions only (base_argv excluded), in dimension order,
// placeholders already substituted by the engine. A nil/empty
// fragment list returns the base argv unchanged — the §4.5
// fallback, byte-identical.
//
// This lives in tools (not core/strategy) because discovery
// must call it and discovery cannot import core/strategy:
// strategy imports core/store, store imports discovery — a
// discovery -> strategy import would close a cycle.
// core/strategy.ApplyFragments is a thin wrapper over this.
//
// Safety filters (a fragment must never break the runner's own
// invocation or send a probe to a placeholder host):
//   - a fragment token containing an unresolved placeholder ("{")
//     is dropped (the engine substitutes, so this is defence only);
//   - a fragment token naming the placeholder OAST host
//     (oast.example — dalfox blind-on, C1: "the placeholder URL
//     above is replaced by the runner in C2"; the runner has no
//     real OAST URL to substitute, so the pair is dropped rather
//     than probing a literal example host) is dropped together
//     with its preceding flag token;
//   - a "-w <file>" wordlist pair whose file cannot be resolved
//     (SHIKARI_WORDLISTS, the exe-dir wordlists dir, the SecLists
//     web-content dir, the working directory) is dropped — the
//     runner keeps its own wordlist instead of passing a path
//     the binary would fail on (the ffuf Phase B rule);
//   - a flag token already present in the base argv is dropped
//     together with its value (the runner's explicit argv wins;
//     two values for one flag would conflict or silently
//     double-run — e.g. subfinder "-t 50" over the runner's
//     own "-t"). The comparison is on the flag NAME (up to
//     "="), so a base "--technique=BEUSTQ" also blocks a
//     "--technique B" fragment.
//   - a bare-word fragment token that already appears as a bare
//     word in the base argv is dropped (C2 Batch 5): a bare word
//     is a subcommand or a positional the runner already set —
//     e.g. trufflehog's "filesystem", gitleaks' "detect",
//     kiterunner's "brute", dig's "A" — and appending it again
//     at the END of the argv would corrupt the invocation
//     (trailing positional / duplicate subcommand). A bare word
//     NOT in the base is kept: dig's "MX", "+trace" and
//     "@8.8.8.8" are legitimate trailing positionals, and a
//     flag's value (e.g. katana "-cs single-host") is kept
//     unless it duplicates a base bare word (in which case it
//     is redundant by definition).
//   - a "-w <value>" pair whose value is all digits is kept
//     (C2 Batch 5): hashcat's "-w" is a workload profile (1-4),
//     not a wordlist — the wordlist rule below must not drop it.
//   - a "--config <file>" pair whose file does not exist is
//     dropped (C2 Batch 5, same rationale as -w: gitleaks'
//     "--config gitleaks-custom.toml" names a file that is not
//     bundled, and passing it would make gitleaks fail). The
//     fragment stays in the profile, so it applies when the
//     file exists. Only "--config" gets this rule: "-r" cannot
//     (subfinder's "-r" takes resolver IPs, not a file).
package tools

import (
	"os"
	"path/filepath"
	"strings"
)

// placeholderOASTHost is the literal host C1 wrote into the dalfox
// blind-on fragment. It is not a real callback URL.
const placeholderOASTHost = "oast.example"

// flagKey returns the flag name for collision comparison: the
// token up to "=" (so "--technique=BEUSTQ" and "--technique"
// collide — the runner's explicit value wins either way).
func flagKey(tok string) string {
	if i := strings.Index(tok, "="); i >= 0 {
		return tok[:i]
	}
	return tok
}

// ApplyFragments returns base + the strategy's fragments, after
// the safety filters above. It never mutates base or frags.
func ApplyFragments(base, frags []string) []string {
	tool := ""
	if len(base) > 0 {
		tool = base[0]
	}
	return ApplyFragmentsFor(tool, base, frags)
}

// ApplyFragmentsFor is ApplyFragments with the tool named
// explicitly: some runners keep the binary outside the args
// slice (lt.argv + args), so base[0] is a flag, not the tool --
// target-last insertion (sslscan/testssl) needs the real name.
func ApplyFragmentsFor(tool string, base, frags []string) []string {
	if len(frags) == 0 {
		return base
	}
	// NEXT125 target-last tools: sslscan/testssl require every
	// option before the target (sslscan prints help, testssl
	// "Fatal error: URI comes last" -- proven live on the twin).
	// Hold the trailing target back and re-append it after the
	// fragments; all other tools keep append behaviour.
	var heldTarget string
	targetLastTool := ""
	if len(base) > 1 {
		name := tool
		if i := strings.LastIndexAny(name, `/\`); i >= 0 {
			name = name[i+1:]
		}
		switch strings.ToLower(name) {
		case "sslscan", "testssl", "testssl.sh":
			targetLastTool = strings.ToLower(name)
			if last := base[len(base)-1]; !strings.HasPrefix(last, "-") {
				heldTarget = last
				base = base[:len(base)-1]
			}
		}
	}
	out := append([]string{}, base...)
	// Work on a copy: the rate guard below rewrites clamped
	// values in place, and ApplyFragments must never mutate
	// the caller's frags slice.
	frags = append([]string{}, frags...)
	// Flags already set by the runner's own argv (flag token ->
	// takes a value). A fragment flag that collides is dropped
	// with its value; the runner's explicit value wins.
	have := map[string]bool{}
	// Bare words already in the base argv (subcommands and
	// positionals, argv[0] excluded): a fragment bare word
	// that duplicates one is dropped (C2 Batch 5 — a bare word
	// is a subcommand/positional the runner already set, and
	// appending it again at the end would corrupt the
	// invocation). A bare word NOT in the base is kept (dig's
	// "MX"/"+trace"/"@8.8.8.8" are legitimate trailing
	// positionals).
	bare := map[string]bool{}
	for i := 1; i < len(base); i++ {
		tok := base[i]
		if !strings.HasPrefix(tok, "-") {
			bare[tok] = true
		}
	}
	for i := 0; i < len(base); i++ {
		tok := base[i]
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		have[flagKey(tok)] = true
	}
	for i := 0; i < len(frags); i++ {
		tok := frags[i]
		// Unresolved placeholder: never pass "{...}" to a binary.
		if strings.Contains(tok, "{") {
			continue
		}
		// Placeholder OAST host: drop the value and its flag.
		if strings.Contains(tok, placeholderOASTHost) {
			if len(out) > 0 && strings.HasPrefix(out[len(out)-1], "-") {
				out = out[:len(out)-1]
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// Flow P0.1/P0.2: fragments never widen scope or
			// raise rate/concurrency. Base-flag collisions are
			// already dropped below (runner wins); these guards
			// cover flags absent from base (cariddi -intensive
			// on apex scope, katana -aff, a bare -rl 150).
			fk := flagKey(tok)
			// NEXT125: testssl --starttls fragment against an
			// https URI target is a wrong pairing (STARTTLS
			// needs the plain protocol host:port) -- drop the
			// pair, keep the rest of the audit.
			if (targetLastTool == "testssl" || targetLastTool == "testssl.sh") &&
				(fk == "--starttls" || fk == "-t") &&
				strings.HasPrefix(strings.ToLower(heldTarget), "https://") {
				if !strings.Contains(tok, "=") && i+1 < len(frags) && !strings.HasPrefix(frags[i+1], "-") {
					i++
				}
				continue
			}
			eqVal := ""
			if j := strings.Index(tok, "="); j >= 0 {
				eqVal = tok[j+1:]
			}
			nextVal := ""
			if i+1 < len(frags) && !strings.HasPrefix(frags[i+1], "-") {
				nextVal = frags[i+1]
			}
			effVal := nextVal
			if eqVal != "" {
				effVal = eqVal
			}
			skipPair := func() {
				if eqVal == "" && nextVal != "" {
					i++
				}
			}
			switch fk {
			case "--no-no-verification", "--no-redact":
				// P0 lane C: a fragment must never negate a runner
				// safety pin (trufflehog verification, gitleaks
				// redact). Base-collision already drops these when
				// the pin is in base; this covers base without it.
				skipPair()
				continue
			case "-etags", "-exclude-tags", "--exclude-tags", "-ept", "-exclude-protocols", "--exclude-protocols":
				// Nuclei exclude pins are runner-owned; consume the
				// value token too, even if it looks like a flag.
				if eqVal == "" && i+1 < len(frags) {
					i++
				}
				continue
			case "--redact":
				if effVal == "0" {
					skipPair()
					continue
				}
			case "--log-opts":
				// gitleaks dir verb rejects --log-opts (git-verb
				// flag; live RC126 on 8.30.1) - drop it for dir runs.
				if len(base) > 1 && base[1] == "dir" {
					// Value is "--since=..." - flag-shaped, so
					// skipPair (non-flag values only) would leak it.
					if eqVal == "" && i+1 < len(frags) {
						i++
					}
					continue
				}
			case "-intensive", "-aff", "--automatic-form-fill":
				skipPair()
				continue
			case "-fs", "--field-scope":
				if effVal != "fqdn" {
					skipPair()
					continue
				}
			case "-rl", "--rate-limit", "-rate", "--rate", "--max-rate", "--ratelimit",
				"-c", "--concurrency", "-t", "--threads", "-p", "--parallelism",
				"-x", "--max-connection-per-host", "-j", "--max-parallel-hosts":
				if !have[fk] {
					clamp := 5
					if fk == "-c" || fk == "--concurrency" || fk == "-t" || fk == "--threads" ||
						fk == "-p" || fk == "--parallelism" || fk == "-x" || fk == "--max-connection-per-host" ||
						fk == "-j" || fk == "--max-parallel-hosts" {
						clamp = 2
					}
					n := 0
					valid := effVal != ""
					for _, ch := range effVal {
						if ch < '0' || ch > '9' {
							valid = false
							break
						}
						n = n*10 + int(ch-'0')
					}
					// A non-numeric value means this flag is not
					// rate/concurrency for this tool (gobuster
					// "-x php" is extensions; kr "-x 5" is
					// concurrency) - leave it untouched rather
					// than inventing a number.
					if valid && (n <= 0 || n > clamp) {
						if eqVal != "" {
							tok = fk + "=" + itoaSmall(clamp)
						} else if nextVal != "" {
							frags[i+1] = itoaSmall(clamp)
						} else {
							continue
						}
					}
				}
			}
			if have[flagKey(tok)] {
				// Runner already sets this flag: skip it and
				// its value token (when the value is separate
				// — a "--flag=value" token carries its own).
				if !strings.Contains(tok, "=") && i+1 < len(frags) && !strings.HasPrefix(frags[i+1], "-") {
					i++
				}
				continue
			}
			// "--config=value" with a missing file: drop.
			if strings.HasPrefix(tok, "--config=") {
				if _, err := os.Stat(strings.TrimPrefix(tok, "--config=")); err != nil {
					continue
				}
				out = append(out, tok)
				continue
			}
			// "--config <file>" with a missing file: drop the
			// pair (C2 Batch 5 — the file is not bundled and
			// passing it would make the binary fail).
			if tok == "--config" && i+1 < len(frags) {
				if _, err := os.Stat(frags[i+1]); err != nil {
					i++
					continue
				}
				out = append(out, tok, frags[i+1])
				i++
				continue
			}
			// Wordlist flag with an unresolvable file: drop
			// the pair, keep the runner's own wordlist. An
			// all-digits value is NOT a wordlist (C2 Batch 5:
			// hashcat "-w 1" is a workload profile) — keep it.
			if tok == "-w" && i+1 < len(frags) {
				if isDigits(frags[i+1]) {
					out = append(out, tok, frags[i+1])
					i++
					continue
				}
				if ResolveWordlist(frags[i+1]) == "" {
					i++
					continue
				}
				out = append(out, tok, frags[i+1])
				i++
				continue
			}
			out = append(out, tok)
			continue
		}
		// Bare word duplicating one already in the base argv:
		// the runner already set that subcommand/positional.
		if bare[tok] {
			continue
		}
		out = append(out, tok)
	}
	if heldTarget != "" {
		out = append(out, heldTarget)
	}
	return out
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ResolveWordlist resolves a wordlist filename to a path, or ""
// when none is found. It tries $SHIKARI_WORDLISTS, the exe-dir
// wordlists dir, the SecLists web-content dir (laptop + VM
// layouts), and the working directory. An absolute or
// already-existing path is returned as-is. Exported so the DAG
// step runners (which merge strategy fragments into their own
// argv) can apply the same rule as ApplyFragments.
func ResolveWordlist(name string) string {
	if name == "" {
		return ""
	}
	if fi, err := os.Stat(name); err == nil && !fi.IsDir() {
		return name
	}
	if filepath.IsAbs(name) {
		return ""
	}
	cands := []string{}
	if dir := os.Getenv("SHIKARI_WORDLISTS"); dir != "" {
		cands = append(cands, filepath.Join(dir, name))
	}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "wordlists", name))
	}
	cands = append(cands,
		filepath.Join("D:", "tools", "SecLists", "Discovery", "Web-Content", name),
		filepath.Join(os.Getenv("HOME"), "SecLists", "Discovery", "Web-Content", name),
		filepath.Join("wordlists", name),
	)
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}
