package core

// NEXT17 lease lane (26 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi. Named gap band hua:
// long-flag abbreviation widening.
//
// Parser lab is lane me (VM, 26 Dec): Python argparse
// allow_abbrev default ON hai -- --heart = --heartbleed,
// --ran = --range, --finda = --findall, aur --threads 1
// ke baad --threa 50 last-wins se threads=50 (duplicate
// pin abbreviation se). Ruby OptionParser bhi --thr /
// --wai / --pop leta hai, Perl Getopt::Long --thr aur
// single-dash -del dono. Derivation exact naam dekhti
// thi, isliye covered shape ke saath abbreviated widening
// / pin-duplicate flag fake lease deta tha. Probe is lane
// me (temp test, copy par): 42 trap/positive shape me
// sslyze --heart/--certi/--robo, dnsrecon --ran/--threa
// 50/--tc/--name/--dict/--typ axfr, wafw00f --finda/
// --inp, theharvester --sou google, graphql-cop --fil,
// graphw00f --fing/--word, wafme0w --target-f, urlcrazy
// --pop, whatweb --thr 50, sqlmap --threa=50, xsstrike
// --del 0.01 -- sab rate=1 derive karte the jabki asal
// tool widened / tez shape chalata.
//
// Fix fail-closed, do hisse:
//  1. Argparse/Ruby covered shapes (sslyze reneg,
//     dnsrecon crt + brt, wafw00f, theharvester crtsh,
//     graphql-cop, graphw00f, wafme0w, urlcrazy -r) par
//     long-flag ALLOWLIST: har --long token exact allowed
//     naam ho, warna refuse. Abbreviation, exact-long
//     duplicate (--type axfr -t crt ke saath) aur unknown
//     widening long -- teeno band. Keemat named: benign
//     naya long flag (output/verbose jo allowed me nahi)
//     lease kho dega, flow named rahega -- safe disha,
//     census seeded argv exact naam use karta hai.
//  2. Generic rate/pacing/parallelism derivation par
//     abbreviation-of-known trap: --x jo kisi known
//     rate/pacing/parallelism long naam ka proper prefix
//     hai lekin exact nahi (--threa, --thr, --del,
//     --rate-lim) derivation refuse karta hai, kyunki
//     tool use asal flag padhega aur reservation
//     under-count hogi. Rewrite bhi aise argv ko nahi
//     chhuta (partial grant abbreviation ko outrun
//     karega). Go/Rust passive shapes (assetfinder,
//     findomain, amass) par bhi refused-naam ka
//     abbreviation refuse hai -- unke parser abbreviation
//     dete hain ya nahi, ye per-tool config par hai
//     (clap infer_long_args), fail-closed sasta hai.
//
// Census-safe: seeded argv me long flag exact hain --
// discovery census test is lane me dobara PASS proof
// hai. Gate/approve/manual/scope untouched, unlock 0,
// tightening bhi 0 (approve 135 / manual 38 waisa hi).

import "strings"

// argvLongName returns the flag name of a --long token
// (value part stripped), or "" for non-long tokens.
// Bare "--" terminator long flag nahi hai.
func argvLongName(tok string) string {
	if !strings.HasPrefix(tok, "--") || tok == "--" {
		return ""
	}
	name := tok
	if eq := strings.Index(tok, "="); eq > 0 {
		name = tok[:eq]
	}
	return name
}

// argvLongNotAllowed reports whether argv carries a
// --long token outside the exact allowlist. Full scan
// (terminator ke baad bhi): widening refusal wali safe
// disha, NEXT16B asymmetry waisi hi.
func argvLongNotAllowed(argv []string, allowed ...string) bool {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for _, tok := range argv {
		if name := argvLongName(tok); name != "" && !ok[name] {
			return true
		}
	}
	return false
}

// argvAbbrevOfKnown reports whether argv carries a
// flag token that is a proper prefix of a known flag
// name but not itself exact. Argparse/OptionParser/
// Getopt::Long use asal flag padhenge; derivation exact
// naam hi dekhti hai, isliye aisa token reservation ko
// jhootha banata hai. Exact known naam trap nahi hai.
// Known --long naam sirf --long token se, known -long
// naam sirf -long token se milta hai (amass -act =
// -active shape; aam -r jaisa short flag --rate ka
// abbreviation nahi mana jaata).
func argvAbbrevOfKnown(argv []string, known ...string) bool {
	for _, tok := range argv {
		name := argvLongName(tok)
		if name == "" && strings.HasPrefix(tok, "-") &&
			!strings.HasPrefix(tok, "--") && len(tok) > 1 {
			name = tok
			if eq := strings.Index(tok, "="); eq > 0 {
				name = tok[:eq]
			}
		}
		if name == "" {
			continue
		}
		exact := false
		for _, k := range known {
			if name == k {
				// Exact naam abbreviation par jeet-ta
				// hai (argparse bhi; --worker exact
				// hai, --workers ka prefix hona trap
				// nahi banata).
				exact = true
			}
		}
		if exact {
			continue
		}
		for _, k := range known {
			if strings.HasPrefix(k, "--") !=
				strings.HasPrefix(name, "--") {
				continue
			}
			if name != k && strings.HasPrefix(k, name) {
				return true
			}
		}
	}
	return false
}

// ratePacingAbbrevTrap is the generic-derivation guard:
// abbreviation of any rate / pacing / parallelism long
// flag name. Exact naam derivation pehle se padhti hai.
func ratePacingAbbrevTrap(argv []string) bool {
	if ratePacingVariantTrap(argv) {
		// NEXT18: Perl single-dash abbreviation
		// (-del), case (--DELAY/--Del), underscore
		// (--rate_limit) aur baaki parser-variant
		// roop bhi wahi fake lease dete the
		// (tool_budget_next18.go evidence).
		return true
	}
	if argvAbbrevOfKnown(argv,
		"--rate", "--rate-limit",
		"--delay", "--throttle", "--sleep", "--wait",
		"--threads", "--worker", "--workers",
		"--concurrency") {
		return true
	}
	// --max akela trap nahi: x8 ka apna exact --max
	// flag hai (seeded argv, census proof), woh
	// --max-rate ka abbreviation nahi hai. --max-
	// se aage ka proper prefix (--max-rat) trap hai.
	for _, tok := range argv {
		name := argvLongName(tok)
		if strings.HasPrefix(name, "--max-") &&
			name != "--max-rate" && name != "--max-threads" &&
			(strings.HasPrefix("--max-rate", name) ||
				strings.HasPrefix("--max-threads", name)) {
			return true
		}
	}
	return false
}
