package core

// NEXT18 lease lane (26 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi. Named khula raasta band
// hua: Perl single-dash abbreviation, aur usi parser-variant
// parivar ke baaki roop jo derivation exact naam se alag
// padhti thi.
//
// Parser lab is lane me (VM, 26 Dec): Perl Getopt::Long
// default single-dash + case-insensitive + abbreviation
// teeno leta hai -- -del, -delay, --DELAY, -DELAY, --Del,
// -thr, -rate-lim, -sle, -wai, -max-rat, -wor, -concurr
// sab asal flag bane, --delay=1 ke baad -del 0.01 last-wins
// se delay=0.01. Underscore Perl nahi leta (--rate_limit
// unknown). Ruby OptionParser --DELAY/--Del/--rate_limit/
// --thr leta hai, single-dash nahi. Python argparse sirf
// --del abbreviation leta hai, case/underscore/single-dash
// nahi. Derivation probe is lane me (temp test, copy par):
// 34/34 variant shape rate=1 fake lease derive karte the
// (single-dash abbrev, exact-unread -sleep/-throttle/-wait/
// -worker/-workers/-max-threads, case --DELAY/--Del/--THR,
// underscore --rate_limit/--max_rate, attached -t50/-c50/
// -rl50/-d0.01), round-2 me 16/16 aur (--wait generic,
// -pause, --ratelimit, covered-shape attached-short pin
// bypass: theharvester -bgoogle, wafme0w -t<url2>,
// graphql-cop -f/tmp/x, graphw00f -df/-w/tmp, urlcrazy -rp,
// dnsrecon -d<other>/-D/tmp/words, testssl -ep, -de/-th
// 2-letter abbrev, -max).
//
// Fix fail-closed + jahan unit/arth proven hai wahan honest
// reading, teen hisse:
//  1. Generic variant trap (ratePacingAbbrevTrap ke andar,
//     teeno jagah: BudgetFromArgv, pacingRateFromArgv,
//     RewriteArgvRate): token ka normalized roop (lowercase,
//     underscore->hyphen) kisi known rate/pacing/parallelism
//     naam ke barabar ya uska proper prefix (body >=2 akshar)
//     ho lekin token exact proven spelling na ho, to poora
//     derivation refuse. Isse -del/--Del/--DELAY/-DELAY/
//     --rate_limit/-rate-lim/-de/-th/-max sab band. Exact
//     proven spelling trap nahi: --rate/-rate/-rate-limit/
//     -rate-limit/--max-rate/-max-rate/--delay/-delay/
//     --throttle/--sleep/--threads/-threads/--worker/
//     --workers/--concurrency/-concurrency/--max-threads/
//     -Pause, x8 ka exact --max (NEXT17 census exception,
//     -max trap hai kyunki uski koi proven exact shape
//     census me nahi), whatweb ka proven --wait (seconds,
//     laneL map; -wait aur generic --wait trap, unit
//     unproven). Separator-removed roop (--maxrate,
//     --rateLimit) bhi trap; --ratelimit/-ratelimit exact
//     rateFlagNames me padha jata hai (orchestrate merge
//     pehle se use rate flag manta hai). Attached-digit
//     roop (-rl50, --delay1, -threads50) trap -- parser
//     per-tool hai, fail-closed sasta hai. Keemat named:
//     benign exact flag jo known naam ka prefix hai (-de,
//     -thread, -max, -waf jaisa) lease kho dega, flow
//     named lease-uncovered rahega -- safe disha. Ek akshar
//     wala short (-d/-t/-r/-W) trap nahi, woh aam exact
//     short flag hai, per-tool guard uska hisaab rakhta hai.
//  2. Exact single-dash roop jo derivation ab honestly
//     padhti hai: -sleep/-throttle pacing (ms, --sleep/
//     --throttle wala hi unit hisaab, NEXT14 no-pacing tool
//     guard waisa hi), -worker/-workers/-max-threads
//     parallelism (Go-style exact, -threads/-concurrency
//     precedent; webanalyze -worker pin pehle se tha).
//     Attached numeric parallelism (-t50/-c50) proven
//     laneLParFlags tool par count hota hai, unproven -t/-c
//     attached ambiguous refuse (spaced wala hi hisaab);
//     attached pacing value (-d0.01 xsstrike, -s wfuzz,
//     -k gospider, -W hydra, -pi interactsh) proven
//     laneL pacing flag par sabse chhoti delay me gin-ta
//     hai aur partial-grant rewrite use bhi badhata hai.
//  3. Covered-shape attached-short pin bypass band:
//     argvAttachedShortHas pin/widening letter ke attached
//     roop (-bgoogle, -f/tmp/x, -D/tmp/words) refuse karta
//     hai theharvester/dnsrecon crt+brt/wafw00f/graphql-cop/
//     graphw00f par; wafme0w/graphql-cop/graphw00f -t<url>
//     attached target gin-ta hai (dusra target = refuse);
//     urlcrazy -rp bundle, testssl -ep bundle/attached
//     widening, sslyze koi bhi single-dash token refuse.
//
// Census-safe: seeded argv exact spelling + spaced value
// use karta hai -- discovery census test is lane me dobara
// PASS proof hai. Gate/approve/manual/scope untouched,
// unlock 0, tightening bhi 0 (approve 135 / manual 38
// waisa hi). testssl f2 gate decision parent/user ka hai,
// nahi chhua.

import "strings"

// next18KnownBodies are the rate/pacing/parallelism flag
// bodies (dash stripped) whose parser variants must not
// slip past derivation.
var next18KnownBodies = []string{
	"rate", "rate-limit", "max-rate", "ratelimit",
	"delay", "throttle", "sleep", "wait", "pause",
	"threads", "worker", "workers", "concurrency",
	"max-threads",
}

// next18ExactRead are spellings derivation itself reads
// (or a proven exact shape), so they are never a trap.
// --wait is handled per-tool (whatweb only) and --max is
// the NEXT17 x8 census exception.
var next18ExactRead = map[string]bool{
	"--rate": true, "-rate": true,
	"--rate-limit": true, "-rate-limit": true,
	"--max-rate": true, "-max-rate": true,
	"--ratelimit": true, "-ratelimit": true,
	"--delay": true, "-delay": true,
	"--throttle": true, "-throttle": true,
	"--sleep": true, "-sleep": true,
	"--threads": true, "-threads": true,
	"--worker": true, "-worker": true,
	"--workers": true, "-workers": true,
	"--concurrency": true, "-concurrency": true,
	"--max-threads": true, "-max-threads": true,
	"-Pause": true,
	"--max":  true,
}

// ratePacingVariantTrap reports whether argv carries a
// parser-variant spelling (single-dash abbreviation,
// case variant, underscore variant, separator-removed
// variant, exact-unread single-dash, attached-digit) of a
// known rate/pacing/parallelism flag that derivation does
// not itself read. Perl/Ruby would read it as the real
// flag; the reservation would under-count, so derivation
// refuses whole (named lease-uncovered).
func ratePacingVariantTrap(argv []string) bool {
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	for _, tok := range argv {
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		if !strings.HasPrefix(name, "-") || name == "-" ||
			name == "--" {
			continue
		}
		if next18ExactRead[name] {
			continue
		}
		if name == "--wait" && tool == "whatweb" {
			// Proven pacing spelling (seconds, laneL
			// map); generic --wait/-wait unit
			// unproven hai, trap rehta hai.
			continue
		}
		// Attached-digit roop: -rl50, --delay1,
		// -threads50, -Pause0. Known body ke turant
		// baad digit parser per-tool hai (pflag
		// shorthand attached leta hai, Go flag nahi)
		// -- fail-closed.
		if strings.HasPrefix(name, "-rl") && len(name) > 3 &&
			name[3] >= '0' && name[3] <= '9' {
			return true
		}
		body := strings.TrimLeft(name, "-")
		if body == "" || strings.HasPrefix(name, "---") {
			continue
		}
		norm := strings.ReplaceAll(strings.ToLower(body),
			"_", "-")
		for _, known := range next18KnownBodies {
			if strings.HasPrefix(norm, known) &&
				len(norm) > len(known) &&
				norm[len(known)] >= '0' &&
				norm[len(known)] <= '9' {
				return true
			}
		}
		if len(norm) < 2 {
			// Ek akshar short flag aam exact hai
			// (-d/-t/-r/-W), abbreviation trap nahi.
			continue
		}
		// Separator-removed roop: --maxrate,
		// --rateLimit, -maxThreads. Exact
		// --ratelimit/-ratelimit upar read hai.
		flat := strings.ReplaceAll(norm, "-", "")
		switch flat {
		case "ratelimit", "maxrate", "maxthreads":
			return true
		}
		for _, known := range next18KnownBodies {
			if norm == known ||
				strings.HasPrefix(known, norm) {
				return true
			}
		}
		// --max-/-max- se aage ka prefix NEXT17 trap
		// me hai; -max/--ma/-ma upar norm prefix
		// (max-rate/max-threads) se band hai, exact
		// --max upar exception hai.
	}
	return false
}

// argvAttachedShortHas reports whether argv carries a
// single-dash token whose first letter is in letters and
// which carries an attached value or bundle tail
// (-bgoogle, -f/tmp/x, -D/tmp/words, -df). Exact short
// (-b) aur =-roop (-b=crtsh, argvFlagValues gin-ta hai)
// attached nahi hai. Full scan (terminator ke baad bhi):
// widening refusal wali safe disha, NEXT16B asymmetry
// waisi hi.
func argvAttachedShortHas(argv []string, letters string) bool {
	for _, a := range argv {
		if len(a) < 3 || a[0] != '-' || a[1] == '-' {
			continue
		}
		if a[2] == '=' {
			continue
		}
		if strings.ContainsRune(letters, rune(a[1])) {
			return true
		}
	}
	return false
}
