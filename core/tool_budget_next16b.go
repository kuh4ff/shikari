package core

// NEXT16B lease lane (26 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi. Lekin covered shapes ka
// bound jin pin flags par khada tha, derivation unhe tool
// parser se alag padhti thi, aur wahi fake lease banata
// tha. Probe is lane me (temp test, copy par): 31 trap
// shape me 29 lease derive karte the --
//
//   - Duplicate pin flag: argvFlagValue pehli occurrence
//     deta tha, tool parser aakhri leta hai (lab is lane
//     me: Go flag aur Python argparse dono last-wins,
//     -t 1 -t 50 => t=50). hakrawler -t 1 -t 50 / -d 1
//     -d 5, gxss -c 1 -c 50, gowitness --threads 1
//     --threads 20, subzy/jsubfinder/shuffledns/dnsrecon
//     concurrency duplicate, webanalyze -worker/-crawl
//     duplicate, gau --threads duplicate -- sab rate=1
//     lease lete the jabki asal parallelism/depth bada
//     tha. Type/source duplicate bhi: dnsrecon -t crt
//     -t axfr passive lease, theHarvester -b crtsh -b
//     google, getJS --method GET --method POST.
//   - Duplicate rate/pacing/threads: rate derivation
//     aakhri value, pacing sabse badi delay, long
//     --threads aakhri value leti thi -- nuclei -rl 100
//     -rl 1 rate=1, sslscan --sleep=1000 --sleep=10
//     rate=1, whatweb --threads 50 --threads 1 rate=1.
//     Kaunsi occurrence tool lega ye per-tool hai;
//     derivation ko conservative (max rate / min delay /
//     max parallelism) hona chahiye, warna under-reserve
//     jhootha lease hai.
//   - `--` terminator ke baad ka flag positional hai
//     (Go flag lab: -- -t 1 => t=0, args [-t 1]), phir
//     bhi nuclei -- -rl 1, sslyze -- --reneg, urlcrazy
//     -- -r lease derive karte the.
//   - Bundled short widening flag: wafw00f -av
//     (findall+verbose, argparse bundle lab: -as => a+s
//     dono true), jsubfinder -cg (crawl+greedy),
//     dnsrecon -as -- argvHasFlag exact naam dekhta tha,
//     bundle dikhta hi nahi tha.
//   - NEXT15 wrapper scan ke option bypass: python3 -u
//     jwt_tool.py (-u value-skip me script chhup gaya),
//     python3 -B, env -i, wsl -e, sudo -n, timeout -k 5
//     60 -- pehla unknown wrapper option scan band kar
//     deta tha, invented --delay phir fake lease deta
//     tha. bash -lc / bash -c "exec jwt_tool ..." us
//     probe me host string ke andar hone se refuse hue,
//     lekin URL bahar ho to wahi raasta khula tha.
//
// Fix fail-closed, parser-sach:
//   1. Pin helpers (succFlagIntAtMost, lease4ExplicitOne)
//      har occurrence check karte hain; type/mode/source
//      (dnsrecon -t, theHarvester -b, shuffledns -mode,
//      getJS --method, webanalyze -worker/-crawl, gau
//      --threads) duplicate par refuse / har occurrence
//      wahi value. gowitness/jsubfinder single-dash
//      -threads spelling bhi pin me hai.
//   2. Rate = sab occurrence ka max, pacing delay = sab
//      ka min, long parallelism = max. Rewrite pehle se
//      har occurrence grant par likhta tha, waisa hi.
//   3. argvFlagValue aur rate/pacing/parallelism scan
//      `--` par rukte hain; positive-presence check
//      (sslyze --reneg, urlcrazy -r, zaproxy -cmd,
//      dnsrecon --iw) argvHasFlagBeforeTerminator se.
//      Widening refusal argvHasFlag full-scan hi rehta
//      hai -- `--` ke baad widening naam refuse karna
//      safe disha hai, named asymmetry hai.
//   4. Bundled pure-letter short token me widening
//      letter (wafw00f a/i, jsubfinder c/g/s, dnsrecon
//      a/s/b/y/k/w/z) refuse.
//   5. Wrapper argv me scan pehle rate/pacing flag ya
//      URL token tak har token dekhta hai (wrapper
//      option value-skip nahi); bash/sh -c bundle
//      (-lc samet) command string ke har shabd ko
//      dekhta hai. Non-wrapper argv ka prefix rule
//      waisa hi: nuclei -t testssl template naam lease
//      nahi rokta (NEXT15 positive control).
//
// Census-safe: seeded argv me pin single occurrence hai,
// `--`/bundle/wrapper nahi hai -- discovery census test
// is lane me dobara PASS proof hai. Gate/approve/manual/
// scope untouched, unlock 0.

import "strings"

// argvFlagValues returns every value of flag name before
// the `--` terminator (parser-sach: uske baad ke token
// positional hain, flag nahi). Duplicate occurrence sab
// aati hain -- pin check ko har ek dekhna hai, pehli hi
// nahi (tool parser aakhri leta hai).
func argvFlagValues(argv []string, name string) []string {
	var out []string
	for i, a := range argv {
		if a == "--" {
			break
		}
		n, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			n, val, hasVal = a[:eq], a[eq+1:], true
		}
		if n != name {
			continue
		}
		if hasVal {
			out = append(out, val)
		} else if i+1 < len(argv) {
			out = append(out, argv[i+1])
		} else {
			out = append(out, "")
		}
	}
	return out
}

// argvHasFlagBeforeTerminator is argvHasFlag for
// positive-presence checks: a bounded flag after `--`
// is a positional token, not the proven shape, so it
// must not mint a lease. Refusal checks keep the
// full-scan argvHasFlag (safe direction).
func argvHasFlagBeforeTerminator(argv []string, names ...string) bool {
	for _, a := range argv {
		if a == "--" {
			return false
		}
		name := a
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name = a[:eq]
		}
		for _, n := range names {
			if name == n {
				return true
			}
		}
	}
	return false
}

// argvBundledShortHas reports whether a pure-letter
// single-dash token of length >= 3 (bundled short flags
// like -av/-cg/-as, or attached value like -ifile)
// contains any of letters. Exact single flags (-a) and
// value-attached non-letter tokens (-t1, -uhttps://...)
// are not bundles; exact widening names are refused by
// argvHasFlag already.
func argvBundledShortHas(argv []string, letters string) bool {
	for _, a := range argv {
		if a == "--" {
			break
		}
		if len(a) < 3 || a[0] != '-' || a[1] == '-' {
			continue
		}
		pure := true
		for _, r := range a[1:] {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				pure = false
				break
			}
		}
		if !pure {
			continue
		}
		if strings.ContainsAny(a[1:], letters) {
			return true
		}
	}
	return false
}
