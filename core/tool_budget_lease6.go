package core

// Lease next6 lane (26 Dec 2026): 49 lease-uncovered me se
// woh 2 list shapes cover hain jinka bound argv me dikhta
// hai -- file-list ki jagah comma-list, derivation ke andar
// <=20 bound. File content derivation ko nahi dikhta tha,
// isliye purani list shapes named the; comma-list argv me
// hai, count derivation gin sakti hai, bound se badi list
// refuse hoti hai (flow lease-uncovered named rehta hai,
// unleased burst kabhi nahi). Rate=1 target-load accounting
// hai, pacing ka daava nahi (bounded-stdin precedent).
//
// subzy f1 (auto): --targets file -> --target comma-list,
// --concurrency 2 -> explicit 1. Proof: local bin/subzy
// run --help "--target Comma separated list of domains";
// lab (26 Dec, local counting server, --concurrency 1):
// comma 2 = exactly 2 HTTP request, comma 3 = 3, comma 5
// = 5 -- 1 request/host sequential. f2 verify single-target
// next3 me covered hai; ye f1 list shape hai (census argv
// 2-host list se f2 se alag dikhta hai, dup nahi).
//
// jsubfinder f2 (auto): search -f file -> search -u
// comma-URL-list (-u stringSlice hai), -t explicit 1.
// Proof: local bin/jsubfinder search --help "-u, --url
// strings Url to check"; lab (26 Dec, local server):
// -u url1,url2 -t 1 = exactly 2 HTTP request (1/URL),
// repeated -u x2 bhi 2; bina -c/-g JS files fetch nahi
// hotin. f1 single-URL next3 me covered hai.
//
// Fresh lab negatives is lane me (cover nahi banaya):
// kxss 1-param stdin = 15 request 0.02s burst, concurrency
// flag hai hi nahi -- bounded count ke bawjud burst hai,
// named raha. SubOver -l - / subjack -w - / jsubfinder
// -f - stdin-dash teeno lab me "open -: no such file" --
// stdin redesign in tools par chalta hi nahi.
//
// Gate/approve/manual/scope untouched: derivation sirf
// lease slice deti hai, approve kabhi unlock nahi karti.

import (
	"net/url"
	"strings"
)

// lease6MaxListItems bounds argv-visible comma lists
// (next4 bounded-stdin 20 precedent).
const lease6MaxListItems = 20

// leaseNext6Rate reports rate=1 for the proven shapes below.
func leaseNext6Rate(tool string, argv []string) bool {
	switch tool {
	case "subzy":
		// Comma-list takeover check, 1 request/host
		// lab-proven. --targets file / concurrency
		// absent ya >1 / 21+ host / URL item refuse.
		if argvHasFlag(argv, "--targets", "-targets") {
			return false
		}
		v, ok := argvFlagValue(argv, "--target")
		if !ok {
			v, ok = argvFlagValue(argv, "-target")
		}
		if !ok {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "--target" || a == "-target" ||
				strings.HasPrefix(a, "--target=") ||
				strings.HasPrefix(a, "-target=") {
				n++
			}
		}
		if n != 1 {
			return false
		}
		hosts := strings.Split(v, ",")
		if len(hosts) < 1 || len(hosts) > lease6MaxListItems {
			return false
		}
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if strings.Contains(h, "/") ||
				!hostnameRe.MatchString(strings.Split(h, ":")[0]) {
				return false
			}
		}
		return lease4ExplicitOne(argv, "--concurrency", "-concurrency")
	case "jsubfinder":
		// Comma-URL-list JS subdomain extraction,
		// 1 request/URL lab-proven. -f file / -c crawl /
		// -g greedy / -s secrets / threads absent ya >1 /
		// 21+ URL refuse.
		if len(argv) < 2 || argv[1] != "search" {
			return false
		}
		if argvHasFlag(argv, "-f", "--inputFile", "-c", "--crawl",
			"-g", "--greedy", "-s", "--secrets") {
			return false
		}
		if argvBundledShortHas(argv, "cgs") { // NEXT16B: bundled -cg
			return false
		}
		urls := 0
		for i := 0; i < len(argv); i++ {
			a := argv[i]
			var v string
			switch {
			case a == "-u" || a == "--url":
				if i+1 >= len(argv) {
					return false
				}
				v = argv[i+1]
				i++
			case strings.HasPrefix(a, "-u="):
				v = strings.TrimPrefix(a, "-u=")
			case strings.HasPrefix(a, "--url="):
				v = strings.TrimPrefix(a, "--url=")
			default:
				continue
			}
			for _, item := range strings.Split(v, ",") {
				u, err := url.Parse(strings.TrimSpace(item))
				if err != nil || u.Hostname() == "" ||
					(u.Scheme != "http" && u.Scheme != "https") {
					return false
				}
				urls++
				if urls > lease6MaxListItems {
					return false
				}
			}
		}
		if urls == 0 {
			return false
		}
		return lease4ExplicitOne(argv, "-t", "--threads")
	}
	return false
}
