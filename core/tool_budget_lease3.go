package core

// Lease next3 lane (25 Dec 2026): 75 lease-uncovered me se
// sirf woh 3 shapes cover hain jinka bound argv + lab count
// se proven hai -- single-target re-check / single-page
// fetch / single-URL screenshot. Rate=1 target-load
// accounting hai, pacing ka daava nahi (graphw00f/getJS
// precedent). List/file/stdin widening, crawl/greedy,
// extra ports -- sab refuse, flow named lease-uncovered
// rehta hai. Census-stdin fiction se cover nahi banaya:
// stdin-single shapes (gxss/kxss/airixss/jsleak/hakrawler/
// hakip2host) named hi hain kyunki asal stdin list
// operator-sized hai. Gate/approve/manual/scope untouched.

import "strings"

// leaseNext3Rate reports rate=1 for the proven shapes below.
func leaseNext3Rate(tool string, argv []string) bool {
	switch tool {
	case "subzy":
		// Single-target takeover re-check. Proof: local
		// bin/subzy run --help (25 Dec): --target "Comma
		// separated list of domains", --targets file list,
		// --concurrency concurrent checks. Lab (25 Dec,
		// local HTTP server): --target 127.0.0.1:18099
		// --concurrency 1 = exactly 1 HTTP request,
		// fingerprint match local (76 fingerprints loaded;
		// upstream integrity check target ko nahi jaata).
		// Comma list / --targets file / concurrency>1
		// refuse. List flow (f1) named rehta hai; ye sirf
		// f2 verify re-check shape hai.
		if argvHasFlag(argv, "--targets", "-targets") {
			return false
		}
		v, ok := argvFlagValue(argv, "--target")
		if !ok {
			v, ok = argvFlagValue(argv, "-target")
		}
		if !ok || strings.ContainsAny(v, ",/") ||
			!hostnameRe.MatchString(strings.ToLower(strings.TrimSpace(v))) {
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
		return succFlagIntAtMost(argv, 1, "--concurrency", "-concurrency")
	case "jsubfinder":
		// Single-URL JS subdomain extraction. Proof: local
		// bin/jsubfinder search --help (25 Dec): -u/--url
		// "Url to check", -f input file, -c crawl, -g
		// greedy "Check all files for URL's not just
		// Javascript", -t threads default 5. Lab (25 Dec,
		// local page with 2 script tags): search -u <url>
		// -t 1 = exactly 1 HTTP request; bina -c/-g ke JS
		// files fetch nahi hotin, extraction usi page se
		// hai. -f list / -c / -g / -s secrets / dusra -u
		// refuse. URL-list flow (f2) named rehta hai.
		// Lease next6: comma-URL-list is single shape se
		// kabhi accept nahi -- list sirf lease6 ke <=20
		// bound + explicit -t 1 se chalti hai (warna 21-URL
		// comma token ek URL gin ke lease le leta).
		for _, a := range argv {
			if strings.Contains(a, ",http") {
				return false
			}
		}
		if argvHasFlag(argv, "-f", "--inputFile", "-c", "--crawl",
			"-g", "--greedy", "-s", "--secrets") {
			return false
		}
		// NEXT16B: bundled -cg bhi crawl+greedy hai.
		if argvBundledShortHas(argv, "cgs") {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "-u" || a == "--url" ||
				strings.HasPrefix(a, "-u=") ||
				strings.HasPrefix(a, "--url=") {
				n++
			}
		}
		if n != 1 || succURLTokens(argv) != 1 {
			return false
		}
		return succFlagIntAtMost(argv, 1, "-t", "--threads", "-threads")
	case "gowitness":
		// Single-URL evidence screenshot. Proof: upstream
		// sensepost/gowitness README (25 Dec): "gowitness
		// scan single --url <url> --write-db" quick-start;
		// scan file/cidr/nmap/nessus list shapes alag
		// subcommands hain. Ek --url = ek Chrome page
		// load (subresource count page-dependent hai --
		// ye ek human page-visit jitna load hai, few-shot
		// request count ka daava nahi; rate=1 sirf lease
		// accounting hai taaki parallel lanes aggregate
		// cap ke andar rahen). --threads absent/1 pin,
		// --port widening (80,443 permutation) refuse,
		// file/cidr/nmap/nessus/stdin shapes refuse.
		// --delay screenshot delay hai, rate kabhi nahi
		// banaya. Screenshot-list flow (f1) named rehta
		// hai; ye sirf f2 single-url shape hai.
		// NEXT138: scan-level flags subcommand se pehle
		// aate hain (3.2.2 live usage proof) -- "single"
		// token kahin bhi ho, shape wahi ek-URL hai.
		hasSingle := false
		for _, a := range argv {
			if a == "single" {
				hasSingle = true
			}
			if a == "file" || a == "cidr" || a == "nmap" || a == "nessus" {
				return false
			}
		}
		if len(argv) < 3 || argv[1] != "scan" || !hasSingle {
			return false
		}
		if argvHasFlag(argv, "-f", "--file", "--cidr", "--port",
			"--write-db", "--write-jsonl", "--write-csv") {
			// --write-db local sqlite hai, lekin argv shape
			// pinned rakha hai: sirf screenshot-path output.
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "--url" || a == "-u" ||
				strings.HasPrefix(a, "--url=") {
				n++
			}
		}
		if n != 1 || succURLTokens(argv) != 1 {
			return false
		}
		return succFlagIntAtMost(argv, 1, "--threads", "-threads") // NEXT16B: single-dash spelling bhi pin
	}
	return false
}
