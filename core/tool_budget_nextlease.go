package core

// ALLRUN next-lease lane (25 Dec 2026): one more few-shot
// shape whose bound is proven from upstream source, plus
// honest refusals. Same contract as Lane L / successor
// Lane-2: rate=1 is target-load accounting for a bounded
// sequential probe, never a third-party qps claim; list /
// file / wordlist widening refuses and the flow stays named
// lease-uncovered. Gate/approve/manual/scope untouched --
// this derivation only answers "is there a lease slice".

import "strings"

// nextLeaseFewShotRate: graphw00f detect-only.
//
// Proof (upstream dolevf/graphw00f main.py + helpers.py +
// lib.py, read 25 Dec 2026): -d detect with no -f loops
// sequentially over the fixed possible_graphql_paths() list
// (22 paths) and exits on the first GraphQL endpoint found;
// each check() is one graph_query = POST then GET (2
// requests). Worst case 22*2 = 44 sequential requests to the
// single -t URL host, inside the seeded flow ceiling
// maxRequests=50. No concurrency anywhere in the detect path.
//
// Refusals (named lease-uncovered):
//   - -f/--fingerprint: engine execute() runs ~37 engine
//     checks, several multi-query -- count no longer the
//     proven 44.
//   - -w/--wordlist: custom path list, count operator-sized.
//   - missing -d, missing/duplicated -t, or a second URL
//     token: not the proven single-target detect shape.
func nextLeaseFewShotRate(tool string, argv []string) bool {
	if tool != "graphw00f" {
		return false
	}
	if argvHasFlag(argv, "-f", "--fingerprint", "-w", "--wordlist") {
		return false
	}
	// NEXT17: graphw00f argparse abbreviation
	// --fing/--word refusal se bachta tha. Long
	// allowlist: --detect/--target exact, baaki
	// refuse.
	if argvLongNotAllowed(argv, "--detect", "--target") {
		return false
	}
	// NEXT18: bundle/attached widening (-df
	// fingerprint, -w/tmp/words wordlist) refusal
	// se bach jata tha.
	if argvAttachedShortHas(argv, "dfw") {
		return false
	}
	detect := false
	targets := 0
	for _, a := range argv {
		switch {
		case a == "-d" || a == "--detect":
			detect = true
		case a == "-t" || strings.HasPrefix(a, "-t=") ||
			a == "--target" || strings.HasPrefix(a, "--target=") ||
			(len(a) > 2 && a[0] == '-' && a[1] == 't'):
			// NEXT18: attached -t<url> bhi target hai.
			targets++
		}
	}
	if !detect || targets != 1 {
		return false
	}
	return succURLTokens(argv) == 1
}
