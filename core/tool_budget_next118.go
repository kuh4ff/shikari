package core

// NEXT118 lease derivation lane (28 Dec 2026 IST):
// external batch-2 localhost lab hunt (17:25-17:36 IST)
// me sigsubs f1 aur amass f1 passive argv exact proven
// shape hote hue lease-uncovered blocked hue. Root:
// domain "localhost" single-label hai, hostnameRe
// dotted hostname mangta hai, isliye host derivation
// khali reh gaya aur passive rate=1 reservation kabhi
// bani hi nahi. Census example.com par covered dikhta
// tha, asal lab surface par nahi -- census sach, lab
// sach alag, dono named.
//
// Fix hostnameRe dheela karna nahi hai (single-label
// shabd wordlist/file naam bhi ho sakta hai, host mint
// jhootha hoga). Exact-shape allowlist sirf proven
// passive argv + domain exactly "localhost" (lab
// surface) ko lease deti hai, NEXT117 sigsubs pattern
// par. Ek bhi token allowlist se bahar ho to
// handled=false, purani trap chain waisi hi refuse
// karti hai. "intranet" jaisa dusra single-label naam
// covered nahi -- named uncovered rehta hai.
//
// alterx: offline permutation, stdin seed localhost /
// *.localhost ho to wahi exact argv (-silent -en -duc
// -limit 20000, pipelines.json shape) lease rate=1.
// Dotted seed pehle se laneL passive se covered tha,
// ye sirf localhost seed jodta hai; stdin me ek bhi
// non-localhost line ho to handled=false.
//
// amass: enum -d localhost exact chaar token hi.
// -active/-brute/-alts wala argv handled=false,
// approve:dns/bruteforce gate sacred waisa hi.
// dnsrecon srv/crt is lane me cover nahi: binary apt
// install fail (sources not signed, hunt journal
// 17:32 IST) -- bina live binary proof lease banana
// NEXT117 massdns sabak ke khilaf hai, named baki.
//
// Gate/approve/manual/scope untouched: derivation
// sirf lease slice deti hai, approve unlock 0.

import "strings"

// next118LocalhostLease handles only the proven passive
// shapes against the localhost lab surface.
// handled=false means fall through unchanged.
func next118LocalhostLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	switch tool {
	case "sigsubs":
		// Exact allowlist: -d localhost, optional
		// -silent/-nC, optional ek -sE/-sU source list
		// (NEXT117 shape). Stdin khali hi proven hai;
		// stdin line ho to purani chain faisla kare.
		if strings.TrimSpace(stdin) != "" {
			return nil, 0, false, false
		}
		seen := map[string]bool{}
		domain := ""
		for i := 1; i < len(argv); i++ {
			tok := argv[i]
			switch tok {
			case "-silent", "-nC":
				if seen[tok] {
					return nil, 0, false, false
				}
				seen[tok] = true
			case "-d", "-sE", "-sU":
				if seen[tok] || i+1 >= len(argv) {
					return nil, 0, false, false
				}
				seen[tok] = true
				if tok == "-d" {
					domain = strings.ToLower(strings.TrimSpace(argv[i+1]))
				}
				i++
			default:
				return nil, 0, false, false
			}
		}
		if domain != "localhost" || (seen["-sE"] && seen["-sU"]) {
			return nil, 0, false, false
		}
		return []string{"localhost"}, 1, true, true
	case "amass":
		// Exact chaar token: amass enum -d localhost.
		// Passive by default (v5, discovery header);
		// active/brute token aate hi handled=false.
		if len(argv) != 4 || argv[1] != "enum" || argv[2] != "-d" ||
			!strings.EqualFold(strings.TrimSpace(argv[3]), "localhost") ||
			strings.TrimSpace(stdin) != "" {
			return nil, 0, false, false
		}
		return []string{"localhost"}, 1, true, true
	case "alterx":
		// Exact argv set: -silent -en -duc -limit 20000
		// (kram badal sakta hai, token nahi). Stdin
		// 1..20 line, har line localhost ya
		// *.localhost hi.
		seen := map[string]bool{}
		for i := 1; i < len(argv); i++ {
			tok := argv[i]
			if seen[tok] {
				return nil, 0, false, false
			}
			switch tok {
			case "-silent", "-en", "-duc":
				seen[tok] = true
			case "-limit":
				if i+1 >= len(argv) || argv[i+1] != "20000" {
					return nil, 0, false, false
				}
				seen[tok] = true
				i++
			default:
				return nil, 0, false, false
			}
		}
		if len(seen) != 4 {
			return nil, 0, false, false
		}
		lines := lease4StdinLines(stdin)
		if len(lines) == 0 || len(lines) > 20 {
			return nil, 0, false, false
		}
		seenHost := map[string]bool{}
		for _, line := range lines {
			h := strings.ToLower(strings.TrimSpace(line))
			if h != "localhost" && !strings.HasSuffix(h, ".localhost") {
				return nil, 0, false, false
			}
			if !seenHost[h] {
				seenHost[h] = true
				hosts = append(hosts, h)
			}
		}
		return hosts, 1, true, true
	}
	return nil, 0, false, false
}
