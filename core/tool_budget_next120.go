package core

// NEXT120 lease derivation lane (28 Dec 2026 IST):
// external batch-3 localhost lab hunt (18:24-18:34 IST,
// rc 0, 612s) me asnmap f1 aur cdncheck f1 proven
// passive argv exact shape hote hue lease-uncovered
// blocked hue. Root NEXT118 wala hi hai: host
// "localhost" single-label hai, hostnameRe dotted
// hostname mangta hai, host derivation khali. Census
// example argv par covered dikhta tha, asal lab
// surface par nahi -- census number is fix se nahi
// badalta, lab sach fix hota hai, fake cover 0.
//
// Fix hostnameRe dheela karna nahi hai. Exact-shape
// allowlist sirf pipelines.json proven argv + host
// exactly "localhost" ko passive rate=1 lease deti
// hai: asnmap -d localhost -silent -json -duc -t 2
// (PDCP dataset query, target fetch 0; key na ho to
// tool khud degraded/blocked named hoga, lease key
// invent nahi karti) aur cdncheck -i localhost
// -silent -jsonl -duc -retry 1 (single-host DNS
// resolve + binary-bundled provider data local match,
// target HTTP 0). Ek bhi token allowlist se bahar,
// threads/retry badha, custom resolver, stdin line,
// ya "intranet" jaisa dusra single-label naam ho to
// handled=false, purani trap chain refuse karti hai.
//
// Baaki batch-3 named wajah is lane me cover nahi:
// gitlab-subdomains key:gitlab/tech:gitlab absent,
// hakip2host ip.dedicated starved, cdnstrip
// ip.resolved starved (private IP mint nahi),
// takeover trio dns.cname-dangling starved, s3enum
// org.terms-known absent, cloud-enum {keyword}
// missing-input + third-party keyword lease named
// uncovered, s3scanner cloud.bucket-candidate
// starved + f2 approve:cloud-write blocked. Signal
// mint karke ran banana fake hoga, isliye nahi.
//
// Gate/approve/manual/scope untouched: derivation
// sirf lease slice deti hai, approve unlock 0.

import "strings"

// next120LocalhostLease handles only the proven passive
// asnmap/cdncheck shapes against the localhost lab
// surface. handled=false means fall through unchanged.
func next120LocalhostLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		return nil, 0, false, false
	}
	// Exact token set, kram badal sakta hai token nahi:
	// har flag ek hi baar, value pin ke saath.
	type pin struct{ flag, value string }
	var pins []pin
	var bare []string
	switch tool {
	case "asnmap":
		pins = []pin{{"-d", "localhost"}, {"-t", "2"}}
		bare = []string{"-silent", "-json", "-duc"}
	case "cdncheck":
		pins = []pin{{"-i", "localhost"}, {"-retry", "1"}}
		bare = []string{"-silent", "-jsonl", "-duc"}
	default:
		return nil, 0, false, false
	}
	seen := map[string]bool{}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if seen[tok] {
			return nil, 0, false, false
		}
		matched := false
		for _, b := range bare {
			if tok == b {
				seen[tok] = true
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		for _, p := range pins {
			if tok == p.flag {
				if i+1 >= len(argv) ||
					!strings.EqualFold(strings.TrimSpace(argv[i+1]), p.value) {
					return nil, 0, false, false
				}
				seen[tok] = true
				matched = true
				i++
				break
			}
		}
		if !matched {
			return nil, 0, false, false
		}
	}
	if len(seen) != len(pins)+len(bare) {
		return nil, 0, false, false
	}
	return []string{"localhost"}, 1, true, true
}
