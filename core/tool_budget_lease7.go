package core

// Lease next7 lane (26 Dec 2026): 47 lease-uncovered me se
// woh 4 list shapes cover hain jinka bound derivation ke
// andar hai -- stdin list jo derivation gin sakti hai,
// concurrency explicit 1, nominal request bound <=20
// (next4 bounded-stdin precedent). Bound se badi list
// refuse hoti hai: flow lease-uncovered named rehta hai,
// unleased burst kabhi nahi. Rate=1 target-load accounting
// hai, pacing ka daava nahi.
//
// shuffledns f1 resolve (auto): -list file -> native stdin
// resolve (upstream README + v1.2.1 source runner.go:
// stdin streaming jab -list absent), -t 20 -> explicit 1
// (massdns -s hashmap size = concurrent lookups, source
// pkg/massdns/process.go), -wt 10 -> explicit 1 wildcard
// threads, -retries explicit 1. Nominal bound derivation
// gin-ti hai: har stdin host 1 massdns A query + strict-
// wildcard permutations (subdomain levels, source
// pkg/wildcards/resolver.go generateWildcardPermutations,
// level cache ke saath); kul <=20 warna refuse. Lab:
// binary module-cache se build hua (v1.2.1, -h flags
// upar wale), lekin sandbox UDP send EPERM hai (python
// UDP client bhi "Operation not permitted") -- query
// count lab me measure NAHI hua, cover source bound par
// hai, measured-count ka daava nahi (zaproxy next5
// caveat precedent). Massdns SERVFAIL/REFUSED retry
// interval 500ms default hai; nominal accounting retry
// nahi gin-ti (redirect-hop precedent).
//
// subjack f1 (auto): -w file -> native stdin (local
// bin/subjack lab 26 Dec: stdin "localhost" -a -t 1 =
// exactly 1 HTTP hit local server par, 2 line = 2 hit;
// source main.go stdin detect, Process stdin scanner
// wordlist ko override karta hai). Argv me -a NAHI hai
// (fingerprint CNAME match par hi HTTP, lease2 single-
// domain precedent): nominal per host CNAME chain +
// verify + identify DNS + zyada se zyada 1 HTTP = 4,
// stdin <=5 host => <=20. Extra-check flags
// (-ns/-ar/-axfr/-mail/-srv/-r/-d/-w/-a) refuse,
// -t explicit 1 (absent default 10 parallel refuse).
//
// SubOver f1/f2 (auto): -l file -> -l /dev/stdin bounded
// stdin, -t 2 -> explicit 1. Lab (local bin/SubOver,
// providers.json cwd, local HTTP server): -l /dev/stdin
// -a stdin "localhost" = exactly 1 HTTP hit (curl control
// alag), file-read proven. Bina -a per host: LookupCNAME
// 1 DNS + provider CNAME match par 1 HTTP GET (+cloudfront
// par dusra HTTPS GET, source subover.go Check) = zyada
// se zyada 3/host, stdin <=6 => <=18. -a argv me nahi
// (function wahi CNAME-targeted), derivation -a refuse
// karti hai taaki har-host HTTP wala shape is bound se
// na chale. Windows par /dev/stdin nahi hota: discovery
// choke point (runToolCmdDirHard) argv ke exact
// /dev/stdin token ko stdin payload wali temp file se
// badal deta hai -- derivation ne wahi payload gina tha
// jo file me jaata hai, bound asal hai, census fiction
// nahi. Linux par bhi wahi substitution chalta hai
// (ek hi raasta, platform fork nahi).
//
// Fresh negatives is lane me (cover nahi banaya):
// s3scanner -bucket single bhi BucketExists me har
// region goroutine parallel HEAD bhejta hai (source
// provider/providers.go bucketExists) -- threads 1 par
// bhi burst, named raha. cloud_enum -qs -t 1 source
// count: Azure VM regions + GCP/AWS/Azure checks kul
// >20 third-party host, named raha.
//
// Gate/approve/manual/scope untouched: derivation sirf
// lease slice deti hai, approve kabhi unlock nahi karti.

import (
	"strings"
)

// lease7MaxNominal bounds nominal sequential requests
// (next4 lease4MaxRequests precedent).
const lease7MaxNominal = 20

// lease7StdinHosts returns validated stdin host lines.
func lease7StdinHosts(stdin string) ([]string, bool) {
	lines := lease4StdinLines(stdin)
	if len(lines) == 0 {
		return nil, false
	}
	for _, h := range lines {
		h = strings.ToLower(strings.TrimSpace(h))
		if strings.ContainsAny(h, "/, ") ||
			!hostnameRe.MatchString(strings.Split(h, ":")[0]) {
			return nil, false
		}
	}
	return lines, true
}

// ShufflednsBoundedWordlist is the curated stdin wordlist
// the bridge supplies to shuffledns brute flows (next9):
// 10 sabse aam subdomain labels, hard bound derivation me
// hai (<=10 shabd, nominal 2/shabd <=20). Bridge aur census
// dono yahi supply mirror karte hain -- supply bina cover
// census-gaming hota, isliye list ek hi jagah hai.
const ShufflednsBoundedWordlist = "www\napi\napp\ndev\nstaging\nadmin\nmail\nvpn\nportal\ntest\n"

// DnsreconBoundedWordlist is the curated stdin wordlist the
// bridge supplies to dnsrecon brt (next10): 9 label, nominal
// 1 wildcard A + 2/shabd (A+AAAA, installed dnsrecon source
// cli.py brute_domain + dnshelper get_ip) = 19 <= 20.
const DnsreconBoundedWordlist = "www\napi\napp\ndev\nstaging\nadmin\nmail\nvpn\nportal\n"

// lease7StdinWords returns validated single-label stdin
// words (brute wordlist lines: label hi hai, host nahi --
// dot/slash/space wala shabd domain ke bahar ja sakta hai,
// refuse).
func lease7StdinWords(stdin string) ([]string, bool) {
	lines := lease4StdinLines(stdin)
	if len(lines) == 0 || len(lines) > 10 {
		return nil, false
	}
	for _, w := range lines {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || len(w) > 63 ||
			strings.HasPrefix(w, "-") || strings.HasSuffix(w, "-") {
			return nil, false
		}
		for _, r := range w {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, false
			}
		}
	}
	return lines, true
}

// leaseNext7Rate reports rate=1 for the proven shapes below.
func leaseNext7Rate(tool string, argv []string, stdin string) bool {
	switch tool {
	case "shuffledns":
		// Do shape: stdin resolve-mode (next7) aur bounded
		// stdin-wordlist bruteforce (next9). Dono me massdns
		// concurrency 1, wildcard threads 1, retries 1.
		// File wordlist / list file / raw-input /
		// trusted-resolver / massdns-cmd shapes refuse --
		// operator badi wordlist legacy discover runner me
		// hai, bridge brute bounded hi hai.
		if argvHasFlag(argv, "-l", "-list", "--list",
			"-wordlist", "--wordlist",
			"-ri", "-raw-input", "--raw-input",
			"-tr", "-trusted-resolver", "--trusted-resolver",
			"-mcmd", "-massdns-cmd", "--massdns-cmd",
			"-ad", "-auto-domain", "--auto-domain") {
			return false
		}
		// NEXT16B: ek hi -mode (duplicate resolve phir
		// bruteforce shape badal deta tha).
		modes := argvFlagValues(argv, "-mode")
		if len(modes) != 1 || (modes[0] != "resolve" && modes[0] != "bruteforce") {
			return false
		}
		mode := modes[0]
		if mode == "bruteforce" {
			// -w exact /dev/stdin token hi: executor usi
			// token ko stdin payload wali temp file se
			// badalta hai (SubOver precedent), isliye
			// derivation wahi shabd gin-ti hai jo asal
			// me file me jaate hain. Dusri -w file ka
			// size derivation dekh hi nahi sakti: refuse.
			w, wok := argvFlagValue(argv, "-w")
			if !wok || w != "/dev/stdin" {
				return false
			}
			n := 0
			for _, a := range argv {
				if a == "-w" || strings.HasPrefix(a, "-w=") {
					n++
				}
			}
			if n != 1 {
				return false
			}
		} else if argvHasFlag(argv, "-w") {
			return false
		}
		domain, ok := argvFlagValue(argv, "-d")
		if !ok {
			domain, ok = argvFlagValue(argv, "-domain")
		}
		if !ok || strings.Contains(domain, ",") ||
			!hostnameRe.MatchString(strings.ToLower(domain)) {
			return false
		}
		if !lease4ExplicitOne(argv, "-t") ||
			!lease4ExplicitOne(argv, "-wt") ||
			!lease4ExplicitOne(argv, "-retries") {
			return false
		}
		if mode == "bruteforce" {
			words, wok := lease7StdinWords(stdin)
			// Nominal: har shabd 1 massdns A query
			// (word.domain) + strict-wildcard
			// permutation 1 level. <=10 shabd =>
			// <=20 nominal, bound derivation me hai.
			return wok && len(words)*2 <= lease7MaxNominal
		}
		hosts, ok := lease7StdinHosts(stdin)
		if !ok {
			return false
		}
		// Nominal: 1 massdns A query/host + strict-
		// wildcard permutations per host (subdomain
		// levels; host == domain par source full-host
		// tokens gin-ta hai). Kul <=20 warna refuse.
		nominal := 0
		domain = strings.ToLower(domain)
		for _, h := range hosts {
			h = strings.ToLower(strings.Split(h, ":")[0])
			nominal++
			if h == domain {
				nominal += len(strings.Split(h, "."))
			} else if strings.HasSuffix(h, "."+domain) {
				sub := strings.TrimSuffix(h, "."+domain)
				nominal += len(strings.Split(sub, "."))
			}
			if nominal > lease7MaxNominal {
				return false
			}
		}
		return true
	case "dnsrecon":
		// Next10 bounded-stdin brute: -t brt hi, -D exact
		// /dev/stdin hi (file dictionary size derivation
		// dekh nahi sakti, refuse), --threads explicit 1
		// (ThreadPoolExecutor max_workers=thread_num),
		// --iw zaroori (warna wildcard par interactive
		// input() prompt). Source count (installed
		// dnsrecon cli.py/dnshelper.py): check_wildcard
		// 1 A query + har shabd get_ip = A + AAAA.
		// <=9 shabd => nominal <=19. Extra enum modes
		// (-a/-s/-b/-y/-k/-w/-z std/axfr/srv/zonewalk
		// widening, -n custom NS, -r range, --tcp)
		// refuse -- woh count is bound me nahi hai.
		typ, ok := argvFlagValue(argv, "-t")
		if !ok || typ != "brt" {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "-t" || strings.HasPrefix(a, "-t=") || a == "-D" || strings.HasPrefix(a, "-D=") {
				n++
			}
		}
		if n != 2 {
			return false
		}
		dict, dok := argvFlagValue(argv, "-D")
		if !dok || dict != "/dev/stdin" {
			return false
		}
		domain, ok := argvFlagValue(argv, "-d")
		if !ok || strings.Contains(domain, ",") ||
			!hostnameRe.MatchString(strings.ToLower(domain)) {
			return false
		}
		if !lease4ExplicitOne(argv, "--threads") {
			return false
		}
		if !argvHasFlagBeforeTerminator(argv, "--iw") { // NEXT16B
			return false
		}
		if argvHasFlag(argv, "-n", "--name_server", "-r", "--range",
			"-a", "-s", "-b", "-y", "-k", "-w", "-z", "--tcp",
			"--db", "-x", "--xml", "-c", "--csv") {
			return false
		}
		if argvBundledShortHas(argv, "asbykwz") { // NEXT16B: bundled -as widening
			return false
		}
		// NEXT17: dnsrecon argparse hai, --ran =
		// --range / --threa 50 pin-duplicate /
		// --tc / --name abbreviation refusal se
		// bachte the. Long allowlist: --threads
		// pin + --iw exact, baaki refuse.
		if argvLongNotAllowed(argv, "--threads", "--iw") {
			return false
		}
		// NEXT18: attached dictionary/domain
		// duplicate (-D/tmp/words bada wordlist,
		// -dother.example.com) stdin bound se
		// bach jata tha.
		if argvAttachedShortHas(argv, "dD") {
			return false
		}
		words, wok := lease7StdinWords(stdin)
		return wok && len(words) <= 9 && 1+2*len(words) <= lease7MaxNominal
	case "subjack":
		// Native-stdin dangling-CNAME check, threads 1.
		// -w/-d file/single shapes aur extra-check flags
		// refuse; -a (har URL HTTP) bhi refuse -- ye
		// bound CNAME-targeted shape ka hai.
		if argvHasFlag(argv, "-w", "-d", "-a", "-ar",
			"-axfr", "-mail", "-ns", "-srv", "-r") {
			return false
		}
		if !lease4ExplicitOne(argv, "-t") {
			return false
		}
		hosts, ok := lease7StdinHosts(stdin)
		// Nominal 4/host (chain+verify+identify DNS +
		// <=1 HTTP) => <=5 host.
		return ok && len(hosts)*4 <= lease7MaxNominal
	case "subover":
		// Bounded-stdin host list via exact /dev/stdin
		// token (executor temp-file substitution),
		// threads 1, bina -a. Dusri -l file refuse.
		if argvHasFlag(argv, "-a") {
			return false
		}
		v, ok := argvFlagValue(argv, "-l")
		if !ok || v != "/dev/stdin" {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "-l" || strings.HasPrefix(a, "-l=") {
				n++
			}
		}
		if n != 1 || !lease4ExplicitOne(argv, "-t") {
			return false
		}
		hosts, ok := lease7StdinHosts(stdin)
		// Zyada se zyada 3/host (CNAME + GET + cloudfront
		// dusra GET) => <=6 host.
		return ok && len(hosts)*3 <= lease7MaxNominal
	}
	return false
}
