package core

// ALLRUN Lane L (25 Dec 2026): lease-uncovered ka woh hissa jo
// argv shape se hi bounded hai -- passive/local query tools
// (target host ko 0 request; sirf third-party dataset/API ya
// local computation) aur few-shot single-target probes (bounded
// request count, sequential). Dono ke liye rate=1 reserve hota
// hai: ye target-load lease accounting hai, third-party qps ka
// claim kabhi nahi. Reservation conservative hai (asal target
// load 0 ya kuchh requests), isliye lease jhootha nahi banta.
//
// Fail-closed shape checks: active-mode flags (amass -active/
// -brute, findomain -r/-w/--http-status, theharvester non-crtsh
// source, wafme0w target-file, webanalyze crawl>0) derivation
// refuse karte hain -- flow named lease-uncovered rehta hai.
// Concurrency-only list scanners (SubOver/airixss/gxss/...)
// yahan NAHI hain: fast server par unka rps unbounded hai,
// par reserve karna jhootha hota. DNS-bulk (shuffledns/
// dnsrecon/s3enum/hakip2host/hakrevdns/cdncheck/sdlookup) bhi
// nahi: koi rate/delay flag proven nahi.

import "strings"

// laneLHostScan adds target hosts from per-tool flag shapes the
// generic scan cannot safely read (-t/-u/-s mean different
// things per tool; only the proven meanings below count).
// Positional hostname counts only for tools whose positional
// argument is proven to be the target domain/host:port.
func laneLHostScan(tool string, argv []string, addHost func(string), addURL func(string)) {
	hostFlags := map[string][]string{
		"findomain":         {"-t"},
		"graphql-cop":       {"-t"},
		"nosqli":            {"-t"},
		"wafme0w":           {"-t"},
		"secretz":           {"-t"}, // org; host only if it is a hostname (addHost regex)
		"gospider":          {"-s"},
		"joomscan":          {"-u"},
		"corsy":             {"-u"},
		"smuggler":          {"-u"},
		"xsstrike":          {"-u"},
		"favirecon":         {"-u"},
		"x8":                {"-u"},
		"zaproxy":           {"-quickurl"},
		"sourcemapper":      {"-jsurl"},
		"interactsh-client": {"-s"},
		// Lease next-tranche: cdncheck -i single host/IP
		// (file path hostname regex se fail hota hai, list
		// shape host invent nahi karti).
		"cdncheck": {"-i", "-input", "--input"},
		// Next9: shuffledns -d domain hi lease host hai
		// (brute stdin shabd label hain, host nahi).
		"shuffledns": {"-d", "-domain"},
		// Next10: dnsrecon brt stdin shabd label hain,
		// lease host -d domain hai.
		"dnsrecon": {"-d", "--domain"},
	}
	for i, a := range argv {
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		for _, hf := range hostFlags[tool] {
			if name != hf {
				continue
			}
			v := val
			if !hasVal && i+1 < len(argv) {
				v = argv[i+1]
			}
			if strings.Contains(v, "://") {
				addURL(v)
			} else {
				addHost(strings.Split(v, ":")[0])
			}
		}
	}
	switch tool {
	case "assetfinder", "lbd", "urlcrazy", "sslyze":
		// positional target domain (sslyze host:port)
		for _, a := range argv[1:] {
			if !strings.HasPrefix(a, "-") {
				addHost(strings.Split(a, ":")[0])
			}
		}
	case "censys", "shodan":
		// search query token: host only when the query itself
		// is a hostname; keyword query stays host-underivable
		// (named lease-uncovered, never an invented host).
		for _, a := range argv[1:] {
			if !strings.HasPrefix(a, "-") && a != "search" {
				addHost(strings.Split(a, ":")[0])
			}
		}
	}
}

func argvHasFlag(argv []string, names ...string) bool {
	for _, a := range argv {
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

func argvFlagValue(argv []string, name string) (string, bool) {
	for i, a := range argv {
		if a == "--" {
			// NEXT16B: terminator ke baad flag positional
			// hai, pin/type value nahi (parser-sach).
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
			return val, true
		}
		if i+1 < len(argv) {
			return argv[i+1], true
		}
		return "", true
	}
	return "", false
}

func stdinHasHostLine(stdin string) bool {
	for _, line := range strings.Split(stdin, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "://") {
			return true
		}
		if hostnameRe.MatchString(strings.ToLower(strings.Split(line, ":")[0])) {
			return true
		}
	}
	return false
}

// passiveLeaseRate: rate=1 for argv shapes that send zero
// requests to the target host (third-party dataset/API query
// or local computation only). Shape-checked per tool; any
// active-mode flag refuses.
func passiveLeaseRate(tool string, argv []string, stdin string) bool {
	switch tool {
	case "assetfinder":
		// --subs-only <domain>: passive sources only
		// NEXT17: refused naam ka abbreviation
		// (--reso) bhi refuse, parser-config par
		// bharosa nahi.
		if argvAbbrevOfKnown(argv, "--resolve") {
			return false
		}
		return !argvHasFlag(argv, "-r", "--resolve")
	case "chaos", "asnmap", "github-subdomains", "gitlab-subdomains", "sigsubs":
		// -d <domain> dataset/code-search query, no target fetch
		_, ok := argvFlagValue(argv, "-d")
		return ok
	case "subex":
		// -d <domain> search-engine scrape (third-party engines)
		_, ok := argvFlagValue(argv, "-d")
		return ok
	case "amass":
		// enum -d <domain> is passive by default (v5 guide);
		// active/brute/alts shapes refuse. Note: flow titles
		// f3-active/f4-brute still build this passive argv --
		// derivation follows argv, not the title.
		if len(argv) < 2 || argv[1] != "enum" {
			return false
		}
		if argvHasFlag(argv, "-active", "--active", "-brute", "--brute", "-alts", "--alts", "-aw", "-w") {
			return false
		}
		// NEXT17: --act jaisa abbreviation bhi
		// refuse (fail-closed, parser-config
		// bharosa nahi).
		if argvAbbrevOfKnown(argv, "--active", "--brute", "--alts",
			"-active", "-brute", "-alts") {
			return false
		}
		_, ok := argvFlagValue(argv, "-d")
		return ok
	case "findomain":
		// -t <domain> passive sources; resolve/ip/wordlist/
		// http-status/pscan/screenshots are active, refuse.
		if argvHasFlag(argv, "-r", "--resolve", "-i", "--ip", "-w", "--wordlist",
			"--http-status", "--pscan", "--screenshots", "--rate-limit") {
			return false
		}
		// NEXT17: clap infer_long_args config par
		// bharosa nahi -- refused naam ka
		// abbreviation (--reso/--rate-lim) refuse.
		if argvAbbrevOfKnown(argv, "--resolve", "--ip",
			"--wordlist", "--http-status", "--pscan",
			"--screenshots", "--rate-limit") {
			return false
		}
		_, ok := argvFlagValue(argv, "-t")
		return ok
	case "theharvester":
		// crtsh-only source = cert-transparency query; any
		// other source set may fetch/search wider, refuse.
		// NEXT16B: duplicate -b (crtsh phir google) tool
		// parser aakhri leta hai -- ek hi occurrence.
		// NEXT17: theHarvester argparse hai, --sou
		// google abbreviation (aur exact-long source
		// duplicate) -b pin se bach jaata tha. Long
		// allowlist khaali: proven shape -d/-b short
		// hi hai, har --long refuse.
		if argvLongNotAllowed(argv) {
			return false
		}
		// NEXT18: attached source/domain duplicate
		// (-bgoogle, -dother.example.com) argparse
		// asal flag padhta hai, pin count use
		// dekhta hi nahi tha.
		if argvAttachedShortHas(argv, "bd") {
			return false
		}
		vals := argvFlagValues(argv, "-b")
		return len(vals) == 1 && strings.TrimSpace(vals[0]) == "crtsh"
	case "gau", "waybackurls":
		// archive dataset query for the stdin target domain;
		// no target fetch. gau threads must stay 1/absent.
		// NEXT16B: har --threads occurrence <=1 (duplicate
		// 1 phir 50 pehle pass ho jata tha).
		if !succFlagIntAtMost(argv, 1, "--threads", "-threads") {
			return false
		}
		return stdinHasHostLine(stdin)
	case "alterx":
		// local permutation generation from stdin seed names;
		// does not resolve DNS (upstream README).
		return stdinHasHostLine(stdin)
	case "cdnstrip":
		// local CDN/WAF range match over stdin IPs (embedded
		// cdncheck library data, no per-IP network query).
		return stdinHasHostLine(stdin)
	case "censys", "shodan":
		// dataset search; host derivation (laneLHostScan)
		// still requires a hostname-shaped query token, so a
		// keyword query stays lease-uncovered by host, named.
		return len(argv) > 1 && argv[1] == "search"
	}
	return false
}

// fewShotLeaseRate: rate=1 for single-target sequential probes
// with a bounded request count by construction (VM --help /
// upstream shape proof, 25 Dec 2026). List/file modes refuse.
func fewShotLeaseRate(tool string, argv []string) bool {
	switch tool {
	case "wafme0w":
		// one -t URL; --fast=3 / --deep=8 / --baseline=1
		// requests (VM help). Target-file mode refuses.
		if argvHasFlag(argv, "--target-file", "-f", "--file") {
			return false
		}
		// NEXT17: --target-f abbreviation refusal
		// se bachta tha. Long allowlist: --target
		// aur bounded mode --fast/--deep/--baseline
		// exact (count upar named), baaki refuse.
		if argvLongNotAllowed(argv, "--target",
			"--fast", "--deep", "--baseline") {
			return false
		}
		n := 0
		for _, a := range argv {
			// NEXT18: attached -t<url> bhi target
			// gin-ta hai; dusra attached target
			// pehle pin ke peeche chhup jata tha.
			if a == "-t" || strings.HasPrefix(a, "-t=") ||
				strings.HasPrefix(a, "--target=") ||
				(len(a) > 2 && strings.HasPrefix(a, "-t") &&
					a[1] == 't') {
				n++
			}
		}
		return n == 1
	case "sourcemapper":
		// one -jsurl fetch (+ its .map): 2 requests sequential
		n := 0
		for _, a := range argv {
			if a == "-jsurl" || strings.HasPrefix(a, "-jsurl=") {
				n++
			}
		}
		return n == 1
	case "webanalyze":
		// -host single URL, -worker 1, -crawl 0: one page
		// fetch + local tech matching, no crawl fan-out.
		// NEXT16B: -worker/-crawl ki har occurrence wahi
		// pin value (duplicate 1 phir 10 / 0 phir 3 pehle
		// pehli occurrence se pass ho jata tha).
		ws := argvFlagValues(argv, "-worker")
		cs := argvFlagValues(argv, "-crawl")
		_, hok := argvFlagValue(argv, "-host")
		if !hok || len(ws) == 0 || len(cs) == 0 {
			return false
		}
		for _, w := range ws {
			if strings.TrimSpace(w) != "1" {
				return false
			}
		}
		for _, c := range cs {
			if strings.TrimSpace(c) != "0" {
				return false
			}
		}
		return true
	}
	return false
}
