package core

import "testing"

// Lease next-tranche lane: 7 naye cover (getJS x2 argv shape,
// cdncheck x2, urlcrazy list, testssl header, subjack
// single) accept + widening refuse shapes. Concurrency,
// timeout, retry-interval aur screenshot-delay ko rate nahi
// banaya gaya -- woh shapes named rehti hain.
func TestLeaseNext2Shapes(t *testing.T) {
	accept := map[string][]string{
		"getjs single page": {"getJS", "--url", "https://lab.example.test", "--complete", "--output", "staged/out.json"},
		"cdncheck single":   {"cdncheck", "-i", "lab.example.test", "-silent", "-jsonl", "-duc", "-retry", "1"},
		"urlcrazy list":     {"urlcrazy", "-n", "-r", "-f", "json", "lab.example.test"},
		"testssl header":    {"testssl", "--jsonfile", "staged/out.json", "--quiet", "--warnings", "batch", "-h", "https://lab.example.test"},
		"subjack single":    {"subjack", "-d", "lab.example.test", "-ssl", "-t", "1", "-timeout", "10", "-o", "staged/out.json"},
	}
	for name, argv := range accept {
		hosts, rate, ok := BudgetFromArgv(argv, "")
		if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want [lab.example.test] 1 true", name, hosts, rate, ok)
		}
	}
	refuse := map[string][]string{
		// getJS widening: list input / resolve fetches JS files.
		"getjs input list": {"getJS", "--input", "staged/input.txt", "--complete", "--output", "staged/out.json"},
		"getjs resolve":    {"getJS", "--url", "https://lab.example.test", "--complete", "--resolve"},
		"getjs threads":    {"getJS", "--url", "https://lab.example.test", "-threads", "2"},
		"getjs two urls":   {"getJS", "--url", "https://lab.example.test", "--url", "https://other.example.test"},
		"getjs post":       {"getJS", "--url", "https://lab.example.test", "--method", "POST"},
		// cdncheck widening: file/comma list, custom resolver, -t.
		"cdncheck file":      {"cdncheck", "-i", "staged/input.txt", "-silent", "-jsonl", "-t", "2", "-duc", "-retry", "1"},
		"cdncheck comma":     {"cdncheck", "-i", "a.example.test,b.example.test", "-silent"},
		"cdncheck resolver":  {"cdncheck", "-i", "lab.example.test", "-r", "8.8.8.8"},
		"cdncheck threads":   {"cdncheck", "-i", "lab.example.test", "-t", "2"},
		"cdncheck two hosts": {"cdncheck", "-i", "a.example.test", "-i", "b.example.test"},
		// urlcrazy: resolving shape + popularity third-party query.
		"urlcrazy resolving":   {"urlcrazy", "-n", "-f", "json", "lab.example.test"},
		"urlcrazy popularity":  {"urlcrazy", "-n", "-r", "-p", "lab.example.test"},
		"urlcrazy two domains": {"urlcrazy", "-r", "a.example.test", "b.example.test"},
		// testssl: deep shape + header mixed with other checks.
		"testssl deep":         {"testssl", "--jsonfile", "staged/out.json", "--quiet", "--warnings", "batch", "https://lab.example.test"},
		"testssl header+vuln":  {"testssl", "-h", "-U", "https://lab.example.test"},
		"testssl header+file":  {"testssl", "-h", "--file", "staged/input.txt", "https://lab.example.test"},
		"testssl header+phone": {"testssl", "-h", "--phone-out", "https://lab.example.test"},
		"testssl starttls":     {"testssl", "-t", "smtp", "lab.example.test:25"},
		// subjack widening: list, every-URL, extra check sets.
		"subjack list":     {"subjack", "-w", "staged/input.txt", "-ssl", "-t", "2"},
		"subjack every":    {"subjack", "-d", "lab.example.test", "-a", "-t", "1"},
		"subjack srv":      {"subjack", "-d", "lab.example.test", "-srv", "-t", "1"},
		"subjack threads":  {"subjack", "-d", "lab.example.test", "-t", "2"},
		"subjack resolver": {"subjack", "-d", "lab.example.test", "-r", "resolvers.txt", "-t", "1"},
		// Named groups dobara verify: concurrency-only,
		// DNS/cloud bulk, sequential unbounded, third-party.
		"gxss concurrency": {"gxss", "-p", "Gxss", "-c", "5", "-o", "staged/out.json"},
		// Lease next4 flip: hakrawler -d 1 -t 1 bounded-
		// stdin shape ab cover hai (21-seed refuse
		// tool_budget_lease4_test.go me); depth 2 crawl
		// named hi hai.
		"hakrawler crawl d2":    {"hakrawler", "-u", "-t", "1", "-d", "2", "-timeout", "30"},
		"shuffledns brute":      {"shuffledns", "-d", "lab.example.test", "-w", "staged/words.txt", "-r", "staged/resolvers.txt", "-mode", "bruteforce", "-t", "20"},
		"dnsrecon zonewalk NEXT147 HF": {"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "zonewalk"},
		"joomscan":              {"joomscan", "-u", "https://lab.example.test"},
		"cewl depth2":           {"cewl", "-d", "2", "-m", "5", "--lowercase", "-w", "staged/out.json", "https://lab.example.test"},
		"sslyze slow":           {"sslyze", "--quiet", "--slow_connection", "--certinfo", "lab.example.test:443"},
		"shortscan isvuln":      {"shortscan", "--output", "json", "--norecurse", "--isvuln", "--concurrency", "2", "https://lab.example.test"},
		"lbd":                   {"lbd", "lab.example.test"},
		"nextr4y":               {"nextr4y", "scan", "-f", "json", "-o", "staged/out.json", "https://lab.example.test"},
		"zaproxy threadperhost": {"zaproxy", "-cmd", "-config", "scanner.threadPerHost=1", "-quickurl", "https://lab.example.test", "-quickout", "staged/out.json"},
		"clairvoyance conc1":    {"clairvoyance", "https://lab.example.test/api", "-o", "staged/out.json", "--concurrent-requests", "1"},
		"cloud-enum keyword":    {"cloud_enum", "-k", "lab", "-qs", "-t", "1"},
		"gowitness file":        {"gowitness", "scan", "file", "-f", "staged/input.txt", "--threads", "2"},
	}
	for name, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, "lab.example.test\n"); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered: %v", name, argv)
		}
	}
}
