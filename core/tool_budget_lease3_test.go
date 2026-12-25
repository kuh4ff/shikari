package core

import "testing"

// Lease next3 lane: 3 naye cover (subzy verify single,
// jsubfinder single-url, gowitness scan single) accept +
// widening refuse shapes. Stdin-single census fiction,
// concurrency, screenshot-delay, deprecated delay config
// -- rate nahi banaya, woh shapes named rehti hain.
func TestLeaseNext3Shapes(t *testing.T) {
	accept := map[string][]string{
		"subzy verify single":   {"subzy", "run", "--target", "lab.example.test", "--https", "--concurrency", "1", "--timeout", "10", "--output", "staged/out.json"},
		"jsubfinder single url": {"jsubfinder", "search", "-u", "https://lab.example.test", "-t", "1", "-o", "staged/out.json"},
		"gowitness single":      {"gowitness", "scan", "single", "--url", "https://lab.example.test", "--screenshot-path", "staged/out.json", "--threads", "1"},
	}
	for name, argv := range accept {
		hosts, rate, ok := BudgetFromArgv(argv, "")
		if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
			t.Errorf("%s: hosts=%v rate=%d ok=%v, want [lab.example.test] 1 true", name, hosts, rate, ok)
		}
	}
	refuse := map[string][]string{
		// subzy widening: file list, comma list, concurrency.
		"subzy list":        {"subzy", "run", "--targets", "staged/input.txt", "--https", "--concurrency", "2", "--timeout", "10", "--output", "staged/out.json"},
		"subzy comma":       {"subzy", "run", "--target", "a.example.test,b.example.test", "--concurrency", "1"},
		"subzy concurrency": {"subzy", "run", "--target", "lab.example.test", "--concurrency", "2"},
		"subzy two targets": {"subzy", "run", "--target", "a.example.test", "--target", "b.example.test", "--concurrency", "1"},
		// jsubfinder widening: file, crawl, greedy, secrets, threads.
		"jsubfinder list":    {"jsubfinder", "search", "-f", "staged/input.txt", "-t", "1", "-o", "staged/out.json"},
		"jsubfinder crawl":   {"jsubfinder", "search", "-u", "https://lab.example.test", "-c", "-t", "1"},
		"jsubfinder greedy":  {"jsubfinder", "search", "-u", "https://lab.example.test", "-g", "-t", "1"},
		"jsubfinder secrets": {"jsubfinder", "search", "-u", "https://lab.example.test", "-t", "1", "-s", "secrets.json"},
		"jsubfinder threads": {"jsubfinder", "search", "-u", "https://lab.example.test", "-t", "5"},
		"jsubfinder two url": {"jsubfinder", "search", "-u", "https://lab.example.test", "-u", "https://other.example.test", "-t", "1"},
		// gowitness widening: file, ports, threads, delay-as-rate.
		"gowitness file":    {"gowitness", "scan", "file", "-f", "staged/input.txt", "--screenshot-path", "staged/out.json", "--threads", "2"},
		"gowitness port":    {"gowitness", "scan", "single", "--url", "https://lab.example.test", "--port", "80", "--port", "443", "--threads", "1"},
		"gowitness threads": {"gowitness", "scan", "single", "--url", "https://lab.example.test", "--threads", "6"},
		"gowitness delay":   {"gowitness", "scan", "file", "-f", "staged/input.txt", "--delay", "3", "--threads", "1"},
		"gowitness cidr":    {"gowitness", "scan", "cidr", "--cidr", "192.0.2.0/24", "--threads", "1"},
		// Named groups dobara verify (next3 research):
		// stdin-single census fiction, sequential bade
		// counts, third-party host underivable.
		"gxss stdin single":     {"gxss", "-p", "Gxss", "-c", "1", "-o", "staged/out.json"},
		"kxss stdin single":     {"kxss"},
		"airixss stdin single":  {"airixss", "-payload", "confirm(1)", "-c", "1", "-s"},
		"jsleak stdin single":   {"jsleak", "-pattern", "staged/words.txt", "-json", "staged/out.json", "-timeout", "10"},
		"hakip2host stdin":      {"hakip2host", "-t", "1"},
		"hakrawler stdin d1":    {"hakrawler", "-u", "-t", "1", "-d", "1", "-timeout", "30"},
		"nosqli 183 per param":  {"nosqli", "scan", "-t", "https://lab.example.test/api/items?id=1"},
		"cewl depth0 no spider": {"cewl", "-d", "0", "-m", "5", "--lowercase", "-w", "staged/out.json", "https://lab.example.test"},
		"crlfuzz list post":     {"crlfuzz", "-l", "staged/input.txt", "-o", "staged/out.json", "-c", "2", "-X", "POST"},
		"s3scanner bucket file": {"s3scanner", "-bucket-file", "staged/input.txt", "-json", "-threads", "2"},
		"joomscan component":    {"joomscan", "-u", "https://lab.example.test", "--enumerate-components"},
		"dnsrecon std axfr":     {"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "std,axfr"},
		"sslyze certinfo set":   {"sslyze", "--quiet", "--slow_connection", "--certinfo", "--sslv3", "--tlsv1_2", "--heartbleed", "lab.example.test:443"},
		"smuggler desync":       {"smuggler", "-u", "https://lab.example.test/api/items?id=1", "-x", "--no-color"},
		"zaproxy delay config":  {"zaproxy", "-cmd", "-config", "scanner.threadPerHost=1", "-quickurl", "https://lab.example.test", "-quickout", "staged/out.json"},
		"subover list":          {"SubOver", "-l", "staged/input.txt", "-https", "-t", "2", "-timeout", "10"},
	}
	for name, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, "lab.example.test\n"); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered: %v", name, argv)
		}
	}
}
