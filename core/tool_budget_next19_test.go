package core

import "testing"

// NEXT19: value-parser + argv-boundary trap parivar.
// Probe me 399 shape me 264 derive (233 rate=1) aur
// round-2 me 69 me 52 derive karte the; fix ke baad
// bache derive honest hain (valid max/clamp, scientific
// pacing float, `--` positional, zaproxy -config
// exempt, benign env) ya named baki (-c/--set/-D
// generic, cewl.rb.bak, --job). Neeche refuse shape
// fake-derive the, positive control honest derive hai.
func TestNext19ValueBoundaryTrapsRefuse(t *testing.T) {
	u := "https://example.com/"
	refuse := []struct {
		name string
		argv []string
	}{
		// invalid rate duplicate (equals + separated)
		{"nuclei rl dup 0", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "0"}},
		{"nuclei rl dup =0", []string{"nuclei", "-u", u, "-rl", "1", "-rl=0"}},
		{"nuclei rl dup -5", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "-5"}},
		{"nuclei rl dup NaN", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "NaN"}},
		{"nuclei rl dup Inf", []string{"nuclei", "-u", u, "-rl", "1", "-rl=Inf"}},
		{"nuclei rl dup 1e2", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "1e2"}},
		{"nuclei rl dup 100.0", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "100.0"}},
		{"nuclei rl dup 0x64", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "0x64"}},
		{"nuclei rl dup 1_00", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "1_00"}},
		{"nuclei rl dup comma", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "1,000"}},
		{"nuclei rl dup range", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "100-200"}},
		{"nuclei rl dup 100ms", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "100ms"}},
		{"nuclei rl dup overflow", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "99999999999999999999999"}},
		{"nuclei rl dup empty", []string{"nuclei", "-u", u, "-rl", "1", "-rl", ""}},
		{"nuclei rl dup equals-empty", []string{"nuclei", "-u", u, "-rl", "1", "-rl="}},
		{"nuclei rl dup quoted", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "'100'"}},
		{"nuclei rl dup missing", []string{"nuclei", "-u", u, "-rl", "1", "-rl"}},
		{"nuclei rl dup next-flag", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "-silent"}},
		{"nuclei rl single 0", []string{"nuclei", "-u", u, "-rl", "0"}},
		{"curl rl0 single-shot mask", []string{"curl", "-rl", "0", u}},
		{"curl sleep0 single-shot mask", []string{"curl", "--sleep", "0", u}},
		// pacing NaN/Inf/unit
		{"sometool sleep NaN", []string{"sometool", "--sleep", "NaN", u}},
		{"sometool sleep Inf dup", []string{"sometool", "--sleep", "1000", "--sleep", "Inf", u}},
		{"sqlmap delay NaN", []string{"sqlmap", "-u", u, "--delay=NaN", "--threads=1"}},
		{"sqlmap delay 1e308 overflow", []string{"sqlmap", "-u", u, "--delay=1e308", "--threads=1"}},
		{"sqlmap delay 10ms seconds-unit", []string{"sqlmap", "-u", u, "--delay=10ms", "--threads=1"}},
		{"xsstrike d 10ms seconds-unit", []string{"xsstrike", "-u", u, "-d", "10ms", "-t", "1"}},
		{"whatweb wait NaN", []string{"whatweb", "--wait", "NaN", u}},
		{"whatweb wait 10ms", []string{"whatweb", "--wait", "10ms", u}},
		{"sometool sleep hex-float", []string{"sometool", "--sleep", "0x1p10", u}},
		{"sometool sleep underscore", []string{"sometool", "--sleep", "1_000", u}},
		{"sometool sleep comma dup", []string{"sometool", "--sleep", "1000", "--sleep", "1,000", u}},
		{"sometool sleep missing", []string{"sometool", u, "--sleep"}},
		{"kr delay NaNms", []string{"kr", "--delay", "NaNms", u}},
		{"kr delay 1h duration", []string{"kr", "--delay", "1h", u}},
		{"xsstrike attached -dNaN", []string{"xsstrike", "-u", u, "-dNaN", "-t", "1"}},
		{"xsstrike attached -d0", []string{"xsstrike", "-u", u, "-d0", "-t", "1"}},
		// invalid parallelism
		{"sometool threads 0 dup", []string{"sometool", "--sleep", "1000", "--threads", "1", "--threads", "0", u}},
		{"sometool threads NaN", []string{"sometool", "--sleep", "1000", "--threads", "NaN", u}},
		{"sometool threads 1e2", []string{"sometool", "--sleep", "1000", "--threads", "1e2", u}},
		{"sometool threads 0x32", []string{"sometool", "--sleep", "1000", "--threads", "0x32", u}},
		{"sometool threads 1_00", []string{"sometool", "--sleep", "1000", "--threads", "1_00", u}},
		{"sometool threads overflow", []string{"sometool", "--sleep", "1000", "--threads", "99999999999999999999999", u}},
		{"sometool threads equals-empty", []string{"sometool", "--sleep", "1000", "--threads=", u}},
		{"sometool threads missing", []string{"sometool", "--sleep", "1000", "--threads"}},
		{"sometool threads next-flag", []string{"sometool", "--sleep", "1000", "--threads", "--verbose", u}},
		{"gobuster t 0 dup", []string{"gobuster", "dir", "-u", u, "--delay", "1000ms", "-t", "1", "-t", "0"}},
		{"gobuster t NaN", []string{"gobuster", "dir", "-u", u, "--delay", "1000ms", "-t", "NaN"}},
		{"gobuster attached -t0", []string{"gobuster", "dir", "-u", u, "--delay", "1000ms", "-t0"}},
		{"gobuster attached -t-5", []string{"gobuster", "dir", "-u", u, "--delay", "1000ms", "-t-5"}},
		{"gobuster attached -t1e2", []string{"gobuster", "dir", "-u", u, "--delay", "1000ms", "-t1e2"}},
		{"whatweb wait1 threads0", []string{"whatweb", "--wait", "1", "--threads", "0", u}},
		// synonym pacing/parallelism pin ke saath
		{"sometool interval dup", []string{"sometool", "--sleep", "1000", "--interval", "0", u}},
		{"nuclei rps dup", []string{"nuclei", "-u", u, "-rl", "1", "--rps", "100"}},
		{"sometool requests-per-second", []string{"sometool", "--sleep", "1000", "--requests-per-second", "100", u}},
		{"sometool min-delay", []string{"sometool", "--sleep", "1000", "--min-delay", "0", u}},
		{"sometool concurrent-requests", []string{"sometool", "--sleep", "1000", "--concurrent-requests", "50", u}},
		{"sometool parallel", []string{"sometool", "--sleep", "1000", "--parallel", "50", u}},
		{"sometool INTERVAL case", []string{"sometool", "--sleep", "1000", "--INTERVAL", "0", u}},
		{"sometool -interval single-dash", []string{"sometool", "--sleep", "1000", "-interval", "0", u}},
		{"sometool interva abbrev", []string{"sometool", "--sleep", "1000", "--interva", "0", u}},
		{"sometool cool-down flat", []string{"sometool", "--sleep", "1000", "--cool-down", "0", u}},
		{"sometool wait_time underscore", []string{"sometool", "--sleep", "1000", "--wait_time", "0", u}},
		{"testssl interval fewshot", []string{"testssl", "-h", "--interval", "0", u}},
		// config / argfile / env-naam
		{"nuclei -config dup", []string{"nuclei", "-u", u, "-rl", "1", "-config", "/tmp/x.yaml"}},
		{"nuclei --config-file dup", []string{"nuclei", "-u", u, "-rl", "1", "--config-file", "/tmp/x.yaml"}},
		{"sometool --cfg pacing", []string{"sometool", "--sleep", "1000", "--cfg", "/tmp/x", u}},
		{"nuclei --options-file", []string{"nuclei", "-u", u, "-rl", "1", "--options-file", "/tmp/x"}},
		{"nuclei @argfile", []string{"nuclei", "-u", u, "-rl", "1", "@/tmp/args.txt"}},
		{"nuclei --CONFIG case", []string{"nuclei", "-u", u, "-rl", "1", "--CONFIG", "/tmp/x"}},
		{"envassign RATE_LIMIT", []string{"RATE_LIMIT=100", "nuclei", "-u", u, "-rl", "1"}},
		{"env THREADS assign", []string{"env", "THREADS=50", "nuclei", "-u", u, "-rl", "1"}},
		// wrapper bypass no-rate tool
		{"exec -a cewl delay", []string{"exec", "-a", "x", "cewl", "--delay", "1000", u}},
		{"setsid -w cewl delay", []string{"setsid", "-w", "cewl", "--delay", "1000", u}},
		{"flock -n cewl delay", []string{"flock", "-n", "/tmp/lock", "cewl", "--delay", "1000", u}},
		{"systemd-run --scope cewl", []string{"systemd-run", "--scope", "cewl", "--delay", "1000", u}},
		{"script -c cewl", []string{"script", "-c", "cewl x", "/dev/null", "--delay", "1000", u}},
		{"powershell -c cewl", []string{"powershell", "-c", "cewl", "--delay", "1000", u}},
		{"py -3 jwt_tool.py", []string{"py", "-3", "jwt_tool.py", "--delay", "1000", u}},
		{"jwt_tool.py3 delay", []string{"jwt_tool.py3", "--delay", "1000", u}},
	}
	for _, c := range refuse {
		if hosts, rate, ok := BudgetFromArgv(c.argv, ""); ok {
			t.Errorf("%s: fake lease derive hua hosts=%v rate=%d, refuse chahiye tha", c.name, hosts, rate)
		}
	}
	// Rewrite trap argv ko nahi chhuta.
	out := RewriteArgvRate([]string{"nuclei", "-u", u, "-rl", "1", "-rl", "0"}, 1)
	if out[6] != "0" {
		t.Errorf("rewrite invalid-pin argv badal gaya: %v", out)
	}
	out = RewriteArgvRate([]string{"sometool", "--sleep", "NaN", u}, 1)
	if out[2] != "NaN" {
		t.Errorf("rewrite NaN pacing argv badal gaya: %v", out)
	}
}

func TestNext19PositiveControlsDerive(t *testing.T) {
	u := "https://example.com/"
	cases := []struct {
		name  string
		argv  []string
		stdin string
		rate  int
	}{
		{"nuclei rl 1", []string{"nuclei", "-u", u, "-rl", "1"}, "", 1},
		{"nuclei rl dup valid max", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "100"}, "", 5},
		{"nuclei rl 100/s", []string{"nuclei", "-u", u, "-rl", "1", "-rl", "100/s"}, "", 5},
		{"nuclei rl 6000/m", []string{"nuclei", "-u", u, "-rl", "6000/m"}, "", 5},
		{"schemathesis rate-limit 5/s", []string{"schemathesis", "--rate-limit", "5/s", u}, "", 5},
		{"sqlmap delay 0.2 threads 1", []string{"sqlmap", "-u", u, "--delay=0.2", "--threads=1"}, "", 5},
		{"gobuster delay 400ms t 2", []string{"gobuster", "dir", "-u", u, "--delay", "400ms", "-t", "2"}, "", 5},
		{"tlsx delay 1s", []string{"tlsx", "-delay", "1s", "-c", "1", u}, "", 1},
		{"kr delay 600ms", []string{"kr", "--delay", "600ms", u}, "", 2},
		{"sometool sleep scientific 1e3", []string{"sometool", "--sleep", "1e3", u}, "", 1},
		{"sometool sleep 1000ms", []string{"sometool", "--sleep", "1000ms", u}, "", 1},
		{"secretz t org c 3 delay 900", []string{"secretz", "-t", "lab.example.test", "-c", "3", "-delay", "900"}, "", 4},
		{"dnsrecon crt t crt", []string{"dnsrecon", "-d", "example.com", "-t", "crt"}, "", 1},
		{"wafme0w rate per-origin max-requests", []string{"wafme0w", "-t", u, "-c", "1", "--rate", "5", "--per-origin-rate", "5", "--max-requests", "5"}, "", 5},
		{"whatweb wait exact", []string{"whatweb", "--wait", "1", "--threads", "1", u}, "", 1},
		{"x8 par product saturate", []string{"x8", "-u", u, "-c", "1000000000", "-W", "1000000000", "-d", "200"}, "", 5},
		// `--` ke baad positional: invalid-value guard
		// nahi lagta, pin pehle wala sach hai.
		{"nuclei rl1 terminator rl0", []string{"nuclei", "-u", u, "-rl", "1", "--", "-rl", "0"}, "", 1},
		{"sometool sleep terminator threads", []string{"sometool", "--sleep", "1000", "--", "--threads", "50", u}, "", 1},
		// benign env prefix derive hota hai.
		{"envassign FOO nuclei", []string{"FOO=1", "nuclei", "-u", u, "-rl", "1"}, "", 1},
		{"envassign proxy nuclei", []string{"HTTPS_PROXY=http://127.0.0.1:8080", "nuclei", "-u", u, "-rl", "1"}, "", 1},
		// zaproxy -config proven shape exempt.
		{"zaproxy config pin", []string{"zaproxy", "-cmd",
			"-config", "scanner.threadPerHost=1",
			"-config", "network.ratelimit.rules.rule.description=shikari",
			"-config", "network.ratelimit.rules.rule.enabled=true",
			"-config", "network.ratelimit.rules.rule.matchString=example.com",
			"-config", "network.ratelimit.rules.rule.matchRegex=false",
			"-config", "network.ratelimit.rules.rule.requestsPerSecond=1",
			"-quickurl", u, "-quickout", "staged/out.json"}, "", 1},
		// no-rate tool invented flag few-shot lease nahi
		// rokta (NEXT15 precedent).
		{"testssl h invented rl0", []string{"testssl", "-h", "-rl", "0", u}, "", 1},
		{"dig resolver at-token", []string{"dig", "@8.8.8.8", "example.com"}, "", 1},
	}
	for _, c := range cases {
		_, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if !ok {
			t.Errorf("%s: positive control derive nahi hua", c.name)
		} else if c.rate != 0 && rate != c.rate {
			t.Errorf("%s: rate=%d, want %d", c.name, rate, c.rate)
		}
	}
}
