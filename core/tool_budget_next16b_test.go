package core

import "testing"

// NEXT16B: duplicate pin/type flag, `--` ke baad ka flag,
// bundled widening aur wrapper-option ke peeche chhupa
// no-rate tool -- sab fake lease dete the (probe 29/31
// derive). Ab refuse ya conservative reservation.
// Positive controls waisi hi derive hoti hain.
func TestNext16bDuplicateAndParserTrapsRefuse(t *testing.T) {
	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"hakrawler dup -t", []string{"hakrawler", "-d", "1", "-t", "1", "-t", "50"}, "https://example.com/\n"},
		{"hakrawler dup -d", []string{"hakrawler", "-d", "1", "-d", "5", "-t", "1"}, "https://example.com/\n"},
		{"gxss dup -c", []string{"gxss", "-c", "1", "-c", "50"}, "https://example.com/?a=1\n"},
		{"gowitness dup threads", []string{"gowitness", "scan", "single", "--url", "https://example.com/", "--threads", "1", "--threads", "20"}, ""},
		{"gowitness -threads", []string{"gowitness", "scan", "single", "--url", "https://example.com/", "-threads", "20"}, ""},
		{"subzy dup concurrency", []string{"subzy", "run", "--target", "example.com", "--concurrency", "1", "--concurrency", "50"}, ""},
		{"jsubfinder dup -t", []string{"jsubfinder", "search", "-u", "https://example.com/", "-t", "1", "-t", "50"}, ""},
		{"webanalyze dup worker", []string{"webanalyze", "-host", "https://example.com/", "-worker", "1", "-worker", "10", "-crawl", "0"}, ""},
		{"webanalyze dup crawl", []string{"webanalyze", "-host", "https://example.com/", "-worker", "1", "-crawl", "0", "-crawl", "3"}, ""},
		{"shuffledns dup -t", []string{"shuffledns", "-mode", "resolve", "-d", "example.com", "-t", "1", "-t", "100", "-wt", "1", "-retries", "1"}, "www.example.com\n"},
		{"shuffledns dup mode", []string{"shuffledns", "-mode", "resolve", "-mode", "bruteforce", "-d", "example.com", "-t", "1", "-wt", "1", "-retries", "1"}, "www.example.com\n"},
		{"dnsrecon dup type", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "-t", "axfr"}, ""},
		{"dnsrecon dup threads", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--threads", "50", "--iw"}, "www\n"},
		{"theharvester dup -b", []string{"theharvester", "-d", "example.com", "-b", "crtsh", "-b", "google"}, ""},
		{"getjs dup method", []string{"getJS", "--url", "https://example.com/", "--method", "GET", "--method", "POST"}, ""},
		{"gau dup threads", []string{"gau", "--threads", "1", "--threads", "50"}, "example.com\n"},
		{"nuclei rl after --", []string{"nuclei", "-u", "https://example.com/", "--", "-rl", "1"}, ""},
		{"sslyze reneg after --", []string{"sslyze", "--slow_connection", "--", "--reneg", "example.com:443"}, ""},
		{"urlcrazy -r after --", []string{"urlcrazy", "--", "-r", "example.com"}, ""},
		{"wafw00f -av bundle", []string{"wafw00f", "-av", "https://example.com/"}, ""},
		{"jsubfinder -cg bundle", []string{"jsubfinder", "search", "-u", "https://example.com/", "-t", "1", "-cg"}, ""},
		{"dnsrecon -as bundle", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw", "-as"}, "www\n"},
		{"python3 -u jwt_tool", []string{"python3", "-u", "jwt_tool.py", "--delay", "1000", "https://example.com/"}, ""},
		{"python3 -B jwt_tool", []string{"python3", "-B", "jwt_tool.py", "--delay", "1000", "https://example.com/"}, ""},
		{"env -i jwt_tool", []string{"env", "-i", "jwt_tool", "--delay", "1000", "https://example.com/"}, ""},
		{"wsl -e cewl", []string{"wsl", "-e", "cewl", "--delay", "1000", "https://example.com/"}, ""},
		{"sudo -n cewl", []string{"sudo", "-n", "cewl", "--delay", "1000", "https://example.com/"}, ""},
		{"timeout -k cewl", []string{"timeout", "-k", "5", "60", "cewl", "--delay", "1000", "https://example.com/"}, ""},
		{"nice cewl", []string{"nice", "-n", "10", "cewl", "--delay", "1000", "https://example.com/"}, ""},
		{"bash -c exec jwt_tool", []string{"bash", "-c", "exec jwt_tool --delay 1000", "https://example.com/"}, ""},
		{"bash -lc jwt_tool", []string{"bash", "-lc", "jwt_tool --delay 1000", "https://example.com/"}, ""},
	}
	for _, c := range refuse {
		if hosts, rate, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Errorf("%s: fake lease derive hua hosts=%v rate=%d, refuse chahiye tha", c.name, hosts, rate)
		}
	}
}

func TestNext16bDuplicateRatePacingConservative(t *testing.T) {
	// Duplicate rate/pacing/threads: reservation sabse
	// tez occurrence jitna (clamp 5), rate=1 jhooth nahi.
	cases := []struct {
		name string
		argv []string
	}{
		{"nuclei dup rl", []string{"nuclei", "-u", "https://example.com/", "-rl", "100", "-rl", "1"}},
		{"sslscan dup sleep", []string{"sslscan", "--sleep=1000", "--sleep=10", "example.com"}},
		{"whatweb dup threads", []string{"whatweb", "--wait", "1", "--threads", "50", "--threads", "1", "https://example.com/"}},
	}
	for _, c := range cases {
		_, rate, ok := BudgetFromArgv(c.argv, "")
		if !ok || rate != 5 {
			t.Errorf("%s: ok=%v rate=%d, conservative rate=5 chahiye tha", c.name, ok, rate)
		}
	}
	// Rewrite `--` ke baad ke positional token ko nahi chhuta.
	out := RewriteArgvRate([]string{"nuclei", "-rl", "5", "--", "-rl", "1"}, 2)
	if out[2] != "2" || out[5] != "1" {
		t.Errorf("rewrite terminator: %v", out)
	}
}

func TestNext16bPositiveControlsDerive(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"hakrawler clean", []string{"hakrawler", "-d", "1", "-t", "1"}, "https://example.com/\n"},
		{"nuclei rl1", []string{"nuclei", "-u", "https://example.com/", "-rl", "1"}, ""},
		{"nuclei template testssl", []string{"nuclei", "-t", "testssl", "-u", "https://example.com/", "-rl", "1"}, ""},
		{"sslyze reneg", []string{"sslyze", "--reneg", "--slow_connection", "example.com:443"}, ""},
		{"urlcrazy -r", []string{"urlcrazy", "-r", "example.com"}, ""},
		{"wafw00f clean", []string{"wafw00f", "https://example.com/"}, ""},
		{"wafw00f -v", []string{"wafw00f", "-v", "https://example.com/"}, ""},
		{"dnsrecon crt", []string{"dnsrecon", "-d", "example.com", "-t", "crt"}, ""},
		{"dnsrecon brt", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw"}, "www\n"},
		{"gowitness threads1", []string{"gowitness", "scan", "single", "--url", "https://example.com/", "--threads", "1"}, ""},
		{"webanalyze clean", []string{"webanalyze", "-host", "https://example.com/", "-worker", "1", "-crawl", "0"}, ""},
		{"wsl nuclei", []string{"wsl", "nuclei", "-u", "https://example.com/", "-rl", "1"}, ""},
		{"python3 nuclei.py", []string{"python3", "nuclei.py", "-u", "https://example.com/", "-rl", "1"}, ""},
		// Duplicate domain: dono host reserve hote hain,
		// accounting sach hai (over-reserve).
		{"amass dup -d both hosts", []string{"amass", "enum", "-d", "example.com", "-d", "other.example.org"}, ""},
	}
	for _, c := range cases {
		if _, _, ok := BudgetFromArgv(c.argv, c.stdin); !ok {
			t.Errorf("%s: positive control derive nahi hua", c.name)
		}
	}
}
