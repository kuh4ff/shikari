package core

import "testing"

// NEXT18: Perl single-dash abbreviation + parser-variant
// parivar. Lab proof next18 file me hai; probe me 34+16
// shape rate=1 fake lease derive karte the. Ab variant
// trap / attached guard refuse, exact proven spelling aur
// honest-reading shape derive.
func TestNext18VariantTrapsRefuse(t *testing.T) {
	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		// Perl single-dash abbreviation duplicate
		{"perl -del dup", []string{"nikto-like", "-h", "https://example.com/", "--delay", "1000", "-del", "1"}, ""},
		{"whatweb -thr dup", []string{"whatweb", "--wait", "1", "-thr", "50", "https://example.com/"}, ""},
		{"sqlmap -thr= dup", []string{"sqlmap", "-u", "https://example.com/?a=1", "--delay=1", "-thr=50"}, ""},
		{"xsstrike -del dup", []string{"xsstrike", "-u", "https://example.com/", "-d", "1", "-t", "1", "-del", "0.01"}, ""},
		{"gau -thr dup", []string{"gau", "--threads", "1", "-thr", "50"}, "example.com\n"},
		{"nuclei -rate-lim dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "-rate-lim", "100"}, ""},
		{"nmap -max-rat dup", []string{"nmap", "--max-rate", "1", "-max-rat", "100", "example.com"}, ""},
		{"generic -sle dup", []string{"sometool", "--delay", "1000", "-sle", "1", "https://example.com/"}, ""},
		{"generic -wai dup", []string{"sometool", "--delay", "1000", "-wai", "0", "https://example.com/"}, ""},
		{"generic -wor dup", []string{"sometool", "--delay", "1000", "-wor", "50", "https://example.com/"}, ""},
		{"generic -concurr dup", []string{"sometool", "--delay", "1000", "-concurr", "50", "https://example.com/"}, ""},
		{"generic -de 2-letter", []string{"sometool", "--delay", "1000", "-de", "1", "https://example.com/"}, ""},
		{"generic -th 2-letter", []string{"sometool", "--delay", "1000", "-th", "50", "https://example.com/"}, ""},
		{"generic -max dup", []string{"sometool", "--delay", "1000", "-max", "50", "https://example.com/"}, ""},
		// exact-unread wait/pause variant
		{"generic -wait dup", []string{"sometool", "--delay", "1000", "-wait", "0", "https://example.com/"}, ""},
		{"generic --wait dup", []string{"sometool", "--delay", "1000", "--wait", "0", "https://example.com/"}, ""},
		{"nikto -pause dup", []string{"nikto", "-h", "https://example.com/", "-Pause", "1", "-pause", "0"}, ""},
		// case variant (Perl/Ruby)
		{"generic --DELAY dup", []string{"sometool", "--delay", "1000", "--DELAY", "1", "https://example.com/"}, ""},
		{"generic --Del dup", []string{"sometool", "--delay", "1000", "--Del", "1", "https://example.com/"}, ""},
		{"whatweb --THR dup", []string{"whatweb", "--wait", "1", "--THR", "50", "https://example.com/"}, ""},
		{"nuclei --RATE-LIMIT dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "--RATE-LIMIT", "100"}, ""},
		{"generic --Threads dup", []string{"sometool", "--delay", "1000", "--Threads", "50", "https://example.com/"}, ""},
		{"generic -DELAY dup", []string{"sometool", "--delay", "1000", "-DELAY", "1", "https://example.com/"}, ""},
		// underscore / separator-removed variant (Ruby)
		{"nuclei --rate_limit dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "--rate_limit", "100"}, ""},
		{"nmap --max_rate dup", []string{"nmap", "--max-rate", "1", "--max_rate", "100", "example.com"}, ""},
		{"generic --max_threads dup", []string{"sometool", "--delay", "1000", "--max_threads", "50", "https://example.com/"}, ""},
		{"generic --rate_lim dup", []string{"sometool", "--delay", "1000", "--rate_lim", "100", "https://example.com/"}, ""},
		{"nuclei --rateLimit dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "--rateLimit", "100"}, ""},
		{"nmap --maxrate dup", []string{"nmap", "--max-rate", "1", "--maxrate", "100", "example.com"}, ""},
		// attached-digit variant
		{"nuclei -rl50 dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "-rl50"}, ""},
		{"generic --delay1 dup", []string{"sometool", "--delay", "1000", "--delay1", "https://example.com/"}, ""},
		{"generic -threads50 dup", []string{"sometool", "--delay", "1000", "-threads50", "https://example.com/"}, ""},
		// ambiguous attached parallelism pacing par
		{"generic -t50 delay", []string{"sometool", "--delay", "1000", "-t50", "https://example.com/"}, ""},
		{"generic -c50 delay", []string{"sometool", "--delay", "1000", "-c50", "https://example.com/"}, ""},
		// covered-shape attached-short pin bypass
		{"theharvester -bgoogle", []string{"theharvester", "-d", "example.com", "-b", "crtsh", "-bgoogle"}, ""},
		{"theharvester -dother attached", []string{"theharvester", "-d", "example.com", "-b", "crtsh", "-dother.example.com"}, ""},
		{"wafme0w -turl2 attached", []string{"wafme0w", "-t", "https://example.com/", "-thttps://other.example.com/"}, ""},
		{"graphql-cop -f/tmp/x", []string{"graphql-cop", "-t", "https://example.com/graphql", "-f/tmp/x"}, ""},
		{"graphw00f -df bundle", []string{"graphw00f", "-d", "-t", "https://example.com/", "-df"}, ""},
		{"graphw00f -w/tmp attached", []string{"graphw00f", "-d", "-t", "https://example.com/", "-w/tmp/words"}, ""},
		{"urlcrazy -rp bundle", []string{"urlcrazy", "-r", "-rp", "example.com"}, ""},
		{"dnsrecon crt -dother attached", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "-dother.example.com"}, ""},
		{"dnsrecon brt -D/tmp/words", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw", "-D/tmp/words"}, "www\n"},
		{"testssl -h -ep bundle", []string{"testssl", "-h", "-ep", "https://example.com/"}, ""},
		{"wafw00f -i/tmp/urls attached", []string{"wafw00f", "-i/tmp/urls", "https://example.com/"}, ""},
		{"sslyze single-dash token", []string{"sslyze", "--reneg", "--slow_connection", "-o", "example.com:443"}, ""},
	}
	for _, c := range refuse {
		if hosts, rate, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Errorf("%s: fake lease derive hua hosts=%v rate=%d, refuse chahiye tha", c.name, hosts, rate)
		}
	}
	// Rewrite variant argv ko nahi chhuta.
	out := RewriteArgvRate([]string{"sqlmap", "--delay=1", "-thr=50"}, 1)
	if out[1] != "--delay=1" || out[2] != "-thr=50" {
		t.Errorf("rewrite variant argv badal gaya: %v", out)
	}
}

func TestNext18PositiveControlsDerive(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
		rate  int // 0 = sirf derive check
	}{
		{"sqlmap exact", []string{"sqlmap", "-u", "https://example.com/?a=1", "--delay=1", "--threads=1"}, "", 1},
		{"generic -delay exact", []string{"sometool", "-delay", "1000", "https://example.com/"}, "", 1},
		{"generic -threads exact", []string{"sometool", "--delay", "1000", "-threads", "1", "https://example.com/"}, "", 1},
		{"generic -sleep exact pacing", []string{"sometool", "-sleep", "1000", "https://example.com/"}, "", 1},
		{"generic -throttle exact pacing", []string{"sometool", "-throttle", "1000", "https://example.com/"}, "", 1},
		// duplicate exact pacing: sabse chhoti delay
		// gin-ti hai, rate clamp 5 -- under-reserve nahi.
		{"generic --sleep -sleep dup min", []string{"sometool", "--sleep", "1000", "-sleep", "10", "https://example.com/"}, "", 5},
		{"generic -worker 1 pacing", []string{"sometool", "--delay", "1000", "-worker", "1", "https://example.com/"}, "", 1},
		{"generic -worker 50 pacing par", []string{"sometool", "--delay", "1000", "-worker", "50", "https://example.com/"}, "", 5},
		{"generic -workers 50 pacing par", []string{"sometool", "--delay", "1000", "-workers", "50", "https://example.com/"}, "", 5},
		{"generic -max-threads 50 par", []string{"sometool", "--delay", "1000", "-max-threads", "50", "https://example.com/"}, "", 5},
		{"webanalyze -worker 1", []string{"webanalyze", "-host", "https://example.com/", "-worker", "1", "-crawl", "0"}, "", 1},
		{"x8 exact --max", []string{"x8", "-u", "https://example.com/?a=1", "-c", "1", "-W", "1", "-d", "200", "--max", "64"}, "", 5},
		{"gobuster -t 1 delay", []string{"gobuster", "dir", "-u", "https://example.com/", "--delay", "1000ms", "-t", "1"}, "", 1},
		// attached parallelism proven tool par count:
		// rate sach me badhta hai, fake rate=1 nahi.
		{"gobuster -t50 delay par", []string{"gobuster", "dir", "-u", "https://example.com/", "--delay", "1000ms", "-t50"}, "", 5},
		{"xsstrike -t50 -d 1 par", []string{"xsstrike", "-u", "https://example.com/", "-d", "1", "-t50"}, "", 5},
		{"whatweb -t50 wait par", []string{"whatweb", "--wait", "1", "-t50", "https://example.com/"}, "", 5},
		// attached pacing duplicate: sabse chhoti delay.
		{"xsstrike -d0.01 dup min", []string{"xsstrike", "-u", "https://example.com/", "-d", "1", "-t", "1", "-d0.01"}, "", 5},
		{"nuclei -rl 1", []string{"nuclei", "-u", "https://example.com/", "-rl", "1"}, "", 1},
		// --ratelimit exact ab max hisaab me hai.
		{"nuclei --ratelimit dup max", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "--ratelimit", "100"}, "", 5},
		{"nikto -Pause exact", []string{"nikto", "-h", "https://example.com/", "-Pause", "1"}, "", 1},
		{"whatweb --wait exact", []string{"whatweb", "--wait", "1", "--threads", "1", "https://example.com/"}, "", 1},
		{"generic short -d -r", []string{"sometool", "--delay", "1000", "-d", "example.com", "-r", "x", "https://example.com/"}, "", 1},
		{"generic -timeout -target -wordlist", []string{"sometool", "--delay", "1000", "-timeout", "5", "-target", "example.com", "-wordlist", "/tmp/w", "https://example.com/"}, "", 1},
		{"generic -max-time", []string{"sometool", "--delay", "1000", "-max-time", "30", "https://example.com/"}, "", 1},
		{"sslyze reneg", []string{"sslyze", "--reneg", "--slow_connection", "example.com:443"}, "", 1},
		{"theharvester crtsh", []string{"theharvester", "-d", "example.com", "-b", "crtsh"}, "", 1},
		{"urlcrazy -r", []string{"urlcrazy", "-r", "example.com"}, "", 1},
		{"testssl -h", []string{"testssl", "-h", "https://example.com/"}, "", 1},
		{"dnsrecon crt", []string{"dnsrecon", "-d", "example.com", "-t", "crt"}, "", 1},
	}
	for _, c := range cases {
		_, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if !ok {
			t.Errorf("%s: positive control derive nahi hua", c.name)
		} else if c.rate != 0 && rate != c.rate {
			t.Errorf("%s: rate=%d, want %d", c.name, rate, c.rate)
		}
	}
	// Attached pacing partial-grant rewrite: -d0.01
	// grant=1 par -d1.000 banega, outrun nahi.
	out := RewriteArgvRate([]string{"xsstrike", "-u", "https://example.com/", "-t", "1", "-d0.01"}, 1)
	if out[5] != "-d1.000" {
		t.Errorf("attached pacing rewrite galat: %v", out)
	}
	// -sleep rewrite bhi grant par badhega.
	out = RewriteArgvRate([]string{"sometool", "-sleep", "10", "https://example.com/"}, 1)
	if out[2] != "1000" {
		t.Errorf("-sleep rewrite galat: %v", out)
	}
}
