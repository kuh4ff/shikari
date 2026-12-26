package core

import "testing"

// NEXT17: long-flag abbreviation widening. Argparse
// --heart = --heartbleed, Ruby OptionParser --pop =
// --popularity, pin-duplicate --threa 50 -- sab pehle
// rate=1 fake lease dete the (probe 37/42 derive,
// positive control samet). Ab allowlist / abbrev-trap
// refuse, positive control waisi hi derive.
func TestNext17AbbrevTrapsRefuse(t *testing.T) {
	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"sslyze --heart", []string{"sslyze", "--reneg", "--slow_connection", "--heart", "example.com:443"}, ""},
		{"sslyze --certi", []string{"sslyze", "--reneg", "--slow_connection", "--certi", "example.com:443"}, ""},
		{"sslyze --robo", []string{"sslyze", "--reneg", "--slow_connection", "--robo", "example.com:443"}, ""},
		{"sslyze --slow pin abbrev", []string{"sslyze", "--reneg", "--slow", "example.com:443"}, ""},
		{"dnsrecon brt --ran", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw", "--ran", "10.0.0.0/24"}, "www\n"},
		{"dnsrecon brt --threa 50", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--threa", "50", "--iw"}, "www\n"},
		{"dnsrecon brt --tc", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw", "--tc"}, "www\n"},
		{"dnsrecon brt --name", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw", "--name", "ns.example.com"}, "www\n"},
		{"dnsrecon crt --dict", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "--dict", "/tmp/w"}, ""},
		{"dnsrecon crt --typ axfr", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "--typ", "axfr"}, ""},
		{"dnsrecon crt --type axfr exact-long dup", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "--type", "axfr"}, ""},
		{"dnsrecon crt --ran", []string{"dnsrecon", "-d", "example.com", "-t", "crt", "--ran", "10.0.0.0/24"}, ""},
		{"wafw00f --finda", []string{"wafw00f", "--finda", "https://example.com/"}, ""},
		{"wafw00f --inp", []string{"wafw00f", "--inp", "/tmp/urls", "https://example.com/"}, ""},
		{"theharvester --sou google", []string{"theharvester", "-d", "example.com", "-b", "crtsh", "--sou", "google"}, ""},
		{"graphql-cop --fil", []string{"graphql-cop", "-t", "https://example.com/graphql", "--fil", "/tmp/x"}, ""},
		{"graphw00f --fing", []string{"graphw00f", "-d", "-t", "https://example.com/", "--fing"}, ""},
		{"graphw00f --word", []string{"graphw00f", "-d", "-t", "https://example.com/", "--word", "/tmp/w"}, ""},
		{"wafme0w --target-f", []string{"wafme0w", "-t", "https://example.com/", "--target-f", "/tmp/x"}, ""},
		{"urlcrazy --pop", []string{"urlcrazy", "-r", "--pop", "example.com"}, ""},
		{"whatweb --thr 50", []string{"whatweb", "--wait", "1", "--thr", "50", "https://example.com/"}, ""},
		{"sqlmap --threa=50", []string{"sqlmap", "-u", "https://example.com/?a=1", "--delay=1", "--threa=50"}, ""},
		{"xsstrike --del 0.01", []string{"xsstrike", "-u", "https://example.com/", "-d", "1", "-t", "1", "--del", "0.01"}, ""},
		{"findomain --reso", []string{"findomain", "-t", "example.com", "--reso"}, ""},
		{"findomain --rate-lim", []string{"findomain", "-t", "example.com", "--rate-lim", "5"}, ""},
		{"assetfinder --reso", []string{"assetfinder", "--subs-only", "example.com", "--reso"}, ""},
		{"amass --act", []string{"amass", "enum", "-d", "example.com", "--act"}, ""},
		{"amass -act", []string{"amass", "enum", "-d", "example.com", "-act"}, ""},
		{"gau --threa 50", []string{"gau", "--threads", "1", "--threa", "50"}, "example.com\n"},
		{"nuclei --rate-lim dup", []string{"nuclei", "-u", "https://example.com/", "-rl", "1", "--rate-lim", "100"}, ""},
		{"nmap --max-rat dup", []string{"nmap", "--max-rate", "1", "--max-rat", "100", "example.com"}, ""},
	}
	for _, c := range refuse {
		if hosts, rate, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Errorf("%s: fake lease derive hua hosts=%v rate=%d, refuse chahiye tha", c.name, hosts, rate)
		}
	}
	// Rewrite abbreviation argv ko nahi chhuta.
	out := RewriteArgvRate([]string{"sqlmap", "--delay=1", "--threa=50"}, 1)
	if out[1] != "--delay=1" || out[2] != "--threa=50" {
		t.Errorf("rewrite abbrev argv badal gaya: %v", out)
	}
}

func TestNext17PositiveControlsDerive(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"sslyze reneg quiet json", []string{"sslyze", "--quiet", "--reneg", "--slow_connection", "--json_out", "/tmp/o.json", "example.com:443"}, ""},
		{"dnsrecon crt", []string{"dnsrecon", "-d", "example.com", "-t", "crt"}, ""},
		{"dnsrecon brt", []string{"dnsrecon", "-d", "example.com", "-t", "brt", "-D", "/dev/stdin", "--threads", "1", "--iw"}, "www\n"},
		{"wafw00f verbose", []string{"wafw00f", "--verbose", "https://example.com/"}, ""},
		{"theharvester crtsh", []string{"theharvester", "-d", "example.com", "-b", "crtsh"}, ""},
		{"graphql-cop clean", []string{"graphql-cop", "-t", "https://example.com/graphql"}, ""},
		{"graphw00f detect long", []string{"graphw00f", "--detect", "--target", "https://example.com/"}, ""},
		{"wafme0w clean", []string{"wafme0w", "-t", "https://example.com/"}, ""},
		{"urlcrazy -r format", []string{"urlcrazy", "-r", "--format", "csv", "example.com"}, ""},
		{"whatweb exact threads wait", []string{"whatweb", "--wait", "1", "--threads", "1", "https://example.com/"}, ""},
		{"sqlmap exact threads", []string{"sqlmap", "-u", "https://example.com/?a=1", "--delay=1", "--threads=1"}, ""},
		{"nuclei rl1", []string{"nuclei", "-u", "https://example.com/", "-rl", "1"}, ""},
		{"findomain clean", []string{"findomain", "-t", "example.com"}, ""},
		{"amass enum clean", []string{"amass", "enum", "-d", "example.com"}, ""},
		// x8 ka apna exact --max flag hai, --max-rate
		// ka abbreviation nahi (seeded argv census).
		{"x8 exact --max", []string{"x8", "-u", "https://example.com/?a=1", "-c", "1", "-W", "1", "-d", "200", "--max", "64"}, ""},
		{"nmap exact --max-rate", []string{"nmap", "--max-rate", "1", "example.com"}, ""},
	}
	for _, c := range cases {
		if _, _, ok := BudgetFromArgv(c.argv, c.stdin); !ok {
			t.Errorf("%s: positive control derive nahi hua", c.name)
		}
	}
}
