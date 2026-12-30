package core

import "testing"

// NEXT120 (28 Dec 2026): batch-3 localhost lab hunt
// (18:24-18:34 IST) me asnmap f1 / cdncheck f1 proven
// passive argv exact shape hote hue lease-uncovered
// blocked hue -- wahi NEXT118 root: host "localhost"
// single-label, hostnameRe dotted mangta hai. Census
// example argv par covered, lab surface par nahi.
// Probe pehle FAIL, fix ke baad wahi shape PASS,
// widening refuse.
func TestNext120LocalhostLeaseProbe(t *testing.T) {
	hosts, rate, ok := BudgetFromArgv([]string{
		"asnmap", "-d", "localhost", "-silent", "-json", "-duc", "-t", "2",
	}, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "localhost" {
		t.Errorf("asnmap localhost: hosts=%v rate=%d ok=%v, want passive lease rate 1", hosts, rate, ok)
	}
	hosts, rate, ok = BudgetFromArgv([]string{
		"cdncheck", "-i", "localhost", "-silent", "-jsonl", "-duc", "-retry", "1",
	}, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "localhost" {
		t.Errorf("cdncheck localhost: hosts=%v rate=%d ok=%v, want passive lease rate 1", hosts, rate, ok)
	}
	// Widening refuse: extra flag, threads badha, resolver
	// custom, single-label non-localhost, stdin line.
	for name, tc := range map[string]struct {
		argv  []string
		stdin string
	}{
		"asnmap extra":      {[]string{"asnmap", "-d", "localhost", "-silent", "-json", "-duc", "-t", "2", "-x"}, ""},
		"asnmap threads 50": {[]string{"asnmap", "-d", "localhost", "-silent", "-json", "-duc", "-t", "50"}, ""},
		"asnmap intranet":   {[]string{"asnmap", "-d", "intranet", "-silent", "-json", "-duc", "-t", "2"}, ""},
		"asnmap stdin":      {[]string{"asnmap", "-d", "localhost", "-silent", "-json", "-duc", "-t", "2"}, "localhost\n"},
		"cdncheck resolver": {[]string{"cdncheck", "-i", "localhost", "-silent", "-jsonl", "-duc", "-retry", "1", "-r", "8.8.8.8"}, ""},
		"cdncheck threads":  {[]string{"cdncheck", "-i", "localhost", "-silent", "-jsonl", "-duc", "-retry", "1", "-t", "2"}, ""},
		"cdncheck intranet": {[]string{"cdncheck", "-i", "intranet", "-silent", "-jsonl", "-duc", "-retry", "1"}, ""},
		"cdncheck comma":    {[]string{"cdncheck", "-i", "localhost,other.localhost", "-silent", "-jsonl", "-duc", "-retry", "1"}, ""},
	} {
		if _, _, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: lease mila, want refuse (named uncovered)", name)
		}
	}
}
