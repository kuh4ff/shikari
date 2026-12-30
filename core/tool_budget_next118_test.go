package core

import "testing"

// NEXT118 (28 Dec 2026): batch-2 localhost lab hunt me
// sigsubs f1 / amass f1 passive argv exact proven shape
// hote hue lease-uncovered blocked hue -- domain
// "localhost" single-label hai, hostnameRe dotted mangta
// hai, host derivation khali reh gaya. Probe pehle FAIL,
// fix ke baad wahi shape PASS, widening refuse.
func TestNext118LocalhostLeaseProbe(t *testing.T) {
	hosts, rate, ok := BudgetFromArgv([]string{
		"sigsubs", "-d", "localhost", "-silent", "-nC",
	}, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "localhost" {
		t.Errorf("sigsubs localhost: hosts=%v rate=%d ok=%v, want passive lease rate 1", hosts, rate, ok)
	}
	hosts, rate, ok = BudgetFromArgv([]string{
		"amass", "enum", "-d", "localhost",
	}, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "localhost" {
		t.Errorf("amass enum localhost: hosts=%v rate=%d ok=%v, want passive lease rate 1", hosts, rate, ok)
	}
	hosts, rate, ok = BudgetFromArgv([]string{
		"alterx", "-silent", "-en", "-duc", "-limit", "20000",
	}, "localhost\nadmin.localhost\n")
	if !ok || rate != 1 || len(hosts) != 2 {
		t.Errorf("alterx localhost seed: hosts=%v rate=%d ok=%v, want offline lease rate 1", hosts, rate, ok)
	}
	// Widening refuse: active amass, extra sigsubs flag,
	// alterx stdin me bahari host, single-label non-localhost.
	for name, tc := range map[string]struct {
		argv  []string
		stdin string
	}{
		"amass active":     {[]string{"amass", "enum", "-d", "localhost", "-active"}, ""},
		"amass brute":      {[]string{"amass", "enum", "-d", "localhost", "-brute"}, ""},
		"sigsubs extra":    {[]string{"sigsubs", "-d", "localhost", "-silent", "-x"}, ""},
		"sigsubs intranet": {[]string{"sigsubs", "-d", "intranet", "-silent", "-nC"}, ""},
		"alterx intranet":  {[]string{"alterx", "-silent", "-en", "-duc", "-limit", "20000"}, "intranet\n"},
		"alterx no-limit":  {[]string{"alterx", "-silent", "-en", "-duc"}, "localhost\n"},
	} {
		if _, _, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: lease mila, want refuse (named uncovered)", name)
		}
	}
}
