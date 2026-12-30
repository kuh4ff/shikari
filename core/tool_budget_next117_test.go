package core

import (
	"strings"
	"testing"
)

// NEXT117 (28 Dec 2026): probe pehle FAIL 17:01 IST
// (sigsubs -sE + subjs bounded stdin dono refuse),
// fix ke baad wahi shape PASS, widening shape refuse.
func TestNext117LeaseProbe(t *testing.T) {
	hosts, rate, ok := BudgetFromArgv([]string{
		"sigsubs", "-d", "lab.example.test", "-silent", "-nC",
		"-sE", "chaos,github",
	}, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Errorf("sigsubs -sE: hosts=%v rate=%d ok=%v, want passive lease rate 1", hosts, rate, ok)
	}
	hosts, rate, ok = BudgetFromArgv([]string{
		"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10",
	}, "https://lab.example.test/\n")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Errorf("subjs bounded stdin: hosts=%v rate=%d ok=%v, want lease rate 1", hosts, rate, ok)
	}
	// Stdin host line lease me gin-ti hai (over-reserve).
	hosts, _, ok = BudgetFromArgv([]string{
		"sigsubs", "-d", "lab.example.test", "-sE", "chaos",
	}, "other.example.test\n")
	if !ok || len(hosts) != 2 {
		t.Errorf("sigsubs stdin host: hosts=%v ok=%v, want 2 host lease", hosts, ok)
	}
	// Census instance: bare-host stdin line (lab 0 fetch,
	// nominal 1 accounting).
	if _, _, ok := BudgetFromArgv([]string{
		"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10",
	}, "lab.example.test\n"); !ok {
		t.Errorf("subjs bare-host line: refuse, want bounded lease")
	}
	// massdns asal shape honest named: -s concurrency hai
	// rate nahi, file input size derivation ko nahi dikhta.
	if _, _, ok := BudgetFromArgv([]string{
		"massdns", "-r", "staged/resolvers.txt", "-t", "A",
		"-o", "S", "-s", "50", "staged/input.txt",
	}, "lab.example.test\n"); ok {
		t.Errorf("massdns file/-s50: derived lease, want named refuse")
	}
	// Invented rate flag massdns par lease nahi banata.
	if _, _, ok := BudgetFromArgv([]string{
		"massdns", "-r", "staged/resolvers.txt", "-t", "A",
		"--rate-limit", "5", "staged/input.txt",
	}, "lab.example.test\n"); ok {
		t.Errorf("massdns invented --rate-limit: derived lease, want refuse")
	}
}

func TestNext117LeaseRefusals(t *testing.T) {
	big := strings.Repeat("https://lab.example.test/\n", 21)
	cases := []struct {
		name  string
		argv  []string
		stdin string
	}{
		// sigsubs allowlist se bahar har token trap chain
		// par wapas jaata hai aur refuse hota hai.
		{"sigsubs extra flag", []string{"sigsubs", "-d", "lab.example.test", "-silent", "-nC", "-sE", "chaos,github", "-o", "out.txt"}, ""},
		{"sigsubs sE+sU", []string{"sigsubs", "-d", "lab.example.test", "-sE", "chaos", "-sU", "crtsh"}, ""},
		{"sigsubs dup -d", []string{"sigsubs", "-d", "lab.example.test", "-d", "other.example.test", "-sE", "chaos"}, ""},
		{"sigsubs source url roop", []string{"sigsubs", "-d", "lab.example.test", "-sE", "https://other.example.test"}, ""},
		{"sigsubs stdin junk", []string{"sigsubs", "-d", "lab.example.test", "-sE", "chaos"}, "not a host\n"},
		{"sigsubs no domain", []string{"sigsubs", "-silent", "-sE", "chaos"}, ""},
		// subjs widening: file input, concurrency, badi list.
		{"subjs file input", []string{"subjs", "-i", "staged/input.txt", "-c", "1", "-t", "10"}, "https://lab.example.test/\n"},
		{"subjs -c 2", []string{"subjs", "-i", "/dev/stdin", "-c", "2", "-t", "10"}, "https://lab.example.test/\n"},
		{"subjs -c absent vendor 10", []string{"subjs", "-i", "/dev/stdin", "-t", "10"}, "https://lab.example.test/\n"},
		{"subjs 21 line", []string{"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10"}, big},
		{"subjs empty stdin", []string{"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10"}, ""},
		{"subjs junk line", []string{"subjs", "-i", "/dev/stdin", "-c", "1"}, "not a url\n"},
		{"subjs dup -c widen", []string{"subjs", "-i", "/dev/stdin", "-c", "1", "-c", "10"}, "https://lab.example.test/\n"},
		{"subjs extra -ua", []string{"subjs", "-i", "/dev/stdin", "-c", "1", "-ua", "x"}, "https://lab.example.test/\n"},
	}
	for _, tc := range cases {
		if hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived hosts=%v rate=%d, want named refuse", tc.name, hosts, rate)
		}
	}
	// Bound kinara: exactly 20 line PASS.
	twenty := strings.Repeat("https://lab.example.test/\n", 20)
	if _, _, ok := BudgetFromArgv([]string{
		"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10",
	}, twenty); !ok {
		t.Errorf("subjs 20 line: refuse, want bounded lease")
	}
}
