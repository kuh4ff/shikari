package core

import "testing"

// Next10: dnsrecon brt bounded-stdin lease shape + refuse shapes.
func TestNext10DnsreconBoundedBrute(t *testing.T) {
	argv := []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1",
		"-j", "staged/out.json", "-t", "brt", "-D", "/dev/stdin", "-f", "--iw"}
	hosts, rate, ok := BudgetFromArgv(argv, DnsreconBoundedWordlist)
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Fatalf("bounded brt: hosts=%v rate=%d ok=%v", hosts, rate, ok)
	}
	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"file dictionary", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "brt", "-D", "staged/words.txt", "-f", "--iw"}, DnsreconBoundedWordlist},
		{"10 words nominal 21", argv, DnsreconBoundedWordlist + "test\n"},
		{"threads 2", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "2", "-t", "brt", "-D", "/dev/stdin", "--iw"}, DnsreconBoundedWordlist},
		{"threads absent", []string{"dnsrecon", "-d", "lab.example.test", "-t", "brt", "-D", "/dev/stdin", "--iw"}, DnsreconBoundedWordlist},
		{"no iw prompt risk", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "brt", "-D", "/dev/stdin"}, DnsreconBoundedWordlist},
		{"srv widening", []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "srv", "-D", "/dev/stdin", "--iw"}, DnsreconBoundedWordlist},
		{"custom NS", append(append([]string{}, argv...), "-n", "8.8.8.8"), DnsreconBoundedWordlist},
		{"dot label", argv, "a.b\n"},
		{"empty stdin", argv, ""},
	}
	for _, tc := range refuse {
		if _, _, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered", tc.name)
		}
	}
}
