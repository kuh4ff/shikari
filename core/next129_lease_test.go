package core

// NEXT129 probe: hunt A lab journal -- subjack with the
// operator resolvers file (-r) and dnsrecon srv with
// -n/--tcp blocked lease-uncovered; dig localhost too.
// Exact proven shapes must derive a lease; widening
// tokens must still refuse.

import "testing"

func TestNext129LeaseShapes(t *testing.T) {
	okCases := []struct {
		argv  []string
		stdin string
	}{
		{[]string{"subjack", "-ssl", "-t", "1", "-timeout", "10", "-o", "out.json", "-v", "-r", "multiflow-inputs/resolvers-operator.txt"}, "old.twin.lab\n"},
		{[]string{"subjack", "-d", "old.twin.lab", "-ssl", "-t", "1", "-timeout", "10", "-o", "out.json", "-v", "-r", "resolvers.txt"}, ""},
		{[]string{"dnsrecon", "-d", "localhost", "--threads", "1", "-j", "out.json", "-t", "srv", "-n", "127.0.0.1", "--tcp"}, ""},
		{[]string{"dnsrecon", "-d", "localhost", "--threads", "1", "-j", "out.json", "-t", "std,axfr", "-n", "127.0.0.1", "--tcp"}, ""},
		{[]string{"dig", "@127.0.0.1", "-p", "15353", "+noall", "+answer", "localhost", "A"}, ""},
		{[]string{"dig", "@127.0.0.1", "-p", "15353", "+noall", "+answer", "localhost", "AXFR"}, ""},
	}
	for _, c := range okCases {
		hosts, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if !ok || rate != 1 || len(hosts) == 0 {
			t.Fatalf("BudgetFromArgv(%v) = %v,%d,%v want lease rate1", c.argv, hosts, rate, ok)
		}
	}
	badCases := []struct {
		argv  []string
		stdin string
	}{
		{[]string{"subjack", "-ssl", "-t", "1", "-a", "-r", "resolvers.txt"}, "old.twin.lab\n"},
		{[]string{"subjack", "-ssl", "-t", "10", "-r", "resolvers.txt"}, "old.twin.lab\n"},
		{[]string{"dnsrecon", "-d", "localhost", "--threads", "1", "-j", "out.json", "-t", "crt", "-n", "127.0.0.1", "--tcp"}, ""},
		{[]string{"dnsrecon", "-d", "localhost", "--threads", "5", "-t", "srv", "-n", "127.0.0.1", "--tcp"}, ""},
		{[]string{"dnsrecon", "-d", "localhost", "--threads", "1", "-t", "srv,brt", "-n", "127.0.0.1", "--tcp"}, ""},
	}
	for _, c := range badCases {
		if _, _, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Fatalf("BudgetFromArgv(%v) covered, want refuse", c.argv)
		}
	}
}
