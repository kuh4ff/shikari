package core

import "testing"

// NEXT147 lease AK4 negative/positive controls.
// Lab counting proof header tool_budget_next147.go me.

func TestNext147DnsreconLeaseCensusExtension(t *testing.T) {
	for _, argv := range [][]string{
		{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-j", "staged/out.json", "-t", "srv"},
		{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-j", "staged/out.json", "-t", "std,axfr"},
		{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "srv", "-n", "127.0.0.2", "--tcp"},
	} {
		hosts, rate, ok := BudgetFromArgv(argv, "lab.example.test\n")
		if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
			t.Errorf("%v: hosts=%v rate=%d ok=%v", argv, hosts, rate, ok)
		}
	}
	// Negative control: threads widen / dup flag refuse.
	for _, argv := range [][]string{
		{"dnsrecon", "-d", "lab.example.test", "--threads", "5", "-t", "srv"},
		{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "--threads", "1", "-t", "srv"},
		{"dnsrecon", "-d", "lab.example.test", "-t", "srv"},
	} {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("%v: lease mila, refuse chahiye tha", argv)
		}
	}
}

func TestNext147DnsreconZonewalkStillUncovered(t *testing.T) {
	argv := []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "zonewalk"}
	if _, _, ok := BudgetFromArgv(argv, ""); ok {
		t.Fatal("zonewalk lease mila, HF named rehna chahiye tha")
	}
}

func TestNext147DnsreconCrtResolverRefuseHeld(t *testing.T) {
	argv := []string{"dnsrecon", "-d", "lab.example.test", "--threads", "1", "-t", "crt", "-n", "127.0.0.2", "--tcp"}
	if _, _, ok := BudgetFromArgv(argv, ""); ok {
		t.Fatal("crt+resolver lease mila, refuse chahiye tha")
	}
}

func TestNext147JwtToolStagedConfLease(t *testing.T) {
	argv := []string{"jwt_tool", "-r", "staged/input.txt", "-t", "https://lab.example.test", "-M", "pb", "-rt", "60"}
	hosts, rate, ok := BudgetFromArgv(argv, "lab.example.test\n")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Fatalf("hosts=%v rate=%d ok=%v", hosts, rate, ok)
	}
}

func TestNext147JwtToolUnstagedConfRefuse(t *testing.T) {
	for _, argv := range [][]string{
		{"jwt_tool", "-r", "staged/input.txt", "-t", "https://lab.example.test", "-M", "pb"},
		{"jwt_tool", "-r", "staged/input.txt", "-t", "https://lab.example.test", "-M", "pb", "-rt", "6000"},
		{"jwt_tool", "-r", "/etc/passwd", "-t", "https://lab.example.test", "-M", "pb", "-rt", "60"},
		{"jwt_tool", "-r", "staged/input.txt", "-M", "pb", "-rt", "60"},
	} {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("%v: lease mila, refuse chahiye tha", argv)
		}
	}
}

func TestNext147SubjsF2BuilderSachLease(t *testing.T) {
	argv := []string{"subjs", "-i", "/dev/stdin", "-c", "1", "-t", "10"}
	hosts, rate, ok := BudgetFromArgv(argv,
		"https://lab.example.test/\nhttps://lab.example.test/control\n")
	if !ok || rate != 1 || len(hosts) != 1 {
		t.Fatalf("hosts=%v rate=%d ok=%v", hosts, rate, ok)
	}
}

func TestNext147SubjsFileInputStillRefuse(t *testing.T) {
	argv := []string{"subjs", "-i", "staged/input.txt", "-c", "2", "-t", "10"}
	if _, _, ok := BudgetFromArgv(argv, "https://lab.example.test/\n"); ok {
		t.Fatal("file-input lease mila, refuse chahiye tha")
	}
}
