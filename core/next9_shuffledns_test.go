package core

import (
	"strings"
	"testing"
)

// Next9: shuffledns brute bounded stdin wordlist. Supply
// (curated <=10 shabd) + derivation bound ek saath pin hai:
// cover supply ke bina census-gaming hota, bound ke bina
// unleased burst.
func TestNext9ShufflednsBoundedBrute(t *testing.T) {
	brute := []string{"shuffledns", "-d", "lab.example.test",
		"-w", "/dev/stdin", "-r", "staged/resolvers.txt",
		"-mode", "bruteforce", "-silent", "-json", "-duc",
		"-t", "1", "-retries", "1", "-wt", "1", "-sw"}

	// Curated supply derivation bound ke andar hai, lease
	// host -d domain hai (shabd label host nahi bante).
	hosts, rate, ok := BudgetFromArgv(brute, ShufflednsBoundedWordlist)
	if !ok || rate != 1 {
		t.Fatalf("curated supply: hosts=%v rate=%d ok=%v", hosts, rate, ok)
	}
	if len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Fatalf("lease hosts=%v, want [lab.example.test] only", hosts)
	}
	if n := len(strings.Fields(ShufflednsBoundedWordlist)); n != 10 {
		t.Fatalf("curated wordlist %d shabd, want 10 (bound)", n)
	}

	refuse := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"11 shabd bound se bahar", brute,
			ShufflednsBoundedWordlist + "extra\n"},
		{"khali stdin", brute, ""},
		{"dot wala shabd host ban sakta hai", brute,
			"www\nevil.example.test\n"},
		{"slash wala shabd", brute, "www\na/b\n"},
		{"file wordlist size andha hai",
			[]string{"shuffledns", "-d", "lab.example.test",
				"-w", "staged/words.txt", "-r", "staged/resolvers.txt",
				"-mode", "bruteforce", "-t", "1",
				"-retries", "1", "-wt", "1", "-sw"},
			ShufflednsBoundedWordlist},
		{"concurrency 20", []string{"shuffledns",
			"-d", "lab.example.test", "-w", "/dev/stdin",
			"-r", "staged/resolvers.txt", "-mode", "bruteforce",
			"-t", "20", "-retries", "1", "-wt", "1", "-sw"},
			ShufflednsBoundedWordlist},
		{"wildcard threads 10", []string{"shuffledns",
			"-d", "lab.example.test", "-w", "/dev/stdin",
			"-r", "staged/resolvers.txt", "-mode", "bruteforce",
			"-t", "1", "-retries", "1", "-wt", "10", "-sw"},
			ShufflednsBoundedWordlist},
		{"dusri -w file saath me", append(
			append([]string{}, brute...), "-w", "staged/words.txt"),
			ShufflednsBoundedWordlist},
	}
	for _, c := range refuse {
		if h, r, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Errorf("%s: lease derive ho gaya hosts=%v rate=%d, want refuse",
				c.name, h, r)
		}
	}
}
