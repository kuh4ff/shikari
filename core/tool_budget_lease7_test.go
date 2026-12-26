package core

import (
	"fmt"
	"strings"
	"testing"
)

// Lease next7 shapes: shuffledns stdin resolve, subjack
// native stdin, SubOver /dev/stdin bounded stdin.
func TestLeaseNext7Shapes(t *testing.T) {
	hosts := func(n int) string {
		var hs []string
		for i := 0; i < n; i++ {
			hs = append(hs, fmt.Sprintf("h%d.lab.example.test", i))
		}
		return strings.Join(hs, "\n") + "\n"
	}
	type tc struct {
		argv  []string
		stdin string
	}
	shuffle := []string{"shuffledns", "-d", "lab.example.test",
		"-r", "staged/resolvers.txt", "-mode", "resolve",
		"-silent", "-json", "-duc", "-t", "1",
		"-retries", "1", "-wt", "1", "-sw"}
	accept := []tc{
		{shuffle, "lab.example.test\n"},
		{shuffle, hosts(10)}, // 10 host + 10 wildcard level
		{[]string{"subjack", "-ssl", "-t", "1", "-timeout", "10",
			"-o", "staged/out.json"}, hosts(5)},
		{[]string{"SubOver", "-l", "/dev/stdin", "-https", "-t", "1",
			"-timeout", "10"}, hosts(6)},
	}
	for _, c := range accept {
		h, rate, ok := BudgetFromArgv(c.argv, c.stdin)
		if !ok || rate != 1 || len(h) == 0 {
			t.Errorf("accept %v stdin=%q: hosts=%v rate=%d ok=%v",
				c.argv, c.stdin, h, rate, ok)
		}
	}
	refuse := []tc{
		{shuffle, hosts(11)}, // nominal 22 > 20
		{shuffle, ""},
		{[]string{"shuffledns", "-d", "lab.example.test",
			"-list", "staged/input.txt",
			"-r", "staged/resolvers.txt", "-mode", "resolve",
			"-t", "1", "-retries", "1", "-wt", "1"}, hosts(2)},
		{[]string{"shuffledns", "-d", "lab.example.test",
			"-w", "staged/words.txt",
			"-r", "staged/resolvers.txt", "-mode", "bruteforce",
			"-t", "1", "-retries", "1", "-wt", "1", "-sw"}, hosts(2)},
		{[]string{"shuffledns", "-d", "lab.example.test",
			"-r", "staged/resolvers.txt", "-mode", "resolve",
			"-t", "20", "-retries", "1", "-wt", "1"}, hosts(2)},
		{[]string{"shuffledns", "-d", "lab.example.test",
			"-r", "staged/resolvers.txt", "-mode", "resolve",
			"-retries", "1", "-wt", "1"}, hosts(2)},
		{[]string{"subjack", "-ssl", "-t", "1"}, hosts(6)},
		{[]string{"subjack", "-w", "staged/input.txt", "-ssl", "-t", "1"}, hosts(2)},
		{[]string{"subjack", "-a", "-t", "1"}, hosts(2)},
		{[]string{"subjack", "-t", "2"}, hosts(2)},
		{[]string{"subjack", "-srv", "-t", "1"}, hosts(2)},
		{[]string{"SubOver", "-l", "/dev/stdin", "-t", "1"}, hosts(7)},
		{[]string{"SubOver", "-l", "staged/input.txt", "-t", "1"}, hosts(2)},
		{[]string{"SubOver", "-l", "/dev/stdin", "-a", "-t", "1"}, hosts(2)},
		{[]string{"SubOver", "-l", "/dev/stdin", "-t", "2"}, hosts(2)},
		{[]string{"SubOver", "-l", "/dev/stdin"}, hosts(2)},
		// s3scanner region-parallel burst named rehta hai.
		{[]string{"s3scanner", "-bucket", "lab-bucket", "-json",
			"-threads", "1"}, ""},
	}
	for _, c := range refuse {
		if _, _, ok := BudgetFromArgv(c.argv, c.stdin); ok {
			t.Errorf("refuse %v stdin=%q: lease derive ho gaya, fake cover",
				c.argv, c.stdin)
		}
	}
}
