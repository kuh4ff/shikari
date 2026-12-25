package core

import (
	"fmt"
	"strings"
	"testing"
)

// Lease next6 shapes: subzy comma-list + jsubfinder
// comma-URL-list, bound 20 derivation-enforced.
func TestLeaseNext6Shapes(t *testing.T) {
	hosts := func(n int) string {
		var hs []string
		for i := 0; i < n; i++ {
			hs = append(hs, fmt.Sprintf("h%d.lab.example.test", i))
		}
		return strings.Join(hs, ",")
	}
	urls := func(n int) string {
		var us []string
		for i := 0; i < n; i++ {
			us = append(us, fmt.Sprintf("https://lab.example.test/p%d", i))
		}
		return strings.Join(us, ",")
	}
	accept := [][]string{
		{"subzy", "run", "--target", hosts(2), "--https", "--concurrency", "1", "--timeout", "10", "--output", "staged/out.json"},
		{"subzy", "run", "--target", hosts(20), "--concurrency", "1"},
		{"jsubfinder", "search", "-u", urls(2), "-t", "1", "-o", "staged/out.json"},
		{"jsubfinder", "search", "-u", urls(20), "-t", "1"},
		{"jsubfinder", "search", "-u", urls(1), "-u", urls(1), "-t", "1"},
	}
	for _, argv := range accept {
		h, rate, ok := BudgetFromArgv(argv, "")
		if !ok || rate != 1 || len(h) == 0 {
			t.Errorf("accept %v: hosts=%v rate=%d ok=%v", argv, h, rate, ok)
		}
	}
	// subzy comma hosts har ek lease host banta hai.
	h, _, ok := BudgetFromArgv(accept[0], "")
	if !ok || len(h) != 2 {
		t.Errorf("subzy comma hosts=%v ok=%v, want 2 hosts", h, ok)
	}
	refuse := [][]string{
		{"subzy", "run", "--target", hosts(21), "--concurrency", "1"},
		{"subzy", "run", "--targets", "staged/input.txt", "--concurrency", "1"},
		{"subzy", "run", "--target", hosts(2), "--concurrency", "2"},
		{"subzy", "run", "--target", hosts(2)},
		{"subzy", "run", "--target", "https://lab.example.test/,api.lab.example.test", "--concurrency", "1"},
		{"jsubfinder", "search", "-u", urls(21), "-t", "1"},
		{"jsubfinder", "search", "-f", "staged/input.txt", "-t", "1"},
		{"jsubfinder", "search", "-u", urls(2), "-t", "2"},
		{"jsubfinder", "search", "-u", urls(2)},
		{"jsubfinder", "search", "-u", urls(2), "-t", "1", "-c"},
		{"jsubfinder", "search", "-u", "lab.example.test", "-t", "1"},
		// kxss burst shape named rehta hai (lab 15 req/param).
		{"kxss"},
	}
	for _, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, "https://lab.example.test/?q=1\n"); ok {
			t.Errorf("refuse %v: lease derive ho gaya, fake cover", argv)
		}
	}
}
