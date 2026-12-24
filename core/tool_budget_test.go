package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Root-cause lane B: argv-derived budget extraction for the tool
// choke points (katana/ffuf/arjun/dirsearch/DAG/discovery).
func TestBudgetFromArgv(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
		hosts []string
		rate  int
		ok    bool
	}{
		{"katana", []string{"katana", "-u", "https://example.com", "-rl", "5", "-c", "2"}, "", []string{"example.com"}, 5, true},
		{"ffuf", []string{"ffuf", "-u", "https://api.example.com/FUZZ", "-rate", "3"}, "", []string{"api.example.com"}, 3, true},
		{"arjun file input no host", []string{"arjun", "-i", "in.txt", "--rate-limit", "5"}, "", nil, 0, false},
		{"httpx stdin hosts", []string{"httpx", "-silent", "-rl", "2"}, "a.example.com\nhttps://b.example.com/x\n", []string{"a.example.com", "b.example.com"}, 2, true},
		{"nmap bare target", []string{"nmap", "-sV", "--max-rate", "5", "example.com"}, "", []string{"example.com"}, 5, true},
		{"naabu host flag", []string{"naabu", "-host", "example.com", "-rate", "5"}, "", []string{"example.com"}, 5, true},
		{"local tool no rate flag", []string{"jsluice", "secrets", "a.js"}, "", nil, 0, false},
		{"rate equals form", []string{"dirsearch", "-u", "https://example.com", "--max-rate=4"}, "", []string{"example.com"}, 4, true},
		{"rate clamped to cap", []string{"katana", "-u", "https://example.com", "-rl", "150"}, "", []string{"example.com"}, 5, true},
	}
	for _, tc := range cases {
		hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin)
		if ok != tc.ok || rate != tc.rate || strings.Join(hosts, ",") != strings.Join(tc.hosts, ",") {
			t.Errorf("%s: got hosts=%v rate=%d ok=%v, want %v %d %v", tc.name, hosts, rate, ok, tc.hosts, tc.rate, tc.ok)
		}
	}
}

// Exact lease: a fixed-argv tool waits for its full slice; it never
// runs at argv rate on a partial grant.
func TestExactLeaseWaitsForFullSlice(t *testing.T) {
	resetCountersForTest()
	a, err := AcquireSubprocessRate(context.Background(), []string{"exact.test"}, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if _, err := AcquireSubprocessRateExact(short, []string{"exact.test"}, 5); err == nil {
		t.Fatal("exact lease granted on partial free slice (2 of 5)")
	}
	a.Release()
	b, err := AcquireSubprocessRateExact(context.Background(), []string{"exact.test"}, 5)
	if err != nil || b.Rate != 5 {
		t.Fatalf("exact lease after release = %+v err %v, want full rate 5", b, err)
	}
	b.Release()
}

// Journal: secret-bearing tool excerpts are suppressed, empty
// output is labelled degraded, normal output is recorded.
func TestJournalToolRunSuppressionAndDegraded(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	JournalToolRun("jsluice", []string{"jsluice", "secrets", "a.js"}, 0, 10, []byte("raw-secret-value"), []byte("err-secret"), "")
	JournalToolRun("katana", []string{"katana", "-u", "https://example.com"}, 0, 10, nil, nil, "")
	JournalToolRun("httpx", []string{"httpx"}, 0, 10, []byte("live-host-line"), nil, "")
	StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "raw-secret-value") || strings.Contains(s, "err-secret") {
		t.Fatal("secret-bearing excerpt reached journal")
	}
	if !strings.Contains(s, "suppressed") {
		t.Fatal("suppression marker missing")
	}
	if !strings.Contains(s, "degraded-empty") {
		t.Fatal("empty output not labelled degraded")
	}
	if !strings.Contains(s, "live-host-line") {
		t.Fatal("normal stdout excerpt missing from journal")
	}
}
