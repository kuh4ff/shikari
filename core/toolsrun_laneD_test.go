package core

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Tools-run lane D: rate-flag rewrite honours a partial grant.
func TestRewriteArgvRateLaneD(t *testing.T) {
	argv := []string{"katana", "-u", "https://example.com", "-rl", "5", "-c", "2"}
	out := RewriteArgvRate(argv, 2)
	if strings.Join(out, " ") != "katana -u https://example.com -rl 2 -c 2" {
		t.Fatalf("rewrite = %v", out)
	}
	if argv[4] != "5" {
		t.Fatalf("input mutated: %v", argv)
	}
	eq := RewriteArgvRate([]string{"dirsearch", "--max-rate=4", "-u", "https://example.com"}, 1)
	if eq[1] != "--max-rate=1" {
		t.Fatalf("equals form = %v", eq)
	}
}

// Fair lease: another lane holding 3/5 must not starve a -rl 5
// tool; it grants the free 2 and rewrites argv to 2.
func TestAcquireArgvLeaseFairPartialLaneD(t *testing.T) {
	host := "fair-laned.example.com"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	held, err := AcquireSubprocessRate(ctx, []string{host}, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	lease, hosts, argv, err := AcquireArgvLeaseFair(
		[]string{"katana", "-u", "https://" + host, "-rl", "5"}, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if lease.Rate != 2 {
		t.Fatalf("grant = %d, want 2 (cap 5 - held 3)", lease.Rate)
	}
	if len(hosts) != 1 || hosts[0] != host {
		t.Fatalf("hosts = %v", hosts)
	}
	if argv[4] != "2" {
		t.Fatalf("argv rate not rewritten to grant: %v", argv)
	}
	if got := SubprocessReserved(host); got != 5 {
		t.Fatalf("reserved = %d, want aggregate cap 5", got)
	}
}

// Probe argv detection: version/help is not a scan.
func TestIsProbeArgvLaneD(t *testing.T) {
	for _, argv := range [][]string{
		{"amass", "-version"}, {"dalfox", "version"}, {"dalfox", "--help"},
	} {
		if !isProbeArgv(argv) {
			t.Fatalf("%v should be probe", argv)
		}
	}
	if isProbeArgv([]string{"amass", "enum", "-passive", "-d", "example.com"}) {
		t.Fatal("enum must not be probe")
	}
}

// Regression (verify139): a slow argv-rate tool must not record
// its rate as the host cap. naabu rate-low (-rate 2) ran first,
// then rate-high (-rate 5) clamped to 2 forever and strategy
// argv never differed across seeds.
func TestAcquireArgvLeaseFairSlowThenFastVerify139(t *testing.T) {
	host := "slowfast-verify139.example.com"
	slow, _, slowArgv, err := AcquireArgvLeaseFair(
		[]string{"naabu", "-host", host, "-rate", "2"}, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if slow.Rate != 2 || slowArgv[4] != "2" {
		t.Fatalf("slow grant=%d argv=%v, want 2", slow.Rate, slowArgv)
	}
	slow.Release()
	fast, _, fastArgv, err := AcquireArgvLeaseFair(
		[]string{"naabu", "-host", host, "-rate", "5"}, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer fast.Release()
	if fast.Rate != 5 || fastArgv[4] != "5" {
		t.Fatalf("fast grant=%d argv=%v, want 5 (slow tool recorded cap 2)", fast.Rate, fastArgv)
	}
}
