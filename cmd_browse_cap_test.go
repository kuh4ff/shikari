package main

import (
	"strings"
	"testing"
)

// TestBrowseHelpDocumentsCapFlags is the gap-6b regression test
// (fix-all 2026-12-03): the ship smoke check runs `browse
// --help` and greps for the cap flags — the flags were parsed
// but never documented in the usage string, so ship-new113
// aborted at SMOKE. The help must list both flags.
func TestBrowseHelpDocumentsCapFlags(t *testing.T) {
	h, ok := commandHelp["browse"]
	if !ok {
		t.Fatal("no browse help text")
	}
	if !strings.Contains(h, "--max-requests") || !strings.Contains(h, "--max-pages") {
		t.Fatalf("browse help must document --max-requests and --max-pages, got:\n%s", h)
	}
}

// TestBrowseMaxFlags is the gap-6 regression test (fix-all
// 2026-12-03): --max-requests / --max-pages parse like --depth
// (0 = default, over the ceiling = capped with a note).
func TestBrowseMaxFlags(t *testing.T) {
	reqCases := []struct {
		raw  string
		want int
		ok   bool
	}{
		{"0", 5000, true},
		{"250", 250, true},
		{"100000", 100000, true},
		{"200000", 100000, true},
		{"abc", 0, false},
		{"-1", 0, false},
	}
	for _, tc := range reqCases {
		got, err := browseMaxRequests(tc.raw)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("browseMaxRequests(%q) = %d, %v; want %d, nil", tc.raw, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("browseMaxRequests(%q) = %d, nil; want an error", tc.raw, got)
		}
	}
	pageCases := []struct {
		raw  string
		want int
		ok   bool
	}{
		{"0", 100, true},
		{"50", 50, true},
		{"1000", 1000, true},
		{"5000", 1000, true},
		{"x", 0, false},
		{"-5", 0, false},
	}
	for _, tc := range pageCases {
		got, err := browseMaxPages(tc.raw)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("browseMaxPages(%q) = %d, %v; want %d, nil", tc.raw, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("browseMaxPages(%q) = %d, nil; want an error", tc.raw, got)
		}
	}
}
