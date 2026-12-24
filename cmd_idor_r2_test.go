package main

// cmd_idor_r2_test.go — R2 flag parsing tests (Gap 10).
// Defaults + overrides + --limit capping + missing --run-dir
// error, and the usage text documents every flag.

import (
	"strings"
	"testing"
)

func TestIsR2IdorMode(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"--run-dir", "runs/x"}, true},
		{[]string{"--run-dir=runs/x"}, true},
		{[]string{"--objects", "--run-dir", "runs/x"}, true},
		{[]string{"--import-session", "--run-dir", "runs/x"}, true},
		{[]string{"--account-a", "A", "--run-dir", "runs/x"}, true},
		{[]string{"--think-time-ms", "100", "--run-dir", "runs/x"}, true},
		{[]string{"--limit", "5", "--run-dir", "runs/x"}, true},
		{[]string{"--ai-select"}, false},
		{[]string{}, false},
	}
	for _, tc := range cases {
		if got := isR2IdorMode(tc.args); got != tc.want {
			t.Errorf("isR2IdorMode(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestParseR2FlagsDefaults(t *testing.T) {
	f, err := parseR2Flags([]string{"--run-dir", "runs/20261201-000000-abcd"})
	if err != nil {
		t.Fatalf("parseR2Flags: %v", err)
	}
	if f.runDir != "runs/20261201-000000-abcd" {
		t.Errorf("runDir = %q", f.runDir)
	}
	if f.thinkTimeMs != 1500 {
		t.Errorf("thinkTimeMs default = %d, want 1500 (Gap 3)", f.thinkTimeMs)
	}
	if f.limit != 0 {
		t.Errorf("limit default = %d, want 0 (replay all)", f.limit)
	}
	if f.approved {
		t.Errorf("approved default is true, want false")
	}
	if f.accountA != "" || f.accountB != "" || f.adminAccount != "" {
		t.Errorf("account defaults = %q/%q/%q, want empty (resolved from sessions/ at run time)", f.accountA, f.accountB, f.adminAccount)
	}
}

func TestParseR2FlagsOverrides(t *testing.T) {
	f, err := parseR2Flags([]string{
		"--run-dir", "runs/x",
		"--account-a", "alice", "--account-b", "bob",
		"--admin-account", "root",
		"--session-a", "/tmp/a.json", "--session-b", "/tmp/b.json",
		"--session-admin", "/tmp/admin.json",
		"--think-time-ms", "250", "--limit", "7", "--approve",
	})
	if err != nil {
		t.Fatalf("parseR2Flags: %v", err)
	}
	if f.accountA != "alice" || f.accountB != "bob" || f.adminAccount != "root" {
		t.Errorf("accounts = %q/%q/%q", f.accountA, f.accountB, f.adminAccount)
	}
	if f.sessionA != "/tmp/a.json" || f.sessionB != "/tmp/b.json" || f.sessionAdmin != "/tmp/admin.json" {
		t.Errorf("session paths = %q/%q/%q", f.sessionA, f.sessionB, f.sessionAdmin)
	}
	if f.thinkTimeMs != 250 {
		t.Errorf("thinkTimeMs = %d, want 250", f.thinkTimeMs)
	}
	if f.limit != 7 {
		t.Errorf("limit = %d, want 7", f.limit)
	}
	if !f.approved {
		t.Errorf("approved is false, want true")
	}
	// --flag=value form.
	f2, err := parseR2Flags([]string{"--run-dir=runs/y", "--think-time-ms=0", "--limit=3"})
	if err != nil {
		t.Fatalf("parseR2Flags (= form): %v", err)
	}
	if f2.runDir != "runs/y" || f2.thinkTimeMs != 0 || f2.limit != 3 {
		t.Errorf("= form parsed as %+v", f2)
	}
}

func TestParseR2FlagsErrors(t *testing.T) {
	// Missing --run-dir.
	if _, err := parseR2Flags([]string{"--account-a", "A"}); err == nil {
		t.Errorf("parse without --run-dir succeeded, want an error")
	} else if !strings.Contains(err.Error(), "--run-dir") {
		t.Errorf("missing run-dir error = %v, want a --run-dir message", err)
	}
	// Negative think-time rejected; 0 permitted (Gap 3).
	if _, err := parseR2Flags([]string{"--run-dir", "runs/x", "--think-time-ms", "-5"}); err == nil {
		t.Errorf("negative --think-time-ms accepted")
	}
	if _, err := parseR2Flags([]string{"--run-dir", "runs/x", "--think-time-ms", "0"}); err != nil {
		t.Errorf("think-time 0 rejected: %v", err)
	}
	// Non-numeric values rejected.
	if _, err := parseR2Flags([]string{"--run-dir", "runs/x", "--think-time-ms", "fast"}); err == nil {
		t.Errorf("non-numeric --think-time-ms accepted")
	}
	if _, err := parseR2Flags([]string{"--run-dir", "runs/x", "--limit", "-1"}); err == nil {
		t.Errorf("negative --limit accepted")
	}
	if _, err := parseR2Flags([]string{"--run-dir", "runs/x", "--limit", "many"}); err == nil {
		t.Errorf("non-numeric --limit accepted")
	}
}

func TestParseR2FlagsImportMode(t *testing.T) {
	f, err := parseR2Flags([]string{
		"--run-dir", "runs/x", "--import-session",
		"--account", "carol", "--from", "/tmp/cookies.json",
	})
	if err != nil {
		t.Fatalf("parseR2Flags: %v", err)
	}
	if !f.importMode || f.importAcct != "carol" || f.importFrom != "/tmp/cookies.json" {
		t.Errorf("import flags = %+v", f)
	}
}

func TestIdorUsageDocumentsEveryR2Flag(t *testing.T) {
	usage, ok := commandHelp["idor"]
	if !ok {
		t.Fatalf("no commandHelp entry for idor")
	}
	for _, flag := range []string{
		"--run-dir", "--account-a", "--account-b",
		"--session-a", "--session-b",
		"--admin-account", "--session-admin",
		"--objects", "--import-session", "--account", "--from",
		"--think-time-ms", "--limit", "--approve",
	} {
		if !strings.Contains(usage, flag) {
			t.Errorf("idor usage does not document %s", flag)
		}
	}
}
