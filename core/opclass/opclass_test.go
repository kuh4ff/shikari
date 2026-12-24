package opclass

import "testing"

func TestClassifyKnownRead(t *testing.T) {
	for _, tc := range [][2]string{
		{"recon", "scan"}, {"crawl", "fetch"}, {"nuclei", "detect"},
		{"sqlmap", "detect"}, {"xss", "reflected-probe"},
		{"dalfox", "reflected"}, {"sqli", "error-detect"},
		{"trufflehog", "scan"}, {"metasploit", "check"},
		{"ssrf", "oast-receive"}, {"gf", "match"},
	} {
		if got := Classify(tc[0], tc[1]); got != Read {
			t.Fatalf("Classify(%q,%q) = %v, want read", tc[0], tc[1], got)
		}
	}
}

func TestClassifyKnownReadWrite(t *testing.T) {
	for _, tc := range [][2]string{
		{"sqlmap", "dump"}, {"sqlmap", "os-shell"}, {"sqlmap", "sql-shell"},
		{"sqlmap", "file-read"}, {"sqlmap", "file-write"},
		{"xss", "stored-probe"}, {"dalfox", "stored"},
		{"ssrf", "probe"}, {"ssrf", "oast-register"},
		{"metasploit", "exploit"}, {"race", "probe"},
		{"form", "submit-probe"}, {"arjun", "param-mine"},
		{"sqli", "extract"}, {"sqli", "login-bypass"},
		{"idor", "write-replay"},
	} {
		if got := Classify(tc[0], tc[1]); got != ReadWrite {
			t.Fatalf("Classify(%q,%q) = %v, want read/write", tc[0], tc[1], got)
		}
		if !Classify(tc[0], tc[1]).Gated() {
			t.Fatalf("Classify(%q,%q) must be gated", tc[0], tc[1])
		}
	}
}

func TestClassifyBanned(t *testing.T) {
	for _, tc := range [][2]string{
		{"destructive", "delete"}, {"destructive", "dos"},
		{"destructive", "ssrf-internal"}, {"trufflehog", "verify"},
	} {
		c := Classify(tc[0], tc[1])
		if c != Banned {
			t.Fatalf("Classify(%q,%q) = %v, want banned", tc[0], tc[1], c)
		}
		if c.Allowed() || c.Gated() {
			t.Fatalf("banned class must be neither allowed nor gated: %v", c)
		}
	}
}

// Uncertain classification fails closed to Read/write (DESIGN.md
// §4.2): unknown tool, unknown operation, and empty names are all
// gated, never free.
func TestClassifyUnknownFailsClosed(t *testing.T) {
	for _, tc := range [][2]string{
		{"brand-new-tool", "detect"}, {"sqlmap", "teleport"},
		{"", "detect"}, {"nuclei", ""}, {"", ""},
	} {
		if got := Classify(tc[0], tc[1]); got != ReadWrite {
			t.Fatalf("Classify(%q,%q) = %v, want read/write (fail closed)", tc[0], tc[1], got)
		}
	}
	if _, ok := Lookup("brand-new-tool", "detect"); ok {
		t.Fatal("Lookup of an unknown pair must report ok=false")
	}
}

func TestClassifyCaseInsensitive(t *testing.T) {
	if Classify("SQLMap", "DUMP") != ReadWrite {
		t.Fatal("Classify must be case-insensitive")
	}
	if Classify("  nuclei  ", "  detect ") != Read {
		t.Fatal("Classify must trim whitespace")
	}
}

func TestStoredXSSIsReadWrite(t *testing.T) {
	if !IsStoredXSS("xss", "stored-probe") || !IsStoredXSS("dalfox", "stored") {
		t.Fatal("stored-XSS probes must be identified as stored")
	}
	if IsStoredXSS("xss", "reflected-probe") {
		t.Fatal("reflected XSS must not be identified as stored")
	}
	if Classify("xss", "stored-probe") != ReadWrite {
		t.Fatal("stored-XSS probe must classify Read/write: persistence is the effect")
	}
}

func TestSQLMapLevelClassification(t *testing.T) {
	if ClassifySQLMapLevel(1) != Read || ClassifySQLMapLevel(2) != Read {
		t.Fatal("sqlmap level <= 2 must stay Read (DESIGN.md §5 S2)")
	}
	if ClassifySQLMapLevel(3) != ReadWrite || ClassifySQLMapLevel(5) != ReadWrite {
		t.Fatal("sqlmap level >= 3 must be Read/write (heavy time-based probes)")
	}
	if ClassifySQLMapLevel(0) != ReadWrite {
		t.Fatal("sqlmap level 0 must fail closed to Read/write")
	}
	if ClassifySQLMapRisk(2) != Read || ClassifySQLMapRisk(3) != ReadWrite {
		t.Fatal("sqlmap risk classification must match level")
	}
}

func TestOperationsListCoversTable(t *testing.T) {
	ops := Operations()
	if len(ops) == 0 {
		t.Fatal("Operations() must not be empty")
	}
	seen := map[string]bool{}
	for _, op := range ops {
		k := op.Tool + ":" + op.Name
		if seen[k] {
			t.Fatalf("duplicate operation in list: %s", k)
		}
		seen[k] = true
		if op.Effect == "" {
			t.Fatalf("operation %s has no plain-words effect", k)
		}
		if got := Classify(op.Tool, op.Name); got != op.Class {
			t.Fatalf("Operations() entry %s class %v != Classify %v", k, op.Class, got)
		}
	}
	// The list must be sorted by tool then operation.
	for i := 1; i < len(ops); i++ {
		if ops[i].Tool < ops[i-1].Tool || (ops[i].Tool == ops[i-1].Tool && ops[i].Name < ops[i-1].Name) {
			t.Fatal("Operations() must be sorted by tool then operation")
		}
	}
}
