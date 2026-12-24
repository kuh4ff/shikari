package payloads

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture writes a fake payload file under dir (test-only markers,
// never real payloads) and returns its vendor-relative path.
func fixture(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSafeLinesKeptDestructiveDropped(t *testing.T) {
	dir := t.TempDir()
	fixture(t, dir, "XSS Injection/Intruders/xss_alert.txt",
		"SAFE_MARKER_ONE\n"+
			"DROP TABLE users\n"+
			"DELETE FROM accounts\n"+
			"http://127.0.0.1/admin\n"+
			"http://169.254.169.254/latest/meta-data/\n"+
			"SAFE_MARKER_TWO\n"+
			"# a comment line\n"+
			"\n"+
			"SAFE_MARKER_ONE\n") // duplicate: dedup keeps the first
	got, st, err := loadFiles("H16", "XSS Injection", "XSS Injection/Intruders",
		[]string{"xss_alert.txt"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 payloads kept, got %d: %+v", len(got), got)
	}
	if got[0].Text != "SAFE_MARKER_ONE" || got[1].Text != "SAFE_MARKER_TWO" {
		t.Fatalf("want the two safe markers, got %+v", got)
	}
	if st.LinesDroppedContent != 4 {
		t.Fatalf("want 4 lines dropped by content denylist, got %d (%+v)", st.LinesDroppedContent, st)
	}
	if st.LinesSkippedEmpty != 3 {
		t.Fatalf("want 3 skipped (comment + blank + trailing empty), got %d", st.LinesSkippedEmpty)
	}
	if got[0].SHA256 == "" || got[0].Line != 1 || got[0].File != "XSS Injection/Intruders/xss_alert.txt" {
		t.Fatalf("bad ref on first payload: %+v", got[0])
	}
}

func TestLoadNameRules(t *testing.T) {
	dir := t.TempDir()
	// .py file: never loaded (wrong extension).
	fixture(t, dir, "File Inclusion/Files/evil.py", "SAFE_MARKER_PY\n")
	// Destructive name: never loaded.
	fixture(t, dir, "XXE Injection/Files/billion_laughs.txt", "SAFE_MARKER_DOS\n")
	// Wrong subdir: never loaded.
	fixture(t, dir, "SQL Injection/Docs/readme.txt", "SAFE_MARKER_DOC\n")
	// Good file: loaded.
	fixture(t, dir, "SQL Injection/Intruder/good.txt", "SAFE_MARKER_GOOD\n")
	_, st, _ := loadFiles("sqli", "SQL Injection", "SQL Injection/Intruder",
		[]string{"good.txt"}, dir)
	if st.FilesLoaded != 1 {
		t.Fatalf("want 1 file loaded, got %+v", st)
	}
	// Name-rule checks go through loadFiles via the mapped list; test
	// the gate directly for the three bad files.
	for _, bad := range []string{
		"File Inclusion/Files/evil.py",
		"XXE Injection/Files/billion_laughs.txt",
		"SQL Injection/Docs/readme.txt",
	} {
		if nameAllowed(bad) {
			t.Fatalf("want nameAllowed(%q) == false", bad)
		}
	}
	if !nameAllowed("SQL Injection/Intruder/good.txt") {
		t.Fatal("want nameAllowed(good.txt) == true")
	}
	if !nameAllowed("XSS Injection/Intruders/xss_swf_fuzz.txt") {
		t.Fatal("want nameAllowed(.txt under Intruders) == true")
	}
}

func TestLoadUnmappedHunterErrors(t *testing.T) {
	if _, _, err := Load("H01", t.TempDir()); err == nil {
		t.Fatal("want error for unmapped hunter H01")
	}
	if _, _, err := LoadClass("xxe", t.TempDir()); err == nil {
		t.Fatal("want error for unmapped class xxe")
	}
}

func TestLoadExcludedCategoryRefused(t *testing.T) {
	_, st, err := loadFiles("H99", "Command Injection", "Command Injection/Intruder",
		[]string{"anything.txt"}, t.TempDir())
	if err == nil {
		t.Fatal("want error for excluded category")
	}
	if st.FilesExcluded != 1 {
		t.Fatalf("want 1 file excluded, got %+v", st)
	}
}

func TestLoadByRef(t *testing.T) {
	dir := t.TempDir()
	fixture(t, dir, "XSS Injection/Intruders/xss_alert.txt",
		"SAFE_MARKER_ONE\nDROP TABLE users\nSAFE_MARKER_TWO\n")
	p, err := LoadByRef(dir, "XSS Injection/Intruders/xss_alert.txt", 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Text != "SAFE_MARKER_ONE" || p.Line != 1 {
		t.Fatalf("bad payload by ref: %+v", p)
	}
	if _, err := LoadByRef(dir, "XSS Injection/Intruders/xss_alert.txt", 2); err == nil {
		t.Fatal("want error: line 2 is dropped by the content denylist")
	}
	if _, err := LoadByRef(dir, "XSS Injection/Intruders/xss_alert.txt", 99); err == nil {
		t.Fatal("want error: line 99 out of range")
	}
	if _, err := LoadByRef(dir, "File Inclusion/Files/evil.py", 1); err == nil {
		t.Fatal("want error: .py file is not loadable by ref")
	}
}

func TestLineAllowed(t *testing.T) {
	keep := []string{
		"SAFE_MARKER",
		"<script>alert(1);</script>", // ';' is ordinary JS: must NOT be dropped
		"http://example.com/?x=1",
		"{{7*7}}",
		"' OR '1'='1",
	}
	for _, l := range keep {
		if !lineAllowed(l) {
			t.Fatalf("want lineAllowed(%q) == true", l)
		}
	}
	drop := []string{
		"DROP TABLE users",
		"'; DELETE FROM t; --",
		"INTO OUTFILE '/tmp/x'",
		"http://localhost/admin",
		"http://172.17.0.1/",
		"http://192.168.1.1/",
		"{{config.__class__}}",
		"$(rm -rf /)",
		"a'; xp_cmdshell('id'); --",
		"php://filter/convert.base64-encode/resource=index.php",
	}
	for _, l := range drop {
		if lineAllowed(l) {
			t.Fatalf("want lineAllowed(%q) == false", l)
		}
	}
}

func TestVendorAvailable(t *testing.T) {
	if VendorAvailable(filepath.Join(t.TempDir(), "nope")) {
		t.Fatal("want false for missing dir")
	}
	if !VendorAvailable(t.TempDir()) {
		t.Fatal("want true for existing dir")
	}
}

var _ = strings.TrimSpace
