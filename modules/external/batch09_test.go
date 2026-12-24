package external

import (
	"os"
	"path/filepath"
	"testing"
)

// Batch09: x8 real output, nosqli weak verdict, gf native match
// (live lab 16 Dec 2026).
func TestBatch09X8NosqliGF(t *testing.T) {
	found := parseX8Output("urls: http://h/search?q=x\ndebug: page 143 -> 177 (-1,1 +1,1)\nadmin=true: page 143 -> 160 (-1,1 +1,1)\n\nGET http://h/search?q=x % debug, admin=true\n")
	if len(found) != 2 || found[0] != "debug" || found[1] != "admin" {
		t.Fatalf("parseX8Output=%v", found)
	}
	ok, detail, err := parseNosqli("Found Get Parameter NoSQL Injection:\n\tURL: http://h/search?q=x\n")
	if err != nil || ok {
		t.Fatalf("weak nosqli must not confirm: %v %s %v", ok, detail, err)
	}
	ok, _, err = parseNosqli("Found Boolean based NoSQL Injection:\n\tURL: http://h/item?id=1\n")
	if err != nil || !ok {
		t.Fatalf("boolean nosqli must confirm: %v %v", ok, err)
	}
	ok, _, err = parseNosqli("Found Error based NoSQL Injection:\n\tURL: http://h/item?id=1\n")
	if err != nil || ok {
		t.Fatalf("error-based alone is a hint, not confirmation: %v %v", ok, err)
	}
	// gf native fallback: pattern file in a temp HOME.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gf"), 0o755); err != nil {
		t.Fatal(err)
	}
	pat := `{"flags":"-iE","patterns":["q=","id="]}`
	if err := os.WriteFile(filepath.Join(home, ".gf", "xss.json"), []byte(pat), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	matched, err := gfNativeMatch("xss", []string{"https://h/search?q=1", "https://h/about", "https://h/item?ID=2"})
	if err != nil || len(matched) != 2 {
		t.Fatalf("gfNativeMatch=%v %v", matched, err)
	}
	if got := parseGF([]byte("noise\nhttps://h/a?q=1\n")); len(got) != 1 {
		t.Fatalf("parseGF noise drop: %v", got)
	}
}
