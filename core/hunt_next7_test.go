package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHuntNext7ArgvOutputFiles(t *testing.T) {
	dir := t.TempDir()
	whatweb := filepath.Join(dir, "multiflow-whatweb.out")
	if err := os.WriteFile(whatweb, []byte(`[{"target":"http://127.0.0.1"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		argv []string
		want int
	}{
		{[]string{"whatweb", "-a", "1", "--log-json=" + whatweb, "--quiet", "http://127.0.0.1"}, 31},
		{[]string{"nmap", "-Pn", "-sV", "-oX", "-", "127.0.0.1"}, 0},        // stdout, no file
		{[]string{"feroxbuster", "-o", whatweb, "--silent"}, 31},            // -o file
		{[]string{"sslscan", "--xml=" + whatweb, "127.0.0.1"}, 31},          // --xml=
		{[]string{"testssl", "--jsonfile", whatweb, "-h", "127.0.0.1"}, 31}, // --jsonfile
		{[]string{"getJS", "--url", "http://127.0.0.1", "--output", whatweb}, 31},
		{[]string{"kr", "brute", "-j", "1", "-w", whatweb}, 0}, // numeric -j + input -w never counted
	}
	for _, c := range cases {
		if got := ArgvOutputFileBytes(c.argv, dir); got != c.want {
			t.Fatalf("ArgvOutputFileBytes(%v) = %d, want %d", c.argv, got, c.want)
		}
	}
	// Relative output resolves against the run dir.
	rel := []string{"whatweb", "--log-json=multiflow-whatweb.out", "http://127.0.0.1"}
	if got := ArgvOutputFileBytes(rel, dir); got != 31 {
		t.Fatalf("relative output bytes = %d, want 31", got)
	}
}
