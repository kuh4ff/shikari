package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT138: apt-extract prefix me etc/searchsploit_rc hai par
// searchsploit sirf $HOME/.searchsploit_rc, /etc/searchsploit_rc
// ya script-dir .searchsploit_rc dekhta hai, aur rc ke andar
// path_array absolute /usr/share/exploitdb hai. Prefix install
// par har lookup exit 1 "Could not find: rc_file" (NEXT137
// journal searchsploit failed x3). fixPrefixSearchsploit rc ko
// prefix paths par rewrite kare aur script-dir rc bhi rakhe.
func TestFixPrefixSearchsploitNext138(t *testing.T) {
	root := t.TempDir()
	rc := "files_array+=(\"files_exploits.csv\")\n" +
		"path_array+=(\"/usr/share/exploitdb\")\n" +
		"path_array+=(\"/usr/share/exploitdb-papers\")\n"
	p := filepath.Join(root, "etc", "searchsploit_rc")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fixPrefixSearchsploit(root)
	for _, f := range []string{p, filepath.Join(root, "usr", "bin", ".searchsploit_rc")} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		s := string(data)
		if !strings.Contains(s, filepath.Join(root, "usr", "share", "exploitdb")) {
			t.Errorf("%s prefix exploitdb path missing: %q", f, s)
		}
		if strings.Contains(s, "path_array+=(\"/usr/share/exploitdb\")") ||
			strings.Contains(s, "path_array+=(\"/usr/share/exploitdb-papers\")") {
			t.Errorf("%s still absolute: %q", f, s)
		}
	}
	// Idempotent: dusri run root double na kare.
	fixPrefixSearchsploit(root)
	data, _ := os.ReadFile(p)
	if strings.Contains(string(data), root+root) {
		t.Errorf("doubled root: %q", string(data))
	}
}
