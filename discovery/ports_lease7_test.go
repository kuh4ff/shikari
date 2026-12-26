package discovery

import (
	"os"
	"testing"
)

// Lease next7: /dev/stdin token stdin payload temp file
// se badalta hai (Windows par bhi wahi argv chale), payload
// byte-identical, cleanup file hata deta hai.
func TestMaterializeDevStdinLease7(t *testing.T) {
	args := []string{"-l", "/dev/stdin", "-https", "-t", "1"}
	out, stdin, cleanup, err := materializeDevStdin(args, "a.lab.example.test\n")
	if err != nil {
		t.Fatal(err)
	}
	if stdin != "" || out[1] == "/dev/stdin" {
		t.Fatalf("out=%v stdin=%q", out, stdin)
	}
	b, err := os.ReadFile(out[1])
	if err != nil || string(b) != "a.lab.example.test\n" {
		t.Fatalf("payload=%q err=%v", b, err)
	}
	cleanup()
	if _, err := os.Stat(out[1]); !os.IsNotExist(err) {
		t.Fatalf("cleanup ke baad file bachi: %v", err)
	}
	// Token na ho to argv/stdin waisa hi.
	out2, stdin2, cleanup2, err := materializeDevStdin(
		[]string{"-ssl", "-t", "1"}, "a.lab.example.test\n")
	defer cleanup2()
	if err != nil || stdin2 == "" || out2[0] != "-ssl" {
		t.Fatalf("no-token out=%v stdin=%q err=%v", out2, stdin2, err)
	}
}
