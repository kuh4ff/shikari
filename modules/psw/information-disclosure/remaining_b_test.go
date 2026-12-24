package infodisclosure

import "testing"

func TestRemainingBTiers(t *testing.T) {
	if sig, tier := detectDisclosureTier("docs: how to read a stack trace", ""); sig == "" || tier != "weak" {
		t.Fatalf("stack trace prose must be weak, got %q %q", sig, tier)
	}
	if _, tier := detectDisclosureTier("java.lang.Exception\n\tat com.app.Main.run(Main.java:42)", ""); tier != "strong" {
		t.Fatal("java frame must be strong")
	}
	if _, tier := detectDisclosureTier("SQLSTATE[42000] syntax error", ""); tier != "strong" {
		t.Fatal("SQLSTATE must be strong")
	}
	if sig, _ := detectDisclosureTier("panic: runtime error", ""); sig != "" {
		t.Fatal("panic prose without .go frame must not fire")
	}
}
