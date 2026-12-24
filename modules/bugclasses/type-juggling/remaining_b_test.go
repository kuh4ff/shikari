package typejuggling

import "testing"

func TestRemainingBLockoutAndLabelled(t *testing.T) {
	if !lockoutSignal(429, "") || !lockoutSignal(200, "Too many attempts") || lockoutSignal(401, "invalid") {
		t.Fatal("lockout signal wrong")
	}
	if jugglingDiff("failure", []string{"number0=success", "string0=locked"}) {
		t.Fatal("locked variant must be inconclusive")
	}
	if !jugglingDiff("failure", []string{"boolTrue=success", "string0=failure", "null=other"}) {
		t.Fatal("labelled diff missed")
	}
}
