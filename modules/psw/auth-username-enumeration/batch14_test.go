package userenum

import "testing"

func TestBatch14DetectBothHalves(t *testing.T) {
	if detectEnumeration(401, "incorrect password - user not found help", 404, "user not found") {
		t.Fatal("known body carrying both phrases is page text, not a leak")
	}
	if detectEnumeration(401, "incorrect password", 404, "user not found; incorrect password") {
		t.Fatal("unknown body carrying both phrases must not fire")
	}
	if unknownFor("own@example.com") != "shikari-unknown-7x9q@example.invalid" {
		t.Fatal("unknown user must be format-matched for email accounts")
	}
}
