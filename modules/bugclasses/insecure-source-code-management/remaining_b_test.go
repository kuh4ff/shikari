package insecsrcmgmt

import "testing"

func TestRemainingBAnchoredMarkers(t *testing.T) {
	if markerFor("/.svn/entries", "<html>redirect dir</html>") {
		t.Fatal("svn substring FP")
	}
	if !markerFor("/.svn/entries", "12\ndir\n") {
		t.Fatal("svn shape missed")
	}
	if markerFor("/.env", "ONLY_ONE=1\n") {
		t.Fatal("single env line must not fire")
	}
	if severityFor("/.env", "DB_PASSWORD=x\nAPI_KEY=y\n") != "High" {
		t.Fatal("secret env must be High")
	}
	if markerFor("/.git/HEAD", "see ref: in prose") {
		t.Fatal("git HEAD prose FP")
	}
}
