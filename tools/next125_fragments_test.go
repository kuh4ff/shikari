package tools

import (
	"reflect"
	"testing"
)

// NEXT125: sslscan/testssl require options BEFORE the target
// (sslscan prints help, testssl "Fatal error: URI comes last"
// when a strategy fragment lands after it -- proven live on the
// twin). Fragments insert before the trailing target for those
// tools; other tools keep append behaviour.
func TestNext125FragmentsTargetLast(t *testing.T) {
	got := ApplyFragments(
		[]string{"/x/sslscan", "--xml=/tmp/a.xml", "--no-colour", "--sleep=200", "localhost:9443"},
		[]string{"--show-certificate"})
	want := []string{"/x/sslscan", "--xml=/tmp/a.xml", "--no-colour", "--sleep=200", "--show-certificate", "localhost:9443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sslscan frags: got %v want %v", got, want)
	}
	got = ApplyFragments(
		[]string{"/x/testssl.sh", "--jsonfile", "/tmp/a.json", "--quiet", "--warnings", "batch", "https://localhost:9443/"},
		[]string{"-U"})
	want = []string{"/x/testssl.sh", "--jsonfile", "/tmp/a.json", "--quiet", "--warnings", "batch", "-U", "https://localhost:9443/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("testssl frags: got %v want %v", got, want)
	}
	// Args-without-binary shape (lt.argv + args runners):
	// tool named explicitly, fragments still before target.
	got = ApplyFragmentsFor("testssl",
		[]string{"--jsonfile", "/tmp/a.json", "--quiet", "--warnings", "batch", "https://localhost:9443/"},
		[]string{"-U", "--starttls", "smtp"})
	// --starttls pair dropped: STARTTLS fragment against an
	// https URI target is a wrong pairing (needs smtp host:port).
	want = []string{"--jsonfile", "/tmp/a.json", "--quiet", "--warnings", "batch", "-U", "https://localhost:9443/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("testssl args-only frags: got %v want %v", got, want)
	}
	// Negative control: other tools append as before.
	got = ApplyFragments([]string{"/x/httpx", "-u", "http://localhost/"}, []string{"-title"})
	want = []string{"/x/httpx", "-u", "http://localhost/", "-title"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("httpx frags changed: got %v want %v", got, want)
	}
}
