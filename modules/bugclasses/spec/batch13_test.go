package spec

import "testing"

func TestBatch13SortedAndTrunc(t *testing.T) {
	got := SortedChunkURLs(map[string]string{"b.js": "", "a.js": ""})
	if len(got) != 2 || got[0] != "a.js" {
		t.Fatalf("want sorted chunk urls, got %v", got)
	}
	if s := TruncProof("key=abcdefghijklmnopqrstuvwxyz0123456789ABCD end", 80); s == "key=abcdefghijklmnopqrstuvwxyz0123456789ABCD end" {
		t.Fatalf("want long token redacted, got %q", s)
	}
	if FormActionPath("https://x.test/upload/zip?a=1", "/p") != "/upload/zip" {
		t.Fatal("want action path extracted")
	}
	if Itoa(0) != "0" || Itoa(42) != "42" {
		t.Fatal("itoa broken")
	}
}
