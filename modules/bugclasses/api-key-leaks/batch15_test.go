package apikeyleaks

import "testing"

func TestBatch15ScanKeysDedupAndShapes(t *testing.T) {
	// Same secret via named + generic pattern = one hit.
	hits := scanKeys(`apiKey = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz012345"`)
	if len(hits) != 1 || hits[0].Pattern != "openai-sk" {
		t.Fatalf("dedup by sample failed: %+v", hits)
	}
	if hits := scanKeys("const k = \"sk_live_" + "AbCdEfGhIjKlMnOpQrStUv\";"); len(hits) != 1 {
		t.Fatalf("stripe shape missed: %+v", hits)
	}
	if hits := scanKeys("-----BEGIN PRIVATE KEY-----"); len(hits) != 1 {
		t.Fatalf("private key block missed: %+v", hits)
	}
	if hits := scanKeys(`apiKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`); len(hits) != 0 {
		t.Fatalf("low-diversity fixture must not fire: %+v", hits)
	}
}
