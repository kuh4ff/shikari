package tabnabbing

import "testing"

func TestBatch15TabnabbingShapes(t *testing.T) {
	if got := findUnprotectedLinksForHost(`<a href="https://x.example/a" target="_blank">x</a>`, "x.example"); len(got) != 0 {
		t.Fatalf("same-host link must not fire: %v", got)
	}
	got := findUnprotectedLinks(`<a href="https://evil.example/x" target="_blank" rel="opener">x</a>`)
	if len(got) != 1 || got[0] != "opener: https://evil.example/x" {
		t.Fatalf("explicit opener missed: %v", got)
	}
	if got := findUnprotectedLinks(`<a href="https://evil.example/x" target="_blank" rel="noopeners">x</a>`); len(got) != 1 {
		t.Fatalf("rel=noopeners is not noopener: %v", got)
	}
	if got := findUnprotectedLinks(`<a href=https://evil.example/x target=_blank>x</a>`); len(got) != 1 {
		t.Fatalf("unquoted attrs missed: %v", got)
	}
	got = findUnprotectedLinks(`<a href="https://evil.example/x?token=SECRET" target="_blank">x</a>`)
	if len(got) != 1 || got[0] != "https://evil.example/x" {
		t.Fatalf("link query must be stripped: %v", got)
	}
}
