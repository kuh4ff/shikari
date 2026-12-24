package samesite

import "testing"

func TestBatch14SameSiteIssues(t *testing.T) {
	got := detectSameSiteIssues([]string{
		"session=samesite-none-value; Path=/",
		"auth_token=abc; Path=/; SameSite=None; Secure",
		"author_prefs=abc; Path=/",
		"csrf_token=abc; Path=/",
		"session2=abc; Path=/; SameSite=Lax",
	})
	if len(got) != 2 {
		t.Fatalf("want missing+none session findings, got %+v", got)
	}
	if got[0].Kind != "missing" || got[1].Kind != "none" {
		t.Fatalf("kinds wrong: %+v", got)
	}
}
