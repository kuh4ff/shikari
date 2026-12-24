package accounttakeover

import "testing"

// Batch11 BC02: generic token= (CSRF/session) is not a reset
// token; only reset-token-shaped fields are judged.
func TestBatch11ExtractTokensResetOnly(t *testing.T) {
	body := `{"csrf_token":"123456","token":"abcdef","reset_token":"654321"}`
	got := extractTokens(body)
	if len(got) != 1 || got[0] != "654321" {
		t.Fatalf("extractTokens=%v want only reset token", got)
	}
}
