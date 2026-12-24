package auth

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func b64(m map[string]any) string {
	b, _ := json.Marshal(m)
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestDecodeValid(t *testing.T) {
	tok := b64(map[string]any{"alg": "HS256", "typ": "JWT"}) + "." +
		b64(map[string]any{"sub": "usera", "role": "user", "exp": float64(time.Now().Add(time.Hour).Unix())}) + ".sig"
	got, err := Decode(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got.Algorithm != "HS256" || !got.HasRoleClaim || got.Expired {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestDecodeExpiredAndAlgNone(t *testing.T) {
	tok := b64(map[string]any{"alg": "none"}) + "." +
		b64(map[string]any{"sub": "x", "exp": float64(time.Now().Add(-time.Hour).Unix())}) + "."
	got, err := Decode(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got.Algorithm != "none" || !got.Expired || got.HasRoleClaim {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestDecodeMalformed(t *testing.T) {
	if _, err := Decode("not-a-jwt"); err == nil {
		t.Fatal("want error for malformed token")
	}
	if _, err := Decode("a.b"); err == nil {
		t.Fatal("want error for 2-part token")
	}
}
