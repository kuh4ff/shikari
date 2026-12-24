package jwtheader

import (
	"encoding/base64"
	"strings"
	"testing"
)

func mkJWT(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".eyJzdWIiOiIxIn0.sig"
}

func TestBatch15JWTHeaderShapes(t *testing.T) {
	if got := detectJWTHeader(mkJWT(`{"alg":"RS256","jwk":{"kty":"RSA"}}`)); !strings.HasPrefix(got, "jwk=") {
		t.Fatalf("embedded jwk missed: %q", got)
	}
	if got := detectJWTHeader(mkJWT(`{"alg":"RS256","x5c":["MIIB"]}`)); !strings.HasPrefix(got, "x5c=") {
		t.Fatalf("embedded x5c missed: %q", got)
	}
	if got := detectJWTHeader(mkJWT(`{"jku":"https://evil.example/k.json"}`)); got != "" {
		t.Fatalf("no-alg header must not fire: %q", got)
	}
	if got := detectJWTHeader(mkJWT(`{"alg":"RS256","kid":"key/2024-01"}`)); got != "" {
		t.Fatalf("namespaced kid must not fire: %q", got)
	}
	got := detectJWTHeader(mkJWT(`{"alg":"RS256","kid":"../../etc/passwd"}`))
	if !strings.HasPrefix(got, "kid=") || strings.Contains(got, "passwd") {
		t.Fatalf("traversal kid must fire masked: %q", got)
	}
	got = detectJWTHeader(mkJWT(`{"alg":"RS256","jku":"https://evil.example/k.json?token=SECRET"}`))
	if strings.Contains(got, "SECRET") {
		t.Fatalf("jku query leaked: %q", got)
	}
}
