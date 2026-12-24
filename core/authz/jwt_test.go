package authz

// jwt_test.go — JWT manipulation tests (DESIGN §4.8).

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mustTestToken(t *testing.T) string {
	t.Helper()
	return signTestJWT(t, "test-secret", map[string]any{
		"sub": "A", "role": "user", "user_id": "1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
}

func decodePayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse payload: %v", err)
	}
	return m
}

func decodeHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse header: %v", err)
	}
	return m
}

func TestAlgNone(t *testing.T) {
	token := mustTestToken(t)
	none, err := AlgNone(token)
	if err != nil {
		t.Fatalf("AlgNone: %v", err)
	}
	if h := decodeHeader(t, none); h["alg"] != "none" {
		t.Errorf("alg-none header alg = %v, want none", h["alg"])
	}
	parts := strings.Split(none, ".")
	if len(parts) != 3 || parts[2] != "" {
		t.Errorf("alg-none token = %q, want an empty signature segment", none)
	}
	if decodePayload(t, none)["sub"] != "A" {
		t.Errorf("alg-none changed the payload")
	}
}

func TestWeakSecretSign(t *testing.T) {
	token := mustTestToken(t)
	forged, err := WeakSecretSign(token, "secret")
	if err != nil {
		t.Fatalf("WeakSecretSign: %v", err)
	}
	// The forged token must verify under HMAC-SHA256("secret").
	unsigned := strings.Join(strings.Split(forged, ".")[:2], ".")
	want := signHS256(unsigned, "secret")
	if got := strings.Split(forged, ".")[2]; got != want {
		t.Errorf("weak-secret signature mismatch: got %q, want %q", got, want)
	}
	// And must NOT verify under the real secret.
	if got := strings.Split(forged, ".")[2]; got == signHS256(unsigned, "test-secret") {
		t.Errorf("weak-secret forgery accidentally verifies under the real secret")
	}
}

func TestTamperClaim(t *testing.T) {
	token := mustTestToken(t)
	tampered, err := TamperClaim(token, "role", "admin")
	if err != nil {
		t.Fatalf("TamperClaim: %v", err)
	}
	if got := decodePayload(t, tampered)["role"]; got != "admin" {
		t.Errorf("tampered role = %v, want admin", got)
	}
	parts := strings.Split(tampered, ".")
	if parts[2] != "" {
		t.Errorf("tampered token keeps a signature — the signature must be dropped, not reused")
	}
	// Expiry extension moves exp ~1y out.
	future, err := TamperClaim(token, "exp", time.Now().Add(365*24*time.Hour).Unix())
	if err != nil {
		t.Fatalf("TamperClaim exp: %v", err)
	}
	exp, ok := decodePayload(t, future)["exp"].(float64)
	if !ok || exp < float64(time.Now().Add(300*24*time.Hour).Unix()) {
		t.Errorf("tampered exp = %v, want ~1y in the future", exp)
	}
}

func TestBuildJWTCases(t *testing.T) {
	token := mustTestToken(t)
	cases, err := BuildJWTCases(token, "shikari-test-app", "2")
	if err != nil {
		t.Fatalf("BuildJWTCases: %v", err)
	}
	kinds := map[string]int{}
	for _, c := range cases {
		kinds[c.Kind]++
		if c.Token == "" {
			t.Errorf("case %s has an empty token", c.Kind)
		}
		if !IsJWT(c.Token) && c.Kind != "alg-none" {
			// alg-none/claim-tamper tokens have an empty
			// signature segment, which IsJWT rejects (the
			// empty segment fails base64 decode) — they are
			// still three-segment tokens.
			if len(strings.Split(c.Token, ".")) != 3 {
				t.Errorf("case %s token is not 3 segments: %q", c.Kind, c.Token)
			}
		}
	}
	// 1 alg-none + 4 weak secrets (secret, password,
	// changeme, app name) + role + user swap + expiry = 8.
	if len(cases) != 8 {
		t.Errorf("JWT cases = %d (%v), want 8", len(cases), kinds)
	}
	if kinds["alg-none"] != 1 || kinds["weak-secret"] != 4 || kinds["claim-role"] != 1 || kinds["claim-user"] != 1 || kinds["claim-expiry"] != 1 {
		t.Errorf("JWT case kinds = %v, want 1 alg-none + 4 weak-secret + 1 role + 1 user + 1 expiry", kinds)
	}
	// No userID -> the swap case is omitted.
	cases2, err := BuildJWTCases(token, "shikari-test-app", "")
	if err != nil {
		t.Fatalf("BuildJWTCases (no user): %v", err)
	}
	if len(cases2) != 7 {
		t.Errorf("JWT cases without userID = %d, want 7", len(cases2))
	}
	// Non-JWT input is an error, never a case.
	if _, err := BuildJWTCases("not-a-jwt", "app", ""); err == nil {
		t.Errorf("BuildJWTCases accepted a non-JWT")
	}
}

func TestKidX5UIsManualOnly(t *testing.T) {
	mc := BuildKidX5UManualCase()
	if mc.Kind != "kid/x5u-confusion" {
		t.Errorf("manual case kind = %q, want kid/x5u-confusion", mc.Kind)
	}
	if !strings.Contains(strings.ToLower(mc.Description), "never auto-fired") {
		t.Errorf("manual case does not say it is never auto-fired: %q", mc.Description)
	}
	if mc.Steps == "" {
		t.Errorf("manual case has no steps for the operator")
	}
	// There is deliberately no function that fires a kid/x5u
	// request: the case is recorded, the user runs it by hand.
}

func TestIsJWT(t *testing.T) {
	if !IsJWT(mustTestToken(t)) {
		t.Errorf("IsJWT rejects a real HS256 token")
	}
	for _, bad := range []string{"", "a.b", "a.b.c.d", "not a jwt", "a..c"} {
		if IsJWT(bad) {
			t.Errorf("IsJWT accepts %q", bad)
		}
	}
	if got := BearerToken("Bearer abc.def.ghi"); got != "abc.def.ghi" {
		t.Errorf("BearerToken = %q", got)
	}
	if got := BearerToken("Basic abc"); got != "" {
		t.Errorf("BearerToken of a Basic header = %q, want empty", got)
	}
}
