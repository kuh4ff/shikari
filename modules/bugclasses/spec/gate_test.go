package spec

import (
	"strings"
	"testing"
)

func TestGateDefaultsDeniedAndToggles(t *testing.T) {
	SetPayloadsApproved(false)
	if PayloadsApproved() {
		t.Fatal("gate must default denied")
	}
	SetPayloadsApproved(true)
	defer SetPayloadsApproved(false)
	if !PayloadsApproved() {
		t.Fatal("gate must report approved after set")
	}
}

func TestUniqueMarkerAndBuster(t *testing.T) {
	a, b := UniqueMarker(), UniqueMarker()
	if a == b || a == Marker {
		t.Fatalf("markers must be unique and not the fixed marker: %q %q", a, b)
	}
	u := CacheBusterURL("https://example.com/page?x=1", "tok123")
	if !strings.Contains(u, "shikari_cb=tok123") || !strings.Contains(u, "x=1") {
		t.Fatalf("buster URL wrong: %s", u)
	}
	if got := StripCacheBuster(u); strings.Contains(got, "shikari_cb") {
		t.Fatalf("strip failed: %s", got)
	}
}

func TestMaskSecretDoesNotLeakShortToken(t *testing.T) {
	m := MaskSecret("123456789")
	if strings.Contains(m, "3456") || strings.Contains(m, "6789") {
		t.Fatalf("mask leaks token body: %s", m)
	}
	if !strings.Contains(m, "len=9") {
		t.Fatalf("mask must carry length: %s", m)
	}
}

func TestSensitiveAuthParamAndLoginEndpoint(t *testing.T) {
	for _, p := range []string{"otp", "code", "token", "pin"} {
		if !IsSensitiveAuthParam(p) {
			t.Errorf("%s must be sensitive", p)
		}
	}
	if IsSensitiveAuthParam("password") || IsSensitiveAuthParam("q") {
		t.Error("password/q must not be in the never-probe set")
	}
	if !URLHasSensitiveAuthParam("https://example.com/verify?otp=123456") {
		t.Error("otp URL must be flagged")
	}
	if LoginEndpoint("/oauth/authorize") || LoginEndpoint("/author/jane") || LoginEndpoint("/auth/callback") {
		t.Error("oauth/author/callback must not be login endpoints")
	}
	if !LoginEndpoint("/api/login") || !LoginEndpoint("/signin") {
		t.Error("login/signin must match")
	}
}
