package core

import "testing"

// NEXT22: fabricated secondary bases carry seed scheme+port.
func TestOriginForHostNext22(t *testing.T) {
	s := &Scope{Target: "127.0.0.1", SeedOrigin: "http://127.0.0.1:12951"}
	if got := s.OriginForHost("127.0.0.1"); got != "http://127.0.0.1:12951" {
		t.Fatalf("seed host origin = %q", got)
	}
	if got := s.OriginForHost("API.127.0.0.1."); got != "http://api.127.0.0.1:12951" {
		t.Fatalf("sub host origin = %q (scheme+port must carry)", got)
	}
	bare := &Scope{Target: "example.com"}
	if got := bare.OriginForHost("api.example.com"); got != "https://api.example.com" {
		t.Fatalf("no-seed origin = %q", got)
	}
	httpNoPort := &Scope{Target: "example.com", SeedOrigin: "http://example.com"}
	if got := httpNoPort.OriginForHost("api.example.com"); got != "http://api.example.com" {
		t.Fatalf("http seed origin = %q", got)
	}
	if got := s.OriginForHost(""); got != "" {
		t.Fatalf("empty host = %q", got)
	}
	var nilScope *Scope
	if got := nilScope.OriginForHost("example.com"); got != "https://example.com" {
		t.Fatalf("nil scope origin = %q", got)
	}
}
