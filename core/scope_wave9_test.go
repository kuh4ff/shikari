package core

import "testing"

func TestWave9WildcardScope(t *testing.T) {
	s := &Scope{Target: "example.com", InScope: []string{"*.example.com"}, OutOfScope: []string{"bad.example.com"}}
	if !s.HostAllowed("api.example.com") || !s.HostAllowed("deep.api.example.com") {
		t.Fatal("wildcard in_scope must allow subdomains")
	}
	if s.HostAllowed("bad.example.com") || s.HostAllowed("example.com.evil.com") || s.HostAllowed("notexample.com") {
		t.Fatal("wildcard must not over-allow / out_of_scope wins")
	}
}
