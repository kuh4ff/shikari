package main

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/sessions"
)

func TestBrowseAuthPlanGuards(t *testing.T) {
	s := &core.Scope{Target: "example.com", AllowedMethods: []string{"GET"}}
	bases := []string{"https://example.com/"}
	if plan, err := browseAuthPlan(nil, s, bases, ""); plan != nil || err != nil {
		t.Fatalf("plain browse must stay unauthenticated: %v %v", plan, err)
	}
	if _, err := browseAuthPlan([]string{"--auth-role", "test-a"}, s, bases, ""); err == nil ||
		!strings.Contains(err.Error(), "--own-account") {
		t.Fatalf("auth-role without attestation must refuse: %v", err)
	}
	if _, err := browseAuthPlan([]string{"--auth-role", "test-a", "--own-account"}, s, bases, "C:\\profile"); err == nil ||
		!strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("profile+auth-role must refuse: %v", err)
	}
	if _, err := browseAuthPlan([]string{"--own-account"}, s, bases, ""); err == nil {
		t.Fatal("own-account without role must refuse")
	}
}

func TestPickSessionForTarget(t *testing.T) {
	list := []sessions.Session{
		{Role: "test-a", Target: ""},
		{Role: "test-a", Target: "example.com"},
		{Role: "test-b", Target: "example.com"},
	}
	sess, ok := pickSessionForTarget(list, "test-a", "api.example.com")
	if !ok || sess.Target != "example.com" {
		t.Fatalf("parent binding pick=%+v ok=%v", sess, ok)
	}
	if _, ok := pickSessionForTarget(list, "test-c", "example.com"); ok {
		t.Fatal("unknown role must not pick")
	}
}
