package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardAuthzLine returns the authz candidate segment
// from the dashboard parts, or "" when the model shows none.
func dashboardAuthzLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "authz:") {
			return p.label
		}
	}
	return ""
}

func TestAuthzStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardAuthzLine(t, m); got != "" {
		t.Errorf("authz line with no authz events = %q, want none (quiet-when-zero)", got)
	}
	if got := authzStatusLine(0); got != "" {
		t.Errorf("authzStatusLine(0) = %q, want empty", got)
	}
}

func TestAuthzStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.AuthzCandidate("GET /api/objects/1", []string{"A", "B"}, "bypassed", "replay/authz-test.json:req-1"))
	if got := dashboardAuthzLine(t, m); got != "authz: 1 candidates" {
		t.Errorf("authz line after 1 candidate = %q", got)
	}
	m.applyEvent(events.AuthzCandidate("GET /api/objects/2", []string{"A", "B"}, "needs-review", "replay/authz-test.json:req-2"))
	if got := dashboardAuthzLine(t, m); got != "authz: 2 candidates" {
		t.Errorf("authz line after 2 candidates = %q", got)
	}
	if got := authzStatusLine(3); got != "authz: 3 candidates" {
		t.Errorf("authzStatusLine(3) = %q", got)
	}
}

func TestAuthzCandidateDoesNotDisturbProxyLine(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.InterceptStarted("127.0.0.1:8080", "example.com", "0123456789abcdef"))
	m.applyEvent(events.AuthzCandidate("GET /api/objects/1", []string{"A", "B"}, "bypassed", "replay/authz-test.json:req-1"))
	if got := dashboardProxyLine(t, m); got != "proxy: listening 127.0.0.1:8080 · 0 recorded" {
		t.Errorf("proxy line after authz event = %q", got)
	}
	if got := dashboardAuthzLine(t, m); got != "authz: 1 candidates" {
		t.Errorf("authz line = %q", got)
	}
}
