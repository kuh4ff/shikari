package ai

import (
	"strings"
	"testing"
)

// Plan/81: the AI probe is honest — ON only on a real success.
// With no key set there is no call at all, just OFF + reason.
func TestProbeNoKey(t *testing.T) {
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvProvider, "")
	r := Probe()
	if r.On {
		t.Fatal("probe with no key must be OFF")
	}
	if r.KeyPresent {
		t.Fatal("probe with no key must report KeyPresent=false")
	}
	if !strings.Contains(r.Reason, "no key") {
		t.Fatalf("reason must name the missing key, got %q", r.Reason)
	}
	if !strings.Contains(r.Line(), "AI: OFF") || !strings.Contains(r.Line(), "deterministic rule engine") {
		t.Fatalf("line must be the honest OFF line + fallback, got %q", r.Line())
	}
}

func TestProbeReason(t *testing.T) {
	if got := probeReason(errString("xingchi: HTTP 403")); got != "gateway HTTP 403" {
		t.Fatalf("xingchi 403 reason: got %q", got)
	}
	if got := probeReason(errString("agentrouter: responses HTTP 401; chat_completions HTTP 401")); got != "gateway responses HTTP 401; chat_completions HTTP 401" {
		t.Fatalf("agentrouter 401 reason: got %q", got)
	}
	if got := probeReason(errString("request failed: dial timeout")); !strings.Contains(got, "gateway unreachable (request timed out)") {
		t.Fatalf("timeout failure must be classified without echoing the raw error, got %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
