package ai

import (
	"errors"
	"strings"
	"testing"
)

// H defect 12: the AI OFF line must never leak the raw tunnel
// hostname or a raw DNS/transport error to the user.
func TestWave2QProbeReasonSanitizes(t *testing.T) {
	dns := errors.New(`agentrouter: responses request failed: Post "https://alarm-pour-impacts-numerous.trycloudflare.com/v1/responses": dial tcp: lookup alarm-pour-impacts-numerous.trycloudflare.com: no such host; chat_completions request failed: Post "https://alarm-pour-impacts-numerous.trycloudflare.com/v1/chat/completions": dial tcp: lookup alarm-pour-impacts-numerous.trycloudflare.com: no such host`)
	got := probeReason(dns)
	if strings.Contains(got, "trycloudflare") || strings.Contains(got, "alarm-pour") || strings.Contains(got, "dial tcp") {
		t.Fatalf("probeReason leaked raw transport error: %q", got)
	}
	if !strings.Contains(got, "DNS") {
		t.Fatalf("probeReason should name the DNS failure class: %q", got)
	}
	httpErr := errors.New("agentrouter: responses HTTP 401; chat_completions HTTP 401")
	if got := probeReason(httpErr); !strings.Contains(got, "HTTP 401") {
		t.Fatalf("probeReason must keep HTTP status: %q", got)
	}
	generic := errors.New(`Post "https://secret-host.example/v1": connection refused`)
	got = probeReason(generic)
	if strings.Contains(got, "secret-host") {
		t.Fatalf("probeReason leaked host: %q", got)
	}
}
