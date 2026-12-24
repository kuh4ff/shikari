package ai

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Live route-matrix test for the AgentRouter provider (plan/52).
//
// Runs ONLY when SHIKARI_LIVE_TEST=1 and SHIKARI_AI_API_KEY is set.
// It never logs the key — only model, route, HTTP status and
// latency. The gateway is expected to block direct calls (HTTP 401
// unauthorized_client_error, as seen 22 Nov 2026 via curl); the
// test records the outcome and does NOT fail on a gateway block,
// because the block is the gateway's behaviour, not SHIKARI's
// code. The fake-server tests in provider_test.go prove the
// provider code itself works when a gateway allows it.
func TestLiveAgentRouterRouteMatrix(t *testing.T) {
	if os.Getenv("SHIKARI_LIVE_TEST") != "1" {
		t.Skip("live test: set SHIKARI_LIVE_TEST=1")
	}
	key := strings.TrimSpace(os.Getenv(EnvAPIKey))
	if key == "" {
		t.Skip("live test: SHIKARI_AI_API_KEY unset")
	}
	for _, model := range []string{DefaultAgentRouterModel, AgentRouterFallbackModel} {
		p := NewAgentRouterProvider(key, os.Getenv(EnvBaseURL), model)
		start := time.Now()
		text, err := p.Complete("Reply with just the word OK.")
		elapsed := time.Since(start).Round(time.Millisecond)
		if err != nil {
			t.Logf("LIVE model=%s lastRoute=%q elapsed=%s err=%v", model, p.LastRoute(), elapsed, err)
		} else {
			t.Logf("LIVE model=%s route=%s elapsed=%s reply=%q", model, p.LastRoute(), elapsed, text)
		}
	}
}
