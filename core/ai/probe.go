// AI liveness probe (plan/81): one honest line about whether a
// model call actually works right now. "AI: ON" is printed ONLY
// when a real Complete call succeeds; anything else is OFF with
// the exact measured reason (no key, unknown provider, gateway
// HTTP status, timeout). The key is never printed, never logged,
// and never leaves the process — only its presence is reported.
// The deterministic rule engine + lexical RAG is the fallback
// that actually runs when the probe is OFF, and is named as such
// by every caller.
package ai

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// ProbeTimeout bounds one probe call. Complete itself times out
// at 30s per route (AgentRouter tries two routes); the probe
// abandons the attempt at this deadline and reports a timeout
// rather than blocking a TUI start for a minute.
const ProbeTimeout = 20 * time.Second

// ProbeResult is one liveness probe outcome.
type ProbeResult struct {
	Provider   string // "xingchi" or "agentrouter" (env, default xingchi)
	Model      string // model that would be called
	KeyPresent bool   // SHIKARI_AI_API_KEY is set (value never shown)
	On         bool   // true ONLY when a real model call succeeded
	Reason     string // exact reason when Off, "" when On
}

// FallbackLine is the fallback every surface names when AI is OFF.
const FallbackLine = "fallback: deterministic rule engine + lexical RAG"

// Line renders the one-line honest status: "AI: ON —
// xingchi/gpt-6.1-sol" or "AI: OFF — <reason>. <fallback>".
func (r ProbeResult) Line() string {
	if r.On {
		return fmt.Sprintf("AI: ON — %s/%s", r.Provider, r.Model)
	}
	return fmt.Sprintf("AI: OFF — %s. %s.", r.Reason, FallbackLine)
}

var httpStatusRe = regexp.MustCompile(`HTTP (\d+)`)

// probeReason turns a provider error into the short measured
// reason: gateway HTTP status(es) only, never a body, never the
// key. "xingchi: HTTP 403" -> "gateway HTTP 403";
// "agentrouter: responses HTTP 401; chat_completions HTTP 401" ->
// "gateway responses HTTP 401; chat_completions HTTP 401".
func probeReason(err error) string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "xingchi: ")
	msg = strings.TrimPrefix(msg, "agentrouter: ")
	msg = strings.TrimPrefix(msg, "openai-compatible: ")
	if httpStatusRe.MatchString(msg) {
		// HTTP status text carries no host, URL or key.
		return "gateway " + msg
	}
	// Transport errors embed the raw gateway/tunnel hostname and
	// URL (H defect 12) - classify, never echo.
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "dns"):
		return "gateway unreachable (DNS lookup failed - the configured AI endpoint does not resolve)"
	case strings.Contains(lower, "connection refused"):
		return "gateway unreachable (connection refused)"
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "gateway unreachable (request timed out)"
	case strings.Contains(lower, "tls") || strings.Contains(lower, "certificate"):
		return "gateway unreachable (TLS handshake failed)"
	default:
		return "model call failed (gateway error - run `shikari ai status` after checking config/ai.yaml)"
	}
}

// Probe runs one live model call ("Reply with the single word OK
// and nothing else.") and reports whether it succeeded. It never
// prints or returns the key. A missing key, an unknown provider,
// a gateway failure, or a timeout all report OFF with the reason.
func Probe() ProbeResult {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv(EnvProvider)))
	if provider == "" {
		provider = "xingchi"
	}
	key := strings.TrimSpace(os.Getenv(EnvAPIKey))
	if key == "" {
		return ProbeResult{Provider: provider, Model: defaultModelFor(provider),
			Reason: "no key (SHIKARI_AI_API_KEY unset)"}
	}
	prov, _, err := NewProviderFromEnv()
	if err != nil {
		return ProbeResult{Provider: provider, Model: defaultModelFor(provider),
			KeyPresent: true, Reason: err.Error()}
	}
	model := defaultModelFor(provider)
	if m := strings.TrimSpace(os.Getenv(EnvModel)); m != "" {
		model = m
	}
	done := make(chan error, 1)
	go func() {
		_, err := prov.Complete("Reply with the single word OK and nothing else.")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return ProbeResult{Provider: provider, Model: model, KeyPresent: true,
				Reason: probeReason(err)}
		}
		return ProbeResult{Provider: provider, Model: model, KeyPresent: true, On: true}
	case <-time.After(ProbeTimeout):
		return ProbeResult{Provider: provider, Model: model, KeyPresent: true,
			Reason: fmt.Sprintf("probe timed out after %ds (gateway unreachable or too slow)", int(ProbeTimeout/time.Second))}
	}
}

func defaultModelFor(provider string) string {
	if provider == "agentrouter" {
		return DefaultAgentRouterModel
	}
	return DefaultModel
}

// ProbeWith runs one live model call with explicit values (F4,
// 3 Dec 2026): the :ai setup dialog's test seam. It shares Probe's
// contract — a real Complete call must succeed for On — but never
// reads the environment and never persists anything. An unknown
// provider is an OFF reason, never a silent default. The key is
// never printed, logged or returned.
func ProbeWith(key, provider, model, baseURL string) ProbeResult {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "xingchi"
	}
	if strings.TrimSpace(key) == "" {
		return ProbeResult{Provider: provider, Model: defaultModelFor(provider),
			Reason: "no key (paste an API key first)"}
	}
	var prov Provider
	switch provider {
	case "xingchi":
		prov = NewXingchiProvider(key, baseURL, model)
	case "agentrouter":
		prov = NewAgentRouterProvider(key, baseURL, model)
	case "openai", "openai-compatible", "custom":
		provider = "openai-compatible"
		if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(model) == "" {
			return ProbeResult{Provider: provider, Model: model, KeyPresent: true,
				Reason: "openai-compatible provider needs a base URL and model"}
		}
		prov = NewOpenAICompatibleProvider(key, baseURL, model)
	default:
		return ProbeResult{Provider: provider, Model: defaultModelFor(provider),
			KeyPresent: true, Reason: fmt.Sprintf("unknown provider %q (want xingchi, agentrouter or openai-compatible)", provider)}
	}
	if model == "" {
		model = defaultModelFor(provider)
	}
	done := make(chan error, 1)
	go func() {
		_, err := prov.Complete("Reply with the single word OK and nothing else.")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return ProbeResult{Provider: provider, Model: model, KeyPresent: true, Reason: probeReason(err)}
		}
		return ProbeResult{Provider: provider, Model: model, KeyPresent: true, On: true}
	case <-time.After(ProbeTimeout):
		return ProbeResult{Provider: provider, Model: model, KeyPresent: true,
			Reason: fmt.Sprintf("probe timed out after %ds (gateway unreachable or too slow)", int(ProbeTimeout/time.Second))}
	}
}
