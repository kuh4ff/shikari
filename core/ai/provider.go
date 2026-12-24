package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Provider is a model backend. Complete returns advisory text only.
//
// The contract (plan/27):
//   - A provider never sees credentials and never returns them.
//   - Its output is always passed through the AI Firewall before
//     any use (see modelAssist in dag.go).
//   - A provider is used only when ai.enabled is true AND a key is
//     configured; otherwise the DAG runs on the deterministic rule
//     engine and never pretends a model answered.
type Provider interface {
	// Name identifies the backend, e.g. "xingchi/gpt-6.1-sol".
	Name() string
	// Complete asks the model for advisory text. It must never log
	// or return the API key, and its errors must not contain it.
	Complete(prompt string) (string, error)
}

// The API key reaches SHIKARI through the environment ONLY. It is
// never read from chat, memory, files, or flags, and never written
// to disk, logs, or reports.
const (
	EnvAPIKey   = "SHIKARI_AI_API_KEY"
	EnvModel    = "SHIKARI_AI_MODEL"
	EnvBaseURL  = "SHIKARI_AI_BASE_URL"
	EnvProvider = "SHIKARI_AI_PROVIDER"
)

// DefaultModel is the user's existing default route (verified in
// his OpenCode/Codex setup): Xingchi gpt-6.1-sol over the
// Responses API.
const DefaultModel = "gpt-6.1-sol"

// DefaultBaseURL is the Xingchi API host.
const DefaultBaseURL = "https://api.xingchiapi.com"

// AgentRouter defaults (user-provided 22 Nov 2026): his opencode
// config uses baseURL https://agentrouter.org/v1 with models
// deepseek-v4-flash (default) and glm-5.3 (fallback). SHIKARI
// stores the host root as the base — normalizeBaseURL strips a
// trailing /v1 so both spellings work — and appends /v1/... paths
// itself.
const (
	DefaultAgentRouterBaseURL = "https://agentrouter.org"
	DefaultAgentRouterModel   = "deepseek-v4-flash"
	AgentRouterFallbackModel  = "glm-5.3"
)

// normalizeBaseURL trims trailing slashes and one trailing /v1
// segment, so a base configured as ".../v1" (as in the user's
// opencode config) and one configured as the host root both yield
// the same request paths. Before this, a base ending in /v1 would
// have produced /v1/v1/responses.
func normalizeBaseURL(base string) string {
	base = strings.TrimSuffix(strings.TrimSpace(base), "/")
	base = strings.TrimSuffix(base, "/v1")
	return strings.TrimSuffix(base, "/")
}

// NewProviderFromEnv builds the configured provider from the
// environment only. SHIKARI_AI_PROVIDER selects the backend:
// "xingchi" (default) or "agentrouter". An unknown value is an
// error, never a silent default. It returns present=false when no
// key is set — the caller must fall back to the deterministic rule
// engine, never crash and never fake a model response.
func NewProviderFromEnv() (Provider, bool, error) {
	key := strings.TrimSpace(os.Getenv(EnvAPIKey))
	if key == "" {
		return nil, false, nil
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvProvider))) {
	case "", "xingchi":
		return NewXingchiProvider(key, os.Getenv(EnvBaseURL), os.Getenv(EnvModel)), true, nil
	case "agentrouter":
		return NewAgentRouterProvider(key, os.Getenv(EnvBaseURL), os.Getenv(EnvModel)), true, nil
	case "openai", "openai-compatible", "custom":
		// Generic OpenAI-compatible endpoint (any vendor or a
		// local loopback server). Base URL and model are required:
		// silently defaulting to another vendor's host/model would
		// send the key somewhere the user never named.
		if strings.TrimSpace(os.Getenv(EnvBaseURL)) == "" {
			return nil, false, fmt.Errorf("SHIKARI_AI_BASE_URL is required for the openai-compatible provider")
		}
		if strings.TrimSpace(os.Getenv(EnvModel)) == "" {
			return nil, false, fmt.Errorf("SHIKARI_AI_MODEL is required for the openai-compatible provider")
		}
		return NewOpenAICompatibleProvider(key, os.Getenv(EnvBaseURL), os.Getenv(EnvModel)), true, nil
	default:
		return nil, false, fmt.Errorf("unknown SHIKARI_AI_PROVIDER %q (want xingchi, agentrouter or openai-compatible)", os.Getenv(EnvProvider))
	}
}

// parseResponsesText extracts advisory text from an OpenAI
// Responses API payload: output[].content[].output_text, plus a
// top-level output_text fallback.
func parseResponsesText(data []byte) (string, error) {
	var payload responsesPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", fmt.Errorf("bad response JSON: %w", err)
	}
	var parts []string
	for _, item := range payload.Output {
		for _, c := range item.Content {
			if c.Type == "output_text" && c.Text != "" {
				parts = append(parts, c.Text)
			}
		}
	}
	if payload.OutputText != "" {
		parts = append(parts, payload.OutputText)
	}
	text := strings.TrimSpace(strings.Join(parts, "\n"))
	if text == "" {
		return "", fmt.Errorf("empty model response")
	}
	return text, nil
}

// AgentRouterProvider calls the AgentRouter gateway. It tries the
// Responses API first (POST {base}/v1/responses) and falls back
// ONCE to chat completions (POST {base}/v1/chat/completions) when
// Responses fails — a gateway may serve one shape and not the
// other. LastRoute reports which route the last successful call
// used ("responses" or "chat_completions", "" when the last call
// failed). Errors carry HTTP statuses only, never bodies, never
// the key.
type AgentRouterProvider struct {
	label     string
	apiKey    string
	baseURL   string
	model     string
	client    *http.Client
	lastRoute string
}

// NewAgentRouterProvider builds the provider. Empty baseURL/model
// fall back to the AgentRouter defaults. The key is held in memory
// only.
func NewAgentRouterProvider(apiKey, baseURL, model string) *AgentRouterProvider {
	if baseURL == "" {
		baseURL = DefaultAgentRouterBaseURL
	}
	if model == "" {
		model = DefaultAgentRouterModel
	}
	return &AgentRouterProvider{
		label:   "agentrouter",
		apiKey:  apiKey,
		baseURL: normalizeBaseURL(baseURL),
		model:   model,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

// Name implements Provider.
func (p *AgentRouterProvider) Name() string {
	label := p.label
	if label == "" {
		label = "agentrouter"
	}
	return label + "/" + p.model
}

// NewOpenAICompatibleProvider builds a provider for any
// OpenAI-compatible endpoint (Responses first, chat-completions
// fallback - the same two shapes). The label stays honest:
// Name() reports openai-compatible/<model>, never a vendor the
// user did not configure.
func NewOpenAICompatibleProvider(apiKey, baseURL, model string) *AgentRouterProvider {
	p := NewAgentRouterProvider(apiKey, baseURL, model)
	p.label = "openai-compatible"
	if baseURL != "" {
		p.baseURL = normalizeBaseURL(baseURL)
	}
	if model != "" {
		p.model = model
	}
	return p
}

// LastRoute reports the route of the last successful Complete
// call, or "" when the last call failed.
func (p *AgentRouterProvider) LastRoute() string { return p.lastRoute }

// postJSON posts a JSON body with Bearer auth and returns the
// status code and response body. Status errors are the caller's
// problem — this helper never wraps a body into an error.
func (p *AgentRouterProvider) postJSON(ctx context.Context, path string, body any) (int, []byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", p.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read failed: %w", err)
	}
	return resp.StatusCode, buf.Bytes(), nil
}

// chatPayload is the subset of an OpenAI chat-completions response
// we read: choices[0].message.content.
type chatPayload struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// parseChatText extracts advisory text from a chat-completions
// payload.
func parseChatText(data []byte) (string, error) {
	var payload chatPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", fmt.Errorf("bad response JSON: %w", err)
	}
	if len(payload.Choices) == 0 {
		return "", fmt.Errorf("empty model response")
	}
	text := strings.TrimSpace(payload.Choices[0].Message.Content)
	if text == "" {
		return "", fmt.Errorf("empty model response")
	}
	return text, nil
}

// completeResponses tries one Responses API call. The error is a
// short status-only description ("HTTP 401", "request failed: ...",
// "bad response JSON", "empty model response") — never a body,
// never the key.
func (p *AgentRouterProvider) completeResponses(prompt string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, data, err := p.postJSON(ctx, "/v1/responses", map[string]any{"model": p.model, "input": prompt})
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("HTTP %d", status)
	}
	return parseResponsesText(data)
}

// completeChat tries one chat-completions call. Same error contract
// as completeResponses.
func (p *AgentRouterProvider) completeChat(prompt string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, data, err := p.postJSON(ctx, "/v1/chat/completions", map[string]any{
		"model": p.model,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
		"max_tokens": 512,
	})
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("HTTP %d", status)
	}
	return parseChatText(data)
}

// Complete implements Provider: Responses first, one chat-completions
// fallback. When both routes fail the error names both statuses so
// the caller (and the live route matrix) can see exactly what the
// gateway did on each route.
func (p *AgentRouterProvider) Complete(prompt string) (string, error) {
	text, rerr := p.completeResponses(prompt)
	if rerr == nil {
		p.lastRoute = "responses"
		return text, nil
	}
	text, cerr := p.completeChat(prompt)
	if cerr == nil {
		p.lastRoute = "chat_completions"
		return text, nil
	}
	p.lastRoute = ""
	label := p.label
	if label == "" {
		label = "agentrouter"
	}
	return "", fmt.Errorf("%s: responses %v; chat_completions %v", label, rerr, cerr)
}

// XingchiProvider calls the Xingchi Responses API
// (POST {base}/v1/responses, OpenAI Responses shape) with model
// gpt-6.1-sol. One HTTP call per Complete; 30 s timeout.
type XingchiProvider struct {
	apiKey  string
	baseURL string
	model   string
	client  *http.Client
}

// NewXingchiProvider builds the provider. Empty baseURL/model fall
// back to the Xingchi defaults. The key is held in memory only.
func NewXingchiProvider(apiKey, baseURL, model string) *XingchiProvider {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if model == "" {
		model = DefaultModel
	}
	return &XingchiProvider{
		apiKey:  apiKey,
		baseURL: normalizeBaseURL(baseURL),
		model:   model,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

// Name implements Provider.
func (p *XingchiProvider) Name() string { return "xingchi/" + p.model }

// NewXingchiProviderFromEnv builds the provider from the
// environment only. It returns present=false when no key is set —
// the caller must fall back to the deterministic rule engine,
// never crash and never fake a model response.
func NewXingchiProviderFromEnv() (*XingchiProvider, bool, error) {
	key := strings.TrimSpace(os.Getenv(EnvAPIKey))
	if key == "" {
		return nil, false, nil
	}
	return NewXingchiProvider(key, os.Getenv(EnvBaseURL), os.Getenv(EnvModel)), true, nil
}

// responsesPayload is the subset of the OpenAI Responses API
// response we read: output[].content[].output_text, plus a
// top-level output_text fallback.
type responsesPayload struct {
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	OutputText string `json:"output_text"`
}

// Complete implements Provider.
func (p *XingchiProvider) Complete(prompt string) (string, error) {
	body, err := json.Marshal(map[string]any{"model": p.model, "input": prompt})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", p.baseURL+"/v1/responses", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("xingchi: request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Status only: the error body is never included, so a key
		// (or anything else sensitive) can never leak into logs.
		return "", fmt.Errorf("xingchi: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("xingchi: read failed: %w", err)
	}
	text, err := parseResponsesText(data)
	if err != nil {
		return "", fmt.Errorf("xingchi: %w", err)
	}
	return text, nil
}
