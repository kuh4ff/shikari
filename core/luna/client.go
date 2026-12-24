package luna

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// OpenAI-compatible client (H7 transport). Any endpoint/key/model the
// user enters on the laptop works. Rules:
//
//   - Every payload arrives pre-scrubbed from the Gate; the client never
//     builds payloads itself and hooks never call the network directly.
//   - The key goes only in the Authorization header to the configured
//     endpoint; it is never logged, never in a payload, never rendered.
//   - Calls are async-friendly with a hard timeout and a small retry cap;
//     a Luna failure never blocks the hunt (deterministic mode).
//   - Errors are classified into short classes for the state machine;
//     raw error text (which could echo the endpoint or payload) is not
//     surfaced to screens/logs.

const (
	// DefaultTimeout caps one Luna call.
	DefaultTimeout = 20 * time.Second
	// MaxRetries caps retries on transient failures (429/5xx/network).
	MaxRetries = 2
	// MaxResponseBytes caps a Luna reply; bigger = schema-invalid.
	MaxResponseBytes = 256 * 1024
)

// ErrClass is the closed set of error classes shown in UNREACHABLE state.
type ErrClass string

const (
	ErrDNS      ErrClass = "dns"
	ErrTimeout  ErrClass = "timeout"
	ErrAuth     ErrClass = "auth"
	ErrRate429  ErrClass = "http-429"
	ErrServer   ErrClass = "http-5xx"
	ErrHTTP     ErrClass = "http-error"
	ErrSchema   ErrClass = "schema"
	ErrNetwork  ErrClass = "network"
	ErrNotReady ErrClass = "not-ready"
)

// CallError carries only the class; the wrapped cause stays internal.
type CallError struct {
	Class ErrClass
	cause error
}

func (e *CallError) Error() string { return "luna call failed: " + string(e.Class) }
func (e *CallError) Unwrap() error { return e.cause }

// ClassOf extracts the ErrClass from an error (ErrNetwork if unknown).
func ClassOf(err error) ErrClass {
	var ce *CallError
	if errors.As(err, &ce) {
		return ce.Class
	}
	return ErrNetwork
}

// Transport abstracts HTTP so tests use a mock Luna server (httptest)
// or a fake. Production uses http.DefaultTransport via NewClient.
type Transport interface {
	Do(req *http.Request) (*http.Response, error)
}

// Client talks to the configured Luna endpoint through the gate.
type Client struct {
	machine   *Machine
	gate      *Gate
	transport Transport
	timeout   time.Duration
	sleep     func(time.Duration)
}

// NewClient wires a client to the state machine and gate.
func NewClient(m *Machine, g *Gate) *Client {
	return &Client{machine: m, gate: g, transport: http.DefaultClient, timeout: DefaultTimeout, sleep: time.Sleep}
}

// WithTransport swaps the transport (tests / mock server).
func (c *Client) WithTransport(t Transport) *Client { c.transport = t; return c }

// chatRequest is the OpenAI-compatible wire shape. The user content is
// the gate-scrubbed hook payload JSON, verbatim.
type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

const systemPrompt = "You are Luna, an advisory assistant inside the SHIKARI security testing tool. " +
	"You only suggest; the deterministic engine decides. Never claim a finding is confirmed, " +
	"never set severity or CVSS, never approve exploitation, never widen scope. " +
	"Reply with JSON only, matching the schema in the user message."

// Ask sends one hook payload through the gate and returns Luna's raw
// JSON reply for the hook's schema parser. It refuses unless READY
// (TestConnection is the only call allowed while UNREACHABLE).
func (c *Client) Ask(ctx context.Context, hook string, payload any) ([]byte, error) {
	if c.machine.State() != StateReady {
		return nil, &CallError{Class: ErrNotReady}
	}
	return c.ask(ctx, hook, payload)
}

func (c *Client) ask(ctx context.Context, hook string, payload any) ([]byte, error) {
	scrubbed, err := c.gate.Prepare(hook, payload)
	if err != nil {
		return nil, &CallError{Class: ErrSchema, cause: err}
	}
	cfg := c.machine.rawConfig()
	body, err := json.Marshal(chatRequest{
		Model: cfg.Model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: string(scrubbed)},
		},
	})
	if err != nil {
		return nil, &CallError{Class: ErrSchema, cause: err}
	}
	url := strings.TrimRight(cfg.Endpoint, "/") + "/chat/completions"

	var lastErr error
	for attempt := 0; attempt <= MaxRetries; attempt++ {
		if attempt > 0 {
			c.sleep(time.Duration(attempt) * 500 * time.Millisecond)
		}
		out, retryable, err := c.doOnce(ctx, url, cfg.Key, body)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	// A failed live call demotes READY; the hunt continues regardless.
	c.machine.RecordCallFailure(string(ClassOf(lastErr)), time.Now())
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, url, key string, body []byte) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, false, &CallError{Class: ErrNetwork, cause: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := c.transport.Do(req)
	if err != nil {
		class := ErrNetwork
		msg := err.Error()
		switch {
		case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "Client.Timeout"):
			class = ErrTimeout
		case strings.Contains(msg, "no such host") || strings.Contains(msg, "DNS"):
			class = ErrDNS
		}
		return nil, true, &CallError{Class: class, cause: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, true, &CallError{Class: ErrNetwork, cause: err}
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, false, &CallError{Class: ErrAuth, cause: fmt.Errorf("status %d", resp.StatusCode)}
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, true, &CallError{Class: ErrRate429, cause: fmt.Errorf("status 429")}
	case resp.StatusCode >= 500:
		return nil, true, &CallError{Class: ErrServer, cause: fmt.Errorf("status %d", resp.StatusCode)}
	case resp.StatusCode != http.StatusOK:
		return nil, false, &CallError{Class: ErrHTTP, cause: fmt.Errorf("status %d", resp.StatusCode)}
	}
	if len(raw) > MaxResponseBytes {
		return nil, false, &CallError{Class: ErrSchema, cause: fmt.Errorf("response too large")}
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil || len(cr.Choices) == 0 {
		return nil, false, &CallError{Class: ErrSchema, cause: fmt.Errorf("no choices in reply")}
	}
	content := strings.TrimSpace(cr.Choices[0].Message.Content)
	// Tolerate a ```json fence; anything else must be bare JSON for the
	// hook parser, which rejects garbage wholesale.
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(strings.TrimSpace(content), "```")
	return []byte(strings.TrimSpace(content)), false, nil
}

// TestConnection sends a real minimal request through the gate and
// records the outcome in the state machine. PASS only on a real reply;
// this is the only road to READY. Allowed while UNREACHABLE/OFF-check:
// OFF and UNCONFIGURED refuse without touching the network.
func (c *Client) TestConnection(ctx context.Context) State {
	st := c.machine.State()
	if st == StateUnconfigured || st == StateOff {
		return st
	}
	_, err := c.ask(ctx, "H7-test", map[string]string{"ping": "reply with {\"ok\":true}"})
	if err != nil {
		// ask() already recorded the failure class.
		return c.machine.State()
	}
	return c.machine.RecordTest(true, "", time.Now())
}
