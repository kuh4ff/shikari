package aiorch

// Provider adapters: reuse the existing config/abstraction,
// hardcode no key, store no key.
//
//   - LunaAdapter reuses the Luna config + state machine +
//     redaction gate + client (core/luna): the plan request
//     goes through Gate.Prepare scrubbing like every Luna
//     hook, Ask refuses unless the machine is READY (real
//     test-connection passed), and the key stays inside the
//     Luna client, never in this package.
//   - CoreAIAdapter reuses core/ai.Provider (env-only key:
//     SHIKARI_AI_API_KEY, provider/model/base from
//     SHIKARI_AI_* / config/ai.yaml, exactly as `shikari ai`
//     already resolves them).
//
// Both parse the reply with ParseResponse: strict JSON,
// unknown fields rejected. A reply that tries to smuggle an
// "approve":true / "scope":[...] / argv field is
// schema-invalid and the orchestrator falls back by name --
// the gate-bypass attempt fails at the schema, before any
// decision is even looked at.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"shikari/core/ai"
	"shikari/core/luna"
)

// ParseResponse strict-decodes one provider reply.
func ParseResponse(raw []byte) (Response, error) {
	text := strings.TrimSpace(string(raw))
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(strings.TrimSpace(text), "```")
	dec := json.NewDecoder(bytes.NewReader([]byte(strings.TrimSpace(text))))
	dec.DisallowUnknownFields()
	var resp Response
	if err := dec.Decode(&resp); err != nil {
		return Response{}, fmt.Errorf("schema: %w", err)
	}
	if dec.More() {
		return Response{}, fmt.Errorf("schema: trailing data after plan JSON")
	}
	for _, d := range resp.Decisions {
		if strings.TrimSpace(d.FlowID) == "" {
			return Response{}, fmt.Errorf("schema: decision with empty flow_id")
		}
	}
	return resp, nil
}

// LunaAdapter plans through the existing Luna client.
type LunaAdapter struct {
	Client *luna.Client
	Label  string // e.g. "luna/<model>"; never the endpoint key
}

func (a LunaAdapter) Name() string {
	if a.Label != "" {
		return a.Label
	}
	return "luna"
}

// Decide sends the typed, scrubbed request through the Luna
// gate. Request has no secret-bearing field; Gate.Prepare
// scrubs again as the safety net, same as every Luna hook.
func (a LunaAdapter) Decide(ctx context.Context, req Request) (Response, error) {
	raw, err := a.Client.Ask(ctx, "aiorch-plan", req)
	if err != nil {
		return Response{}, err
	}
	return ParseResponse(raw)
}

// CoreAIAdapter plans through core/ai.Provider (env-key
// providers: xingchi / agentrouter / openai-compatible).
type CoreAIAdapter struct {
	Provider ai.Provider
}

func (a CoreAIAdapter) Name() string { return a.Provider.Name() }

// Decide renders the request as one prompt. The request JSON
// is already scrubbed (signal attrs pass the Luna gate in
// buildRequest); the instruction names the exact schema.
func (a CoreAIAdapter) Decide(ctx context.Context, req Request) (Response, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("schema: marshal request: %w", err)
	}
	prompt := req.Instruction + "\n\nPlan request JSON:\n" + string(payload)
	type out struct {
		text string
		err  error
	}
	ch := make(chan out, 1)
	go func() {
		text, err := a.Provider.Complete(prompt)
		ch <- out{text, err}
	}()
	select {
	case <-ctx.Done():
		return Response{}, fmt.Errorf("timeout")
	case r := <-ch:
		if r.err != nil {
			return Response{}, r.err
		}
		return ParseResponse([]byte(r.text))
	}
}
