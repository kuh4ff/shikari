package burp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// MCPClient is a minimal JSON-RPC client for a local Burp MCP server.
// It has a 5s timeout: a hung Burp never hangs a hunt. When Burp is
// absent, every method returns an unavailable error and the caller
// falls back to HAR (see plan/05-BURP-MCP.md).
type MCPClient struct {
	Endpoint string
	HTTP     *http.Client
}

// NewMCPClient builds a client for a Burp MCP endpoint
// (default http://127.0.0.1:9876/mcp).
func NewMCPClient(endpoint string) *MCPClient {
	if endpoint == "" {
		endpoint = "http://127.0.0.1:9876/mcp"
	}
	return &MCPClient{Endpoint: endpoint, HTTP: &http.Client{Timeout: 5 * time.Second}}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
	ID      int    `json:"id"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// call performs one JSON-RPC call.
func (c *MCPClient) call(method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", Method: method, Params: params, ID: 1})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("burp MCP unavailable at %s: %w (HAR fallback)", c.Endpoint, err)
	}
	defer resp.Body.Close()
	var out rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("burp MCP bad response: %w", err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("burp MCP error %d: %s", out.Error.Code, out.Error.Message)
	}
	return out.Result, nil
}

// Ping handshakes with the Burp MCP server and returns its version
// string. Unavailable Burp → error, never a fake version.
func (c *MCPClient) Ping() (string, error) {
	raw, err := c.call("initialize", map[string]any{"protocolVersion": "2024-11-05"})
	if err != nil {
		return "", err
	}
	var res struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("burp MCP ping: %w", err)
	}
	if res.ServerInfo.Name == "" {
		return "burp-mcp (no serverInfo)", nil
	}
	return res.ServerInfo.Name + " " + res.ServerInfo.Version, nil
}

// ProxyHistory asks Burp for its proxy history (inventory source).
func (c *MCPClient) ProxyHistory() (json.RawMessage, error) {
	return c.call("proxy_history", nil)
}

// SendToRepeater sends a raw request to Burp Repeater for live viewing.
func (c *MCPClient) SendToRepeater(rawRequest string) (json.RawMessage, error) {
	return c.call("send_to_repeater", map[string]any{"request": rawRequest})
}
