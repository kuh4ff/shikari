package burp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPingSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"Burp MCP","version":"1.0"}}}`))
	}))
	defer srv.Close()
	c := NewMCPClient(srv.URL)
	v, err := c.Ping()
	if err != nil {
		t.Fatal(err)
	}
	if v != "Burp MCP 1.0" {
		t.Fatalf("want 'Burp MCP 1.0', got %q", v)
	}
}

func TestPingUnavailable(t *testing.T) {
	// Port 1 on localhost refuses fast; must error, never hang or fake.
	c := NewMCPClient("http://127.0.0.1:1/mcp")
	if _, err := c.Ping(); err == nil {
		t.Fatal("want error when Burp MCP is absent")
	}
}
