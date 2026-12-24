package pack

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/discovery"
)

// wsTestServer simulates a WS endpoint with three behaviours:
// /ws/{id} rejects the handshake with 401 — echoing the token in
// the body (reflection) and returning a SQL error body when the
// token contains a quote; /ws-accept upgrades (101) with a correct
// Sec-WebSocket-Accept.
func wsTestServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ws/", func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		// The SQL-error branch triggers only on a bare quote (the
		// sqli fixture's first line). A token that merely CONTAINS
		// a quote (e.g. an XSS payload) is echoed, so reflection
		// and error detection stay separable.
		if token == "'" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"You have an error in your SQL syntax near ''"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"error":"unauthorized","token":"%s"}`, token)
	})
	mux.HandleFunc("/ws-accept", func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + wsGUID))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = rw.Flush()
		// Read the close frame the prober must send, then stop.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		_, _ = bufio.NewReader(conn).Read(buf)
	})
	return httptest.NewServer(mux)
}

func TestProbeWSHandshakeReject(t *testing.T) {
	srv := wsTestServer()
	defer srv.Close()
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/ws/SHIKARI-PROBE?token=" + BaselineMarker
	status, _, body, err := ProbeWSHandshake(wsURL, 5*time.Second)
	if err != nil {
		t.Fatalf("handshake error: %v", err)
	}
	if status != 401 {
		t.Fatalf("status = %d, want 401", status)
	}
	if !strings.Contains(string(body), "unauthorized") {
		t.Fatalf("body = %q, want the error body", body)
	}
}

func TestProbeWSHandshakeAccept(t *testing.T) {
	srv := wsTestServer()
	defer srv.Close()
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/ws-accept?token=" + BaselineMarker
	status, headers, _, err := ProbeWSHandshake(wsURL, 5*time.Second)
	if err != nil {
		t.Fatalf("handshake error: %v", err)
	}
	if status != 101 {
		t.Fatalf("status = %d, want 101", status)
	}
	if headers.Get("Sec-WebSocket-Accept") == "" {
		t.Fatal("no Sec-WebSocket-Accept on a 101")
	}
}

func TestProbeWSHandshakeBadScheme(t *testing.T) {
	_, _, _, err := ProbeWSHandshake("http://127.0.0.1:9/ws", 2*time.Second)
	if err == nil {
		t.Fatal("expected an error for a non-ws URL")
	}
}

func TestWSProbeURL(t *testing.T) {
	ep := discovery.Endpoint{URL: "wss://api.example.com/api/v1/ws/{id}?token="}
	got := wsProbeURL(ep, "abc")
	want := "wss://api.example.com/api/v1/ws/SHIKARI-PROBE?token=abc"
	if got != want {
		t.Fatalf("wsProbeURL = %q, want %q", got, want)
	}
}

func TestRunWSProbe(t *testing.T) {
	srv := wsTestServer()
	defer srv.Close()
	vendor := fixtureVendor(t)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD"},
	}
	c := core.NewClient(scope)
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/ws/{id}?token="
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/api/v1/ws/{id}",
		URL: wsURL, Params: []string{"token"}, Source: "js-ws", Protocol: "websocket",
	})
	// An out-of-scope WS row must be skipped, not dialled.
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "evil.example.com", Method: "GET", Path: "/api/v1/ws/{id}",
		URL: "wss://evil.example.com/api/v1/ws/{id}?token=", Params: []string{"token"},
		Source: "js-ws", Protocol: "websocket",
	})

	cands, stats, skips := RunWSProbe(c, inv, scope, vendor, true)
	if stats.Points != 1 {
		t.Fatalf("points = %d, want 1", stats.Points)
	}
	if stats.PointsSkipped != 1 {
		t.Fatalf("skipped = %d, want 1 (out-of-scope host); skips = %v", stats.PointsSkipped, skips)
	}
	byModule := map[string]int{}
	for _, cd := range cands {
		byModule[cd.Module]++
		// No payload content may leak into a candidate: a proof is
		// only a file:line ref + hash + param + evidence, so it
		// must not contain angle brackets at all.
		if strings.ContainsAny(cd.Proof, "<>") {
			t.Fatalf("candidate leaks payload content: %+v", cd)
		}
		if !strings.Contains(cd.Proof, "ws handshake token") {
			t.Fatalf("candidate proof lacks the ws handshake marker: %q", cd.Proof)
		}
	}
	// Fixture (plan/85: ProbeSample 5, magic-first): H16 x5
	// (2 vendored reflections + 3 magic reflections — the larger
	// magic-first sample sends more reflecting variants), sqli x1
	// (the "'" line errors).
	if byModule["ws_h16_payload"] != 5 || byModule["ws_inj_sqli"] != 1 {
		t.Fatalf("candidates by module = %v, want ws_h16_payload=5 ws_inj_sqli=1", byModule)
	}
	if stats.MagicPayloadsLoaded == 0 {
		t.Fatalf("want magic payloads loaded, got 0")
	}
	if stats.ProbesSent == 0 || stats.ProbesCapped {
		t.Fatalf("probes sent = %d, capped = %v", stats.ProbesSent, stats.ProbesCapped)
	}
}

func TestReconfirmWSPayloadCandidate(t *testing.T) {
	srv := wsTestServer()
	defer srv.Close()
	vendor := fixtureVendor(t)
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD"},
	}
	c := core.NewClient(scope)
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/ws/{id}?token="
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/api/v1/ws/{id}",
		URL: wsURL, Params: []string{"token"}, Source: "js-ws", Protocol: "websocket",
	})
	cands, _, _ := RunWSProbe(c, inv, scope, vendor, true)
	if len(cands) == 0 {
		t.Fatal("no candidates to reconfirm")
	}
	ok, note := ReconfirmWSPayloadCandidate(c, scope, cands[0], vendor)
	if !ok {
		t.Fatalf("reconfirm failed: %s (candidate %+v)", note, cands[0])
	}
}
