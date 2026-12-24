package discovery

import "testing"

func TestDetectProtocol(t *testing.T) {
	cases := []struct{ path, hints, want string }{
		{"/api/deals", "", "rest"},
		{"/graphql", "", "graphql"},
		{"/api/search", "graphql query", "graphql"},
		{"/ws/live", "", "websocket"},
		{"/api/stream", "new WebSocket(", "websocket"},
		{"/api/service.proto", "", "grpc"},
		{"/api/users", "", "rest"},
	}
	for _, c := range cases {
		if got := DetectProtocol(c.path, c.hints); got != c.want {
			t.Fatalf("DetectProtocol(%q,%q) = %q, want %q", c.path, c.hints, got, c.want)
		}
	}
}
