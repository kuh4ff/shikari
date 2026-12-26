package discovery

import (
	"testing"

	"shikari/tools"
)

func TestHuntNext7SurfaceNA(t *testing.T) {
	cases := []struct {
		tool string
		in   tools.FlowArgvInput
		host string
		na   bool
	}{
		{"findomain", tools.FlowArgvInput{Target: "127.0.0.1"}, "127.0.0.1", true},
		{"assetfinder", tools.FlowArgvInput{Target: "example.com"}, "example.com", false},
		{"whois", tools.FlowArgvInput{Target: "127.0.0.1"}, "127.0.0.1", true},
		{"whois", tools.FlowArgvInput{Target: "example.com"}, "example.com", false},
		{"sslscan", tools.FlowArgvInput{BaseURL: "http://127.0.0.1:12797"}, "127.0.0.1", true},
		{"sslscan", tools.FlowArgvInput{BaseURL: "http://example.com"}, "example.com", false}, // domain may terminate TLS on 443
		{"sslscan", tools.FlowArgvInput{BaseURL: "https://127.0.0.1:8443"}, "127.0.0.1", false},
		{"whatweb", tools.FlowArgvInput{BaseURL: "http://127.0.0.1:12797"}, "127.0.0.1", false},
	}
	for _, c := range cases {
		kind, _ := flowSurfaceNA(c.tool, c.in, c.host)
		if (kind != "") != c.na {
			t.Fatalf("flowSurfaceNA(%s,%s) kind=%q, want na=%v", c.tool, c.host, kind, c.na)
		}
	}
}
