package discovery

import "strings"

// DetectProtocol classifies an endpoint's protocol from its path (and,
// when available, JS hints). Default is "rest". Detection only upgrades
// on evidence — an unknown path stays "rest", never a guessed protocol.
// See plan/03-AUTH-PROTOCOL.md §2.
func DetectProtocol(path, jsHints string) string {
	p := strings.ToLower(path)
	h := strings.ToLower(jsHints)
	switch {
	case strings.Contains(p, "/graphql") || strings.Contains(h, "graphql"):
		return "graphql"
	case strings.Contains(p, "/ws") || strings.Contains(p, "/socket") ||
		strings.Contains(h, "new websocket") || strings.Contains(h, "wss://"):
		return "websocket"
	case strings.HasSuffix(p, ".proto") || strings.Contains(h, "grpc"):
		return "grpc"
	default:
		return "rest"
	}
}
