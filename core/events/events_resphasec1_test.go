// Resilience Phase C C1 test (DESIGN.md §6 C1): the
// proxy_rotated event builder (§1.6, the WAFBypass pattern).
package events

import "testing"

// TestProxyRotatedEventBuilder: the builder sets the type,
// the to-host as Item, "from -> to (reason, target-type)" as
// Detail, and the reason as Verdict. From/to are "" when
// direct is one side of the rotation.
func TestProxyRotatedEventBuilder(t *testing.T) {
	ev := ProxyRotated("proxy1.example.com:8080", "proxy2.example.com:8080", "rate-limit", "e-commerce")
	if ev.Type != TypeProxyRotated {
		t.Fatalf("Type = %q, want %q", ev.Type, TypeProxyRotated)
	}
	if ev.Item != "proxy2.example.com:8080" {
		t.Fatalf("Item = %q, want the to-host proxy2.example.com:8080", ev.Item)
	}
	if ev.Detail != "proxy1.example.com:8080 -> proxy2.example.com:8080 (rate-limit, e-commerce)" {
		t.Fatalf("Detail = %q, want \"proxy1.example.com:8080 -> proxy2.example.com:8080 (rate-limit, e-commerce)\"", ev.Detail)
	}
	if ev.Verdict != "rate-limit" {
		t.Fatalf("Verdict = %q, want rate-limit", ev.Verdict)
	}
	// Direct -> proxy: from is "".
	ev = ProxyRotated("", "proxy1.example.com:8080", "rotate-every", "unknown")
	if ev.Item != "proxy1.example.com:8080" {
		t.Fatalf("Item = %q, want the to-host proxy1.example.com:8080", ev.Item)
	}
	if ev.Detail != " -> proxy1.example.com:8080 (rotate-every, unknown)" {
		t.Fatalf("Detail = %q, want \" -> proxy1.example.com:8080 (rotate-every, unknown)\"", ev.Detail)
	}
	// Proxy -> direct: to is "" (Item empty, Detail keeps the from side).
	ev = ProxyRotated("proxy1.example.com:8080", "", "transport-error", "unknown")
	if ev.Item != "" {
		t.Fatalf("Item = %q, want empty (rotated to direct)", ev.Item)
	}
	if ev.Detail != "proxy1.example.com:8080 ->  (transport-error, unknown)" {
		t.Fatalf("Detail = %q, want \"proxy1.example.com:8080 ->  (transport-error, unknown)\"", ev.Detail)
	}
}
