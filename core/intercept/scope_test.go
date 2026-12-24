package intercept

import (
	"testing"

	"shikari/core"
)

func testScope() *core.Scope {
	return &core.Scope{
		Target:          "127.0.0.1",
		InScope:         []string{"127.0.0.1"},
		RateLimitPerSec: 5,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		BlockedPaths:    []string{"/admin"},
	}
}

func TestDecideScopeInScope(t *testing.T) {
	d := DecideScope(testScope(), "127.0.0.1", "/api/item", "GET")
	if !d.Record || !d.Forward || d.Refuse {
		t.Errorf("in-scope: %+v, want Record+Forward, no Refuse", d)
	}
}

func TestDecideScopeOutOfScopeForwardsUnrecorded(t *testing.T) {
	d := DecideScope(testScope(), "evil.example.com", "/api/item", "GET")
	if d.Record {
		t.Error("out-of-scope: Record = true, want false")
	}
	if !d.Forward {
		t.Error("out-of-scope: Forward = false, want true (forward untouched)")
	}
	if d.Refuse {
		t.Error("out-of-scope: Refuse = true, want false")
	}
}

func TestDecideScopeBlockedPathRefuses(t *testing.T) {
	d := DecideScope(testScope(), "127.0.0.1", "/admin/users", "GET")
	if !d.Refuse {
		t.Error("blocked path: Refuse = false, want true")
	}
	if d.Record || d.Forward {
		t.Errorf("blocked path: Record=%v Forward=%v, want both false (no forward, no record)", d.Record, d.Forward)
	}
}

func TestDecideScopeNilScopeRecordsNothing(t *testing.T) {
	d := DecideScope(nil, "127.0.0.1", "/api/item", "GET")
	if d.Record {
		t.Error("nil scope: Record = true, want false (fail-closed recording)")
	}
	if !d.Forward {
		t.Error("nil scope: Forward = false, want true (browsing continues)")
	}
	if d.Refuse {
		t.Error("nil scope: Refuse = true, want false")
	}
}

func TestDecideScopeDisallowedMethodForwardsUnrecorded(t *testing.T) {
	d := DecideScope(testScope(), "127.0.0.1", "/api/item", "TRACE")
	if d.Record {
		t.Error("disallowed method: Record = true, want false")
	}
	if !d.Forward {
		t.Error("disallowed method: Forward = false, want true (forward untouched, not recorded)")
	}
}

func TestDecideScopeReasonsAreSet(t *testing.T) {
	for _, c := range []struct {
		name string
		d    ScopeDecision
	}{
		{"in-scope", DecideScope(testScope(), "127.0.0.1", "/api", "GET")},
		{"out-of-scope", DecideScope(testScope(), "other.example", "/api", "GET")},
		{"blocked", DecideScope(testScope(), "127.0.0.1", "/admin", "GET")},
		{"nil", DecideScope(nil, "127.0.0.1", "/api", "GET")},
	} {
		if c.d.Reason == "" {
			t.Errorf("%s: empty Reason", c.name)
		}
	}
}
