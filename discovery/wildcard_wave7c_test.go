package discovery

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"shikari/core"
)

func TestWave7CWildcardFilterProbeNames(t *testing.T) {
	old := wildcardResolverFactory
	defer func() { wildcardResolverFactory = old }()
	wildcardResolverFactory = func(s *core.Scope) *core.DNSResolver {
		r := core.NewDNSResolver(core.DNSConfig{Pin: true})
		r.LookupFunc = func(ctx context.Context, server, host string) ([]netip.Addr, error) {
			if host == "real.lab.test" {
				return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		}
		return r
	}
	s := &core.Scope{Target: "lab.test"}
	probe := map[string]bool{"lab.test": true, "real.lab.test": true, "fake.lab.test": true}
	kept, st := filterWildcardProbeNames(s, probe)
	if kept["fake.lab.test"] || !kept["real.lab.test"] || !kept["lab.test"] {
		t.Fatalf("kept=%v status=%+v", kept, st)
	}
	if !st.Ran || !strings.Contains(st.Note, "wildcard") {
		t.Fatalf("status=%+v", st)
	}
	t.Logf("status note=%q", st.Note)
}
