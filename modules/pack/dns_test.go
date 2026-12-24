package pack

import (
	"errors"
	"net"
	"testing"
)

// plan/29 §2 — EV-H32-002 was a false positive: the "CNAME" was the
// hostname itself (Go returns the query name when no CNAME exists)
// and the host IS an *.azurewebsites.net hostname, not a customer
// alias. These tests stub the resolver (lookupCNAME/lookupHost)
// so every branch is provable without live DNS.

func stubResolver(t *testing.T, cname map[string]string, hostErr map[string]bool) {
	t.Helper()
	oldC, oldH := lookupCNAME, lookupHost
	lookupCNAME = func(name string) (string, error) {
		if c, ok := cname[name]; ok {
			return c, nil
		}
		return "", errors.New("no such host")
	}
	lookupHost = func(name string) ([]string, error) {
		if hostErr[name] {
			return nil, &net.DNSError{IsNotFound: true, Name: name}
		}
		return []string{"93.184.216.34"}, nil
	}
	t.Cleanup(func() { lookupCNAME, lookupHost = oldC, oldH })
}

func TestCheckDNSFalsePositiveShapes(t *testing.T) {
	// (a) Self-CNAME: no CNAME record, Go returns the query name.
	// (b) Queried host IS on a provider suffix.
	stubResolver(t,
		map[string]string{
			"api-escrower-backend-2026.azurewebsites.net": "api-escrower-backend-2026.azurewebsites.net.",
			"myapp.azurewebsites.net":                     "myapp.azurewebsites.net.",
		},
		map[string]bool{})
	got := CheckDNS([]string{
		"api-escrower-backend-2026.azurewebsites.net",
		"myapp.azurewebsites.net",
		"kuashal.tech",
	})
	if len(got) != 0 {
		t.Fatalf("want 0 dangling results for self-CNAME / provider-host shapes, got %+v", got)
	}
}

func TestCheckDNSRealDanglingAzure(t *testing.T) {
	// Customer subdomain CNAMEs at a deleted Azure app: target
	// does not resolve -> candidate, Unresolved=true.
	stubResolver(t,
		map[string]string{"api.example.com": "gone.azurewebsites.net."},
		map[string]bool{"gone.azurewebsites.net": true})
	got := CheckDNS([]string{"api.example.com"})
	if len(got) != 1 || got[0].Sub != "api.example.com" || got[0].CNAME != "gone.azurewebsites.net" || !got[0].Unresolved {
		t.Fatalf("want 1 unresolved dangling result, got %+v", got)
	}
}

func TestCheckDNSLiveAzureAppNotDangling(t *testing.T) {
	// Same alias shape, but the Azure app still exists (resolves):
	// a stopped app answers 403 "Web App - Unavailable", it is
	// not takeoverable. No candidate.
	stubResolver(t,
		map[string]string{"api.example.com": "live.azurewebsites.net."},
		map[string]bool{})
	if got := CheckDNS([]string{"api.example.com"}); len(got) != 0 {
		t.Fatalf("want 0 results for a resolving Azure target, got %+v", got)
	}
}

func TestCheckDNSSharedInfraSuffixKeepsCandidate(t *testing.T) {
	// github.io is shared infra that always resolves — resolution
	// proves nothing there, so the candidate stands on the CNAME
	// shape alone (takeover still NOT proven; claim attempt owed).
	stubResolver(t,
		map[string]string{"docs.example.com": "gone.github.io."},
		map[string]bool{})
	got := CheckDNS([]string{"docs.example.com"})
	if len(got) != 1 || got[0].CNAME != "gone.github.io" {
		t.Fatalf("want 1 result for github.io alias shape, got %+v", got)
	}
}

func TestCheckDNSNoCNAMEAndWrongSuffix(t *testing.T) {
	stubResolver(t,
		map[string]string{"cdn.example.com": "cdn.example.net."},
		map[string]bool{})
	if got := CheckDNS([]string{"cdn.example.com", "missing.example.com"}); len(got) != 0 {
		t.Fatalf("want 0 results for non-provider CNAME / lookup error, got %+v", got)
	}
}
