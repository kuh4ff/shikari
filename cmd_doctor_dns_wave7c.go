package main

// Doctor DNS signal (wave7 Worker C): resolver selection,
// DoH, pinning and private-IP policy in one honest line.
// Without --probe it is config only (no network); with
// --probe it resolves example.com (benign, documentation
// domain) through the configured transport and reports the
// source, including any failover. IP rotation / evasion is
// not a feature: failover is ordered and reported.

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"shikari/core"
)

func dnsDoctorCheck(home string, probe bool) doctorCheck {
	var scope *core.Scope
	scopePath := filepath.Join(home, "config", "scope.yaml")
	if s, err := core.LoadScope(scopePath); err == nil {
		scope = s
	}
	cfg := core.DNSConfigFromScope(scope)
	if err := cfg.Validate(); err != nil {
		return doctorCheck{Name: "dns", Status: "FAIL",
			Detail: "resolver config invalid: " + core.Redact(err.Error()),
			Fix:    "fix dns_resolvers / doh_url in config/scope.yaml (or SHIKARI_DNS_RESOLVERS / SHIKARI_DOH_URL), then re-run `shikari doctor`"}
	}
	detail := cfg.Describe()
	if !cfg.Pin {
		return doctorCheck{Name: "dns", Status: "WARN",
			Detail: detail + " - DNS-rebinding pinning is off",
			Fix:    "unset SHIKARI_DNS_PIN (pinning is on by default) unless you are debugging resolution"}
	}
	if probe {
		r := core.NewDNSResolver(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		addrs, source, err := r.Resolve(ctx, "example.com")
		if err != nil {
			return doctorCheck{Name: "dns", Status: "FAIL",
				Detail: detail + "; probe example.com failed: " + core.Redact(err.Error()),
				Fix:    "check network / resolver choice; failover already tried every configured resolver in order"}
		}
		detail += fmt.Sprintf("; probe example.com -> %d address(es) via %s (failovers %d)", len(addrs), source, r.Stats().Failovers)
	}
	return doctorCheck{Name: "dns", Status: "PASS", Detail: detail}
}
