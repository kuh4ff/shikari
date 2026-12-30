package main

// NEXT138 whois -> org.terms-known signal producer.
// Discover whois runner discovery/whois.json me org field
// likhta hai, aur multiflow whois job bridge parse se org
// mint bhi karta hai -- par signal collection har checkpoint
// par dobara banti hai aur bridge mint usme carry nahi hota
// tha, isliye s3enum har checkpoint signal-absent raha
// (lab D proof). whatweb producer wala hi pattern: summary
// file se mint, org khali ho to kuch nahi.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
)

func multiflowWhoisSignals(runDir string, s *core.Scope) []multiflow.Signal {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whois.json"))
	if err != nil {
		return nil
	}
	var sum struct {
		Domains []struct {
			Domain string `json:"domain"`
			Org    string `json:"org"`
		} `json:"domains"`
	}
	if json.Unmarshal(data, &sum) != nil {
		return nil
	}
	var sigs []multiflow.Signal
	for _, d := range sum.Domains {
		org := strings.TrimSpace(d.Org)
		if org == "" {
			continue
		}
		target := strings.ToLower(strings.TrimSpace(d.Domain))
		if s != nil && s.Target != "" {
			target = s.Target
		}
		sigs = append(sigs, multiflow.Signal{
			Kind:        "org.terms-known",
			Target:      target,
			Fingerprint: multiflow.Fingerprint(target, "org.terms-known"),
			Attrs: map[string]string{
				"org": org, "domain": strings.ToLower(d.Domain),
				"source_tool": "whois", "via": "discovery/whois.json",
			},
		})
	}
	return sigs
}
