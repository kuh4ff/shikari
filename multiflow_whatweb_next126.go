package main

// NEXT126 whatweb -> tech signal producer. Discover fingerprints
// every base with whatweb and writes discovery/whatweb.json
// (results[].base/tech/wordpress), and the external CMS runners
// gate on it directly -- but multiflow signal collection never
// read it, so tech:wordpress/tech:joomla stayed absent in hunt
// accounting even with the CMS surface live and fingerprinted.
// In-scope bases only; a clean base mints nothing; absent file
// mints nothing.

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
)

func multiflowWhatWebSignals(runDir string, s *core.Scope) []multiflow.Signal {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "whatweb.json"))
	if err != nil {
		return nil
	}
	var sum struct {
		Results []struct {
			Base      string   `json:"base"`
			Tech      []string `json:"tech"`
			WordPress bool     `json:"wordpress"`
		} `json:"results"`
	}
	if json.Unmarshal(data, &sum) != nil {
		return nil
	}
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	add := func(kind, host, tech string) {
		key := kind + "\x00" + host
		if seen[key] || host == "" {
			return
		}
		seen[key] = true
		sigs = append(sigs, multiflow.Signal{
			Kind: kind, Target: host,
			Fingerprint: multiflow.Fingerprint(host, kind),
			Attrs: map[string]string{
				"tech": strings.ToLower(strings.TrimSpace(tech)),
				"host": host, "source_tool": "whatweb",
				"via": "discovery/whatweb.json",
			},
		})
	}
	for _, r := range sum.Results {
		u, err := url.Parse(r.Base)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if s != nil && !s.HostAllowed(host) {
			continue
		}
		techs := r.Tech
		if r.WordPress {
			techs = append(techs, "WordPress")
		}
		for _, tech := range techs {
			for _, kind := range lane3TechKinds(tech) {
				add(kind, host, tech)
			}
			if known, ok := lane29TechKnown(tech); ok {
				add("tech.known", host, known)
			}
		}
	}
	return sigs
}
