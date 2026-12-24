// Package burp implements Burp integration. Phase 0 ships HAR import
// only; live MCP calls land in Wave 2 (see plan/05-BURP-MCP.md).
// Burp is an accelerator, never a dependency.
package burp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// harFile is the minimal HAR shape we read.
type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

// ImportHAR reads a Burp-exported HAR file and returns the unique
// in-scope URLs it contains. Out-of-scope URLs are dropped, never
// imported. No request is sent by this function.
func ImportHAR(path string, allowedHosts []string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read HAR: %w", err)
	}
	var h harFile
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("parse HAR: %w", err)
	}
	allowed := map[string]bool{}
	for _, host := range allowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(host))] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range h.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.Host == "" {
			continue
		}
		if !allowed[strings.ToLower(u.Hostname())] {
			continue
		}
		if seen[e.Request.URL] {
			continue
		}
		seen[e.Request.URL] = true
		out = append(out, e.Request.URL)
	}
	return out, nil
}
