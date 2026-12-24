package keys

import (
	"fmt"
	"os"
	"strings"
)

// Resolved is one credential resolution: the identity, the entry
// that won, and where it came from. Source is "store", "env",
// "missing" — or the tool-config label for the third leg
// ("wpscan-config", "pdcp-config", "uncover-config",
// "cloudlist-config", see ToolConfigSource); the same source
// column `keys list` shows. Batch 3 adds the tool-config leg in
// ToolConfigResolver; Store.Resolve itself stays store → env
// (Batch 1 contract, pinned by its tests).
type Resolved struct {
	Identity Identity
	Entry    Entry
	Source   string // store | env | wpscan-config | pdcp-config | uncover-config | cloudlist-config | missing
}

// Resolve implements the Batch 1 precedence (DESIGN §3.1):
// stored keys.yaml value wins over env var wins over the tool's
// own config file (Batch 3, ToolConfigResolver in toolconfig.go
// — this method stays store → env; the resolver wraps it and
// adds the third leg). A stored entry without material, or
// an env var that is empty or a placeholder, does not count —
// resolution falls through to the next source instead of
// returning a placeholder as a credential (the wpscan
// 401-on-placeholder lesson). A missing identity is an error;
// a present identity with no credential anywhere resolves to
// Source "missing", not an error — missing is a state.
func (st *Store) Resolve(id string) (Resolved, error) {
	ident, ok := Lookup(id)
	if !ok {
		return Resolved{}, fmt.Errorf("unknown credential identity %q (see `shikari keys list`)", id)
	}
	if e, found := st.Get(id); found && e.HasMaterial() {
		return Resolved{Identity: ident, Entry: *e, Source: "store"}, nil
	}
	if e, found := resolveEnv(ident); found {
		return Resolved{Identity: ident, Entry: e, Source: "env"}, nil
	}
	return Resolved{Identity: ident, Source: "missing"}, nil
}

// resolveEnv reads an identity's env vars. Single-token
// identities take the first non-empty, non-placeholder var.
// Pair identities need both halves from their two vars. A
// placeholder in env is ignored (falls through to missing), never
// returned as a credential.
func resolveEnv(ident Identity) (Entry, bool) {
	if len(ident.EnvVars) == 0 {
		return Entry{}, false
	}
	if ident.Pair {
		if len(ident.EnvVars) < 2 {
			return Entry{}, false
		}
		idVal := strings.TrimSpace(os.Getenv(ident.EnvVars[0]))
		secVal := strings.TrimSpace(os.Getenv(ident.EnvVars[1]))
		if idVal == "" || secVal == "" {
			return Entry{}, false
		}
		if LooksPlaceholder(idVal) || LooksPlaceholder(secVal) {
			return Entry{}, false
		}
		return Entry{ID: idVal, Secret: secVal}, true
	}
	for _, name := range ident.EnvVars {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" && !LooksPlaceholder(v) {
			return Entry{Value: v}, true
		}
	}
	return Entry{}, false
}
