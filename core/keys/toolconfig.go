// Tool-config credential sources (cred-lane Phase 2, Batch 3;
// DESIGN.md §3.1, PLAN.md Batch 3).
//
// The third leg of the resolution precedence — stored keys.yaml
// value > env var > the tool's own config file — for the tools
// whose upstream binary reads its own config file:
//
//   - wpscan:  ~/.config/wpscan/scan.yml or ~/.wpscan/scan.yml
//     (cli_options: api_token: <TOKEN>)
//   - pdcp:    ~/.config/projectdiscovery/pdcp.yaml
//     (api-key: <UUID> — the upstream PDCPCredentials yaml tag;
//     api_key: accepted as an alias)
//   - uncover: ~/.config/uncover/provider-config.yaml
//     (one section per provider, "- <value>" entries; censys
//     "- <id>:<secret>", fofa "- <email>:<key>")
//   - cloud:   ~/.config/cloudlist/provider-config.yaml
//     ("- provider: <name>" blocks + credential lines)
//
// Presence-only, exactly like the Batch 1/2 checks this
// replaces: a value counts when it is non-empty and not a
// placeholder (LooksPlaceholder). The value is never validated
// here — validity comes from Batch 1's live validators
// (pre-flight), not from re-reading config files. SHIKARI never
// writes these files: it reads them, and offers `keys import`
// to consolidate a value into keys.yaml.
//
// Credential VALUES leave this file only inside Entry/Resolved
// values — never printed, never logged. Callers that need the
// value (child-process env injection, `keys import`) pass it
// straight to that channel.
package keys

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ToolConfigSource returns the source label for the tool-config
// leg of an identity ("wpscan-config", "pdcp-config",
// "uncover-config", "cloudlist-config"), or "" when the identity
// has no tool-owned config file (github, gitlab, censys_pat). The label is what `keys list` shows and what
// `keys import` prints, per DESIGN §3.1 ("source:
// wpscan-config").
func ToolConfigSource(id string) string {
	switch id {
	case "wpscan":
		return "wpscan-config"
	case "pdcp":
		return "pdcp-config"
	case "shodan", "censys_legacy", "fofa", "zoomeye", "hunter", "netlas", "quake", "criminalip":
		return "uncover-config"
	case "cloud":
		return "cloudlist-config"
	default:
		return ""
	}
}

// ToolConfigPath returns the tool-owned config file an identity
// reads from, or "" when it has none. (Uncover's 8 providers
// share one file; cloudlist's family shares one file.) For
// wpscan it is the first scan.yml that exists, else the
// preferred path — the message `keys import` prints names the
// file that was actually read.
func ToolConfigPath(id string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	switch id {
	case "wpscan":
		for _, p := range wpscanConfigPaths() {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
		return wpscanConfigPaths()[0]
	case "pdcp":
		return filepath.Join(home, ".config", "projectdiscovery", "pdcp.yaml")
	case "shodan", "censys_legacy", "fofa", "zoomeye", "hunter", "netlas", "quake", "criminalip":
		return filepath.Join(home, ".config", "uncover", "provider-config.yaml")
	case "cloud":
		return filepath.Join(home, ".config", "cloudlist", "provider-config.yaml")
	default:
		return ""
	}
}

// wpscanConfigPaths are the config files wpscan reads its API
// token from (new installs: ~/.config/wpscan/scan.yml; upgraded
// installs keep ~/.wpscan/scan.yml), in the order wpscan itself
// prefers them.
func wpscanConfigPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".config", "wpscan", "scan.yml"),
		filepath.Join(home, ".wpscan", "scan.yml"),
	}
}

// ReadToolConfig reads one identity's value from the tool's own
// config file. It returns the entry, the source label
// (ToolConfigSource) and true when a non-empty, non-placeholder
// value was found. A missing file, a template/placeholder value
// or an unknown identity returns found=false — "no tool-config
// value" is a state, not an error. Pair identities return ID +
// Secret; cloud returns Value with Note "provider: <name>" so
// the single stored value stays attributable to its provider.
func ReadToolConfig(id string) (Entry, string, bool) {
	src := ToolConfigSource(id)
	if src == "" {
		return Entry{}, "", false
	}
	switch id {
	case "wpscan":
		for _, p := range wpscanConfigPaths() {
			if v, ok := scanKeyValueFile(p, "api_token"); ok {
				return Entry{Value: v}, src, true
			}
		}
		return Entry{}, src, false
	case "pdcp":
		if v, ok := scanKeyValueFile(ToolConfigPath(id), "api-key", "api_key"); ok {
			return Entry{Value: v}, src, true
		}
		return Entry{}, src, false
	case "cloud":
		if e, ok := readCloudlistConfig(ToolConfigPath(id)); ok {
			return e, src, true
		}
		return Entry{}, src, false
	default: // the 8 uncover providers
		if e, ok := readUncoverConfig(ToolConfigPath(id), id); ok {
			return e, src, true
		}
		return Entry{}, src, false
	}
}

// stripInlineComment drops a " #..." trailing comment from a
// config value. Tokens never contain spaces, so a space-hash
// can only be a comment — a value with a comment after it
// would otherwise be stored/validated with the comment
// attached and fail.
func stripInlineComment(v string) string {
	if i := strings.Index(v, " #"); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return v
}

// scanKeyValueFile scans a small YAML-ish file for the first
// "<key>: <value>" line matching any of keys (case-insensitive
// key, quotes stripped, comments/blank lines skipped). A value
// that is empty or a placeholder does not count — the scan
// continues to the next matching line.
func scanKeyValueFile(path string, keys ...string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.Trim(strings.TrimSpace(stripInlineComment(line[i+1:])), `"'`)
		val = strings.TrimSpace(val)
		if val == "" || LooksPlaceholder(val) {
			continue
		}
		for _, want := range keys {
			if key == want {
				return val, true
			}
		}
	}
	return "", false
}

// uncoverSectionIdentity maps an uncover provider-config.yaml
// section name to the registry identity it feeds.
// shodan-internetdb needs no key and never counts (same rule
// as the old hasUncoverKeys); a section that is not in this
// map is not an uncover engine and is ignored.
var uncoverSectionIdentity = map[string]string{
	"shodan":     "shodan",
	"censys":     "censys_legacy",
	"fofa":       "fofa",
	"zoomeye":    "zoomeye",
	"hunter":     "hunter",
	"netlas":     "netlas",
	"quake":      "quake",
	"criminalip": "criminalip",
}

// readUncoverConfig reads one provider's first non-placeholder
// entry from the uncover provider-config.yaml. Pair providers
// (censys "id:secret", fofa "email:key") split on the FIRST
// colon; a pair entry without a colon, or with a placeholder
// half, does not count. Multiple entries per provider are
// allowed upstream (one is picked at random per query); the
// first usable one is the import/resolve value, documented
// here so the choice is not a surprise.
func readUncoverConfig(path, id string) (Entry, bool) {
	section := ""
	for name, ident := range uncoverSectionIdentity {
		if ident == id {
			section = name
			break
		}
	}
	if section == "" {
		return Entry{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, false
	}
	inSection := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- ") {
			if !inSection {
				continue
			}
			val := strings.Trim(strings.TrimSpace(stripInlineComment(strings.TrimPrefix(line, "- "))), `"'`)
			val = strings.TrimSpace(val)
			if val == "" {
				continue
			}
			if id == "censys_legacy" || id == "fofa" {
				// Pair entries split FIRST, then the halves
				// are checked: the canonical predicate cannot
				// run on the whole "email:key" string — it
				// would flag a real "yourname@domain" email
				// for the "your" fragment and any
				// "user@example.*" email for "example"
				// (Batch 1's FOFA-email exception). The email
				// half uses shapeFOFAEmail; every other half
				// uses the canonical predicate.
				i := strings.Index(val, ":")
				if i <= 0 {
					continue
				}
				idVal, secVal := strings.TrimSpace(val[:i]), strings.TrimSpace(val[i+1:])
				if idVal == "" || secVal == "" {
					continue
				}
				if id == "fofa" {
					if shapeFOFAEmail(idVal) != nil || LooksPlaceholder(secVal) {
						continue
					}
				} else if LooksPlaceholder(idVal) || LooksPlaceholder(secVal) {
					continue
				}
				return Entry{ID: idVal, Secret: secVal}, true
			}
			if LooksPlaceholder(val) {
				continue
			}
			return Entry{Value: val}, true
		}
		if strings.HasSuffix(line, ":") && !strings.Contains(line, " ") {
			inSection = strings.EqualFold(strings.TrimSuffix(line, ":"), section)
		}
	}
	return Entry{}, false
}

// cloudlistCredentialKeys are the key-name fragments that mark
// a cloudlist provider-config.yaml line as a credential (same
// rule as the old hasCloudlistKeys).
var cloudlistCredentialKeys = []string{"token", "secret", "access_key", "api_key", "password"}

// readCloudlistConfig reads the first provider block with a
// credential-shaped line from the cloudlist
// provider-config.yaml: "- provider: <name>" plus a line whose
// key contains one of cloudlistCredentialKeys with a
// non-placeholder value. The provider name lands in
// Entry.Note ("provider: <name>") so the single stored value
// stays attributable; the value itself is the first
// credential-shaped line in that block.
//
// Batch 9: EVERY credential-shaped line of the chosen block
// is captured into Entry.Extra as "credential_<key>" ->
// value, so the block can be rebuilt exactly (cloud.go
// buildCloudlistProviderConfig) and the stored entry is
// INJECTABLE — a single first-line value is not enough for
// providers that need a pair (e.g. AWS access_key +
// secret_key). The Extra map round-trips through the store's
// YAML (core/keys yaml.go) and is only ever read to build a
// generated provider-config or an AWS env pair; it is never
// printed. Entries stored before Batch 9 (or via `keys add
// cloud`) have no Extra key names and stay gate-only.
func readCloudlistConfig(path string) (Entry, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, false
	}
	provider := ""
	entry := Entry{}
	have := false
	flush := func() (Entry, bool) {
		if have {
			return entry, true
		}
		return Entry{}, false
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- provider:") {
			if have {
				return flush()
			}
			if v := strings.TrimSpace(strings.TrimPrefix(line, "- provider:")); v != "" && !LooksPlaceholder(v) {
				provider = v
			}
			continue
		}
		if provider == "" {
			continue
		}
		if i := strings.Index(line, ":"); i > 0 {
			key := strings.ToLower(strings.TrimSpace(line[:i]))
			val := strings.Trim(strings.TrimSpace(stripInlineComment(line[i+1:])), `"'`)
			val = strings.TrimSpace(val)
			if val == "" || LooksPlaceholder(val) {
				continue
			}
			for _, frag := range cloudlistCredentialKeys {
				if strings.Contains(key, frag) {
					if !have {
						entry = Entry{Value: val, Note: "provider: " + provider,
							Extra: map[string]string{}}
						have = true
					}
					entry.Extra["credential_"+key] = val
				}
			}
		}
	}
	return flush()
}

// ToolConfigResolver is the Batch 3 resolver: store → env →
// the tool's own config file (DESIGN §3.1 precedence). It wraps
// Store.Resolve for the first two legs and falls through to
// ReadToolConfig for the third. The pre-flight engine calls
// only the Resolver interface, so the engine never hardcodes
// store+env; cmd_preflight wires this resolver in, and the
// runners (modules/external) resolve through it too.
type ToolConfigResolver struct {
	Store *Store
}

// Resolve implements the full §3.1 precedence. A missing
// identity is an error (same as Store.Resolve); a present
// identity with no credential anywhere resolves to Source
// "missing", not an error — missing is a state.
func (r ToolConfigResolver) Resolve(id string) (Resolved, error) {
	ident, ok := Lookup(id)
	if !ok {
		return Resolved{}, fmt.Errorf("unknown credential identity %q (see `shikari keys list`)", id)
	}
	if r.Store != nil {
		res, err := r.Store.Resolve(id)
		if err != nil {
			return Resolved{}, err
		}
		if res.Source != "missing" {
			return res, nil
		}
	} else if e, found := resolveEnv(ident); found {
		// No store (tests / callers that only need the
		// env+config legs): the env leg still applies, so
		// the chain stays store → env → tool-config even
		// without a store to check first.
		return Resolved{Identity: ident, Entry: e, Source: "env"}, nil
	}
	if e, src, found := ReadToolConfig(id); found {
		return Resolved{Identity: ident, Entry: e, Source: src}, nil
	}
	return Resolved{Identity: ident, Source: "missing"}, nil
}
