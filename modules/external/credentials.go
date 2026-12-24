// Credential resolution + child-env injection for the runners
// (cred-lane Phase 2, Batch 3; DESIGN.md §3.1, PLAN.md Batch 3).
//
// Every key check in this package resolves through the same
// chain the pre-flight engine uses — stored keys.yaml value,
// then env var, then the tool's own config file — via
// keys.ToolConfigResolver. The store is loaded from the
// default path (config/keys.yaml in the working directory,
// the same convention as the CLI's --store default); a missing
// or unreadable store file means "no stored keys", never a run
// failure — the env and tool-config legs still apply.
//
// Tokens reach a tool ONLY as env vars on the child process
// (cmd.Env / `wsl env ...`), never on argv: the argv builders
// below take no credential, and the no-token-in-argv test pins
// that. The injected env overrides inherited process env
// (Go's exec dedup keeps the last value), so a stored value
// wins over a stale env var — the §3.1 precedence, enforced
// at the child boundary too.
package external

import (
	"net"
	"os"
	"path/filepath"
	"shikari/core/keys"
	"strings"
)

// credentialStorePath is the test seam for the keys store path:
// "" means the default (config/keys.yaml in the working
// directory). Tests point it at a temp store file.
var credentialStorePath = ""

// credentialStore loads the store for the runners. A missing
// file loads as an empty store; a malformed file is treated
// the same way (empty) so a bad keys.yaml can never fail a run
// that would otherwise work from env/tool-config — `keys list`
// and pre-flight are the places that report a malformed store
// loudly.
// credentialStoreCandidates is the ordered keys.yaml search
// (lane E, 19 Dec 2026): the TUI/store-base or CWD store first
// (existing behaviour), then $SHIKARI_HOME, then the exe dir and
// its parent (the dist layout: dist/shikari.exe, store in
// ../config/keys.yaml -- the hunt process runs from the run
// directory, so a CWD-only lookup made every stored key
// invisible to the consumers while `keys list`, which chdirs
// home, showed them ok), then the OS config dir. Pure for tests.
func credentialStoreCandidates(cwdPath, envHome, exeDir, osConfig string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add(cwdPath)
	if envHome != "" {
		add(filepath.Join(envHome, "config", "keys.yaml"))
	}
	if exeDir != "" {
		add(filepath.Join(exeDir, "config", "keys.yaml"))
		add(filepath.Join(exeDir, "..", "config", "keys.yaml"))
	}
	if osConfig != "" {
		add(filepath.Join(osConfig, "shikari", "config", "keys.yaml"))
	}
	// Clean the parent-relative candidate for stable dedup.
	for i := range out {
		out[i] = filepath.Clean(out[i])
	}
	return out
}

// pickCredentialStorePath returns the first candidate that
// exists on disk, else the first candidate (the historical
// default -- a missing file loads as an empty store).
func pickCredentialStorePath(candidates []string) string {
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return keys.DefaultPath(".")
}

func credentialStore() *keys.Store {
	path := credentialStorePath
	if path == "" {
		exeDir := ""
		if exe, err := os.Executable(); err == nil {
			exeDir = filepath.Dir(exe)
		}
		osConfig, _ := os.UserConfigDir()
		path = pickCredentialStorePath(credentialStoreCandidates(
			keys.DefaultPath("."), os.Getenv("SHIKARI_HOME"), exeDir, osConfig))
	}
	st := keys.NewStore(path)
	if err := st.Load(); err != nil {
		return keys.NewStore(path)
	}
	return st
}

// resolveCredential resolves one identity through the full
// §3.1 chain (store → env → tool-config).
func resolveCredential(id string) (keys.Resolved, error) {
	return keys.ToolConfigResolver{Store: credentialStore()}.Resolve(id)
}

// resolvePresent reports whether any leg of the chain holds a
// usable credential for the identity.
func resolvePresent(id string) bool {
	res, err := resolveCredential(id)
	return err == nil && res.Source != "missing"
}

// credentialChildEnv builds the child-process env assignments
// ("VAR=value") for one resolved credential: the env vars the
// tool reads, set to the RESOLVED value. It returns nil when
// the identity is missing (nothing to inject) or has no env
// channel (cloud — cloudlist reads its provider-config.yaml
// itself). The value is injected whatever its source — store,
// env or tool-config — so the child always sees the value the
// resolver chose: env is re-asserted (same value), a
// tool-config value is re-asserted for WSL children that
// cannot read the Windows home's config file, and a stored
// value is supplied where the tool has no other channel.
func credentialChildEnv(id string) []string {
	res, err := resolveCredential(id)
	if err != nil || res.Source == "missing" {
		return nil
	}
	ident := res.Identity
	if len(ident.EnvVars) == 0 {
		return nil
	}
	if ident.Pair {
		if len(ident.EnvVars) < 2 {
			return nil
		}
		return []string{
			ident.EnvVars[0] + "=" + res.Entry.ID,
			ident.EnvVars[1] + "=" + res.Entry.Secret,
		}
	}
	return []string{ident.EnvVars[0] + "=" + res.Entry.Value}
}

// wpscanChildEnv is the child env for wpscan:
// WPSCAN_API_TOKEN=<resolved token>.
func wpscanChildEnv() []string {
	return credentialChildEnv("wpscan")
}

// pdcpChildEnv is the child env for asnmap:
// PDCP_API_KEY=<resolved key>.
func pdcpChildEnv() []string {
	return credentialChildEnv("pdcp")
}

// uncoverProviderIDs are the 8 uncover identities, in
// registry order (the same list as
// preflight.UncoverProviders, repeated here so this package
// does not import the engine for a constant).
var uncoverProviderIDs = []string{
	"shodan", "censys_legacy", "fofa", "zoomeye",
	"hunter", "netlas", "quake", "criminalip",
}

// uncoverChildEnv builds the child env for uncover: one
// assignment per resolved provider (store, env or
// tool-config — see credentialChildEnv). A provider with no
// credential anywhere contributes nothing; uncover itself
// reads its provider-config.yaml for any provider not
// injected here.
func uncoverChildEnv() []string {
	var env []string
	for _, id := range uncoverProviderIDs {
		env = append(env, credentialChildEnv(id)...)
	}
	return env
}

// wpscanArgv builds the wpscan argv (no token anywhere —
// --api-token is never passed; the token reaches wpscan via
// the child env, see wpscanChildEnv). enum is token-aware:
// "vp,vt" with a token, "p,t" without (wave-3 fix).
func wpscanArgv(base, enum, outFile string) []string {
	// --throttle is MILLISECONDS and forces 1 thread (batch03):
	// 200ms = the 5 req/s budget. Vendor defaults (5 threads, no
	// throttle) must never run.
	return []string{"--url", base, "--enumerate", enum, "--format", "json", "--output", outFile, "--no-update", "--throttle", "200", "--max-threads", "1", "--request-timeout", "30", "--plugins-detection", "passive", "--detection-mode", "mixed"}
}

// wpscanEnum is the token-aware enumeration: vp,vt when a
// token is configured (store → env → scan.yml), p,t without.
// wpscan 4.1.0 ABORTS with exit 4 when vp,vt runs token-less,
// so the two must never disagree — both RunWPScan (summary)
// and runWPScanBase (the run itself) call this one function.
func wpscanEnum() string {
	if resolvePresent("wpscan") {
		return "vp,vt"
	}
	return "p,t"
}

// asnmapArgv builds the asnmap argv (pipelines.json argv,
// exact — no credential on it; the PDCP key reaches asnmap
// via the child env, see pdcpChildEnv).
func asnmapArgv(path, target string) []string {
	// batch07: -duc no update check, -t 2 threads (default 10).
	// IP targets use -i (was a named skip; -i is the real flag).
	if ip := net.ParseIP(target); ip != nil {
		return []string{path, "-i", target, "-silent", "-json", "-duc", "-t", "2"}
	}
	return []string{path, "-d", target, "-silent", "-json", "-duc", "-t", "2"}
}

// uncoverArgv builds the uncover argv (pipelines.json argv
// plus -duc; no credential on it — provider keys reach
// uncover via the child env, see uncoverChildEnv).
// uncoverEngines maps configured provider IDs to uncover
// engine names (batch08): the old argv passed no -e, so
// uncover always queried shodan (vendor default) even when
// only a fofa/censys key was configured -- a guaranteed
// failed/empty run burning the wrong quota.
func uncoverEngines() []string {
	engineFor := map[string]string{
		"shodan": "shodan", "censys_legacy": "censys",
		"fofa": "fofa", "zoomeye": "zoomeye", "hunter": "hunter",
		"netlas": "netlas", "quake": "quake", "criminalip": "criminalip",
	}
	var engines []string
	for _, id := range uncoverProviderIDs {
		if resolvePresent(id) {
			engines = append(engines, engineFor[id])
		}
	}
	return engines
}

func uncoverArgv(path, query string) []string {
	argv := []string{path, "-q", query, "-silent", "-json", "-duc",
		"-rl", "5", "-timeout", "15", "-retry", "1", "-l", "100"}
	if engines := uncoverEngines(); len(engines) > 0 {
		argv = append(argv, "-e", strings.Join(engines, ","))
	}
	return argv
}

// cloudlistArgv builds the cloudlist argv (pipelines.json
// argv, exact). Cloudlist has no env channel: it reads its
// provider-config.yaml itself, so no env is injected for it.
// Batch 9 adds the generated-config channel (cloud.go):
// RunCloudlist passes -pc <generated temp file> when a stored
// cloud entry is injectable; the argv builder below gains the
// -pc form in cloudlistArgvWithConfig.
func cloudlistArgv(path, outFile string) []string {
	// phase374 verified: -ep exclude-private (own-asset inventory;
	// private IPs are not hunt surface).
	return []string{path, "-silent", "-json", "-ep", "-duc", "-o", outFile} // batch11 -duc
}

// shodanChildEnv is the child env for the direct shodan runner:
// SHODAN_API_KEY=<resolved key>. The shodan CLI reads the key
// from SHODAN_API_KEY or from its own config file (shodan init);
// SHIKARI injects the stored key so the user is never asked
// twice, and never writes the tool's own config file.
func shodanChildEnv() []string {
	return credentialChildEnv("shodan")
}

// censysLegacyChildEnv is the child env for the legacy Censys
// pair: CENSYS_API_ID=<id> + CENSYS_API_SECRET=<secret>. It is
// the channel uncover and the legacy-form direct lookup use.
// The Censys PAT has NO env channel in the censys CLI (the CLI
// is v2/legacy-only): a PAT is never stuffed into these two
// vars — the direct runner sends it as a Bearer header to the
// v3 API in-process instead (censys.go).
func censysLegacyChildEnv() []string {
	return credentialChildEnv("censys_legacy")
}

// githubChildEnv is the child env for github-subdomains:
// GITHUB_TOKEN=<resolved PAT>. The tool reads GITHUB_TOKEN
// when -t is not given; SHIKARI never passes -t (that would
// put the token on argv / in the process list).
func githubChildEnv() []string {
	return credentialChildEnv("github")
}

// gitlabChildEnv is the child env for gitlab-subdomains:
// GITLAB_TOKEN=<resolved PAT>. Same rule as githubChildEnv:
// env only, never -t.
func gitlabChildEnv() []string {
	return credentialChildEnv("gitlab")
}

// chaosChildEnv is the child env for the chaos CLI: the PDCP
// key as PDCP_API_KEY (the chaos client reads PDCP_API_KEY,
// falling back to the legacy CHAOS_KEY which SHIKARI never
// sets). -key is never passed (argv rule).
func chaosChildEnv() []string {
	return credentialChildEnv("pdcp")
}

// nucleiPDCPEnv is the PDCP child env for nuclei. Nuclei's
// -auth flag is a BOOLEAN that starts an interactive prompt
// ("configure projectdiscovery cloud (pdcp) api key (default
// true)") — it takes no key value, so passing a key through it
// is impossible and passing it bare would hang a
// non-interactive run waiting for stdin. The non-interactive
// channel is the PDCP_API_KEY child env (read by the shared
// ProjectDiscovery auth code); RunNuclei applies it and never
// passes -auth. See pdcp.go (PDCPConsumers) and REPORT.md.
func nucleiPDCPEnv() []string {
	return credentialChildEnv("pdcp")
}

// interactshPDCPEnv is the PDCP child env for
// interactsh-client. Same -auth story as nuclei: the flag is
// boolean/interactive (README documents -auth=<key>, but that
// puts the key on argv, which the never-on-argv rule forbids).
// StartInteractshSession applies this env and never passes
// -auth; the client uses the key for protected (PDCP)
// interactsh servers.
func interactshPDCPEnv() []string {
	return credentialChildEnv("pdcp")
}
