// Cloud-family runners (cred-lane Phase 2, Batch 9;
// DESIGN.md §1 A5/B7, PLAN.md Batch 9 item 6, Appendix B Q6).
//
// THE BATCH 3 OPEN QUESTION — how does a stored cloud
// credential reach a tool that has no env channel? DESIGN.md
// §3.1 answers it: "for tools whose only channel is their
// own config file, SHIKARI exports the stored value into the
// channel the tool reads at run time — env var for the child
// process, or a GENERATED config file written to a temp
// location the tool is pointed at; never overwrite the user's
// own config files". Batch 9 implements it per tool:
//
//	Tool         Channel
//	------------ ------------------------------------------------
//	cloudlist    GENERATED provider-config.yaml (temp, 0600,
//	             deleted after the run) passed with -pc:
//	             the user's own provider-config content, if
//	             any, is copied verbatim, and the stored
//	             provider's block is appended when the user
//	             file has NO block for that provider. When the
//	             user file already has that provider's block,
//	             the user file is used as-is (channel
//	             "user-config") — the user's full credentials
//	             win and the stored value is NOT injected,
//	             because two blocks for one provider would be
//	             ambiguous about which the tool reads.
//	s3scanner    AWS creds via child env AWS_ACCESS_KEY_ID /
//	             AWS_SECRET_ACCESS_KEY, mapped from the stored
//	             cloud entry's Extra (see below) — ONLY when
//	             the provider is aws AND both halves are
//	             present. A partial pair is NOT injected
//	             (the AWS SDK ignores incomplete pairs
//	             anyway); the run proceeds anonymous-only and
//	             says so. Other providers have no credential
//	             channel in s3scanner and run anonymous-only.
//	cloud-enum   NO channel — UNGATED-WITH-REASON: the tool
//	             enumerates PUBLIC resources only (open S3,
//	             Azure storage, GCP buckets) from keywords;
//	             no credential exists to inject, so the
//	             runner is keyless by design. The pre-flight
//	             row for it is Tier B (degraded, never skips).
//
// STORED-VALUE LIMITATION (honest, do not paper over it):
// `keys add cloud` stores ONE value with no key name, so it
// can only GATE (pre-flight ok/missing) — the runner cannot
// know whether that value is an access key, a secret, or a
// token, so it cannot build a provider block or an env pair
// from it. The injectable path is `keys import cloud`, which
// reads the user's provider-config.yaml and captures EVERY
// credential line of the chosen provider block into
// Entry.Extra as `credential_<lowercase-key-name>` → value
// (Batch 9: readCloudlistConfig in toolconfig.go). Imported
// entries therefore rebuild the exact block. Legacy entries
// without Extra key names (added before Batch 9, or added
// with `keys add cloud`) are gate-only: RunCloudlist says so
// in its note and the operator re-imports with `keys import
// cloud` to make them injectable.
//
// BOUNDARY (Appendix B Q6): all of this is for the USER'S
// OWN cloud accounts only — never a third party's. The
// runners take the credential from the user's own store and
// query the user's own accounts; nothing in Batch 9 takes a
// cloud account identifier from anywhere else. Whether that
// boundary is confirmed before the cloud runners are used on
// a real account is the Q6 open question (REPORT.md).
package external

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const (
	s3scannerTimeout = 180 * time.Second
	cloudEnumTimeout = 180 * time.Second
	maxCloudNames    = 500 // stored names cap; Counts reflect the full total
)

// --- cloudlist generated provider-config (Batch 3 open question) ---

// cloudlistProviderConfigPath is the user's own cloudlist
// provider-config.yaml (the upstream default
// ~/.config/cloudlist/provider-config.yaml; the cloudlist
// code searches the same path).
func cloudlistProviderConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "cloudlist", "provider-config.yaml")
}

// cloudProviderFromNote extracts the provider name recorded
// in a cloud entry's Note ("provider: <name>", written by
// readCloudlistConfig). Empty when the entry was not
// imported from a provider-config.
func cloudProviderFromNote(note string) string {
	for _, line := range strings.Split(note, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "provider:") {
			return strings.TrimSpace(line[len("provider:"):])
		}
	}
	return ""
}

// cloudCredentialLines returns the stored cloud entry's
// credential lines in provider-config.yaml form
// ("  <key>: <value>"), from Entry.Extra keys
// "credential_<name>" in a stable order. Empty when the
// entry has no captured key names (gate-only — see the file
// header).
func cloudCredentialLines(entry keys.Entry) []string {
	var names []string
	for k := range entry.Extra {
		if strings.HasPrefix(k, "credential_") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	var lines []string
	for _, k := range names {
		lines = append(lines, "  "+strings.TrimPrefix(k, "credential_")+": "+entry.Extra[k])
	}
	return lines
}

// hasCloudBlock reports whether provider-config body text
// already contains a block for provider ("- provider: x").
func hasCloudBlock(body, provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return false
	}
	for _, line := range strings.Split(body, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		l = strings.TrimPrefix(l, "- ")
		if strings.HasPrefix(l, "provider:") && strings.TrimSpace(l[len("provider:"):]) == provider {
			return true
		}
	}
	return false
}

// buildCloudlistProviderConfig merges a stored cloud entry
// into a cloudlist provider-config body: the user's existing
// content verbatim, plus the stored provider's block appended
// when the user file has no block for that provider. It
// returns ("", false) when the stored entry is not
// injectable: no provider name, or no captured credential
// lines (gate-only entry — see the file header). The body
// holds credentials — callers write it only to a 0600 temp
// file and remove it after the run.
func buildCloudlistProviderConfig(userBody string, entry keys.Entry) (string, bool) {
	provider := cloudProviderFromNote(entry.Note)
	lines := cloudCredentialLines(entry)
	if provider == "" || len(lines) == 0 {
		return "", false
	}
	if hasCloudBlock(userBody, provider) {
		// The user's own block wins; nothing to generate.
		return "", false
	}
	var b strings.Builder
	b.WriteString(userBody)
	if strings.TrimSpace(userBody) != "" && !strings.HasSuffix(userBody, "\n") {
		b.WriteString("\n")
	}
	if strings.TrimSpace(userBody) != "" {
		b.WriteString("\n")
	}
	b.WriteString("- provider: " + provider + "\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.String(), true
}

// cloudlistConfigChannel resolves the config file cloudlist
// should be pointed at for this run. It returns
// (path, cleanup, channel, note):
//   - "generated": a temp file (0600) holding the user's own
//     config + the stored provider block; cleanup removes it.
//   - "user-config": the user's own provider-config.yaml
//     (it already has this provider's block, or the stored
//     entry is not injectable and the file exists anyway).
//   - "none": no user file and no injectable stored entry —
//     cloudlist runs with its built-in template behaviour.
//
// The path is the -pc argument; cleanup is a no-op for
// user-config/none.
func cloudlistConfigChannel() (path string, cleanup func(), channel, note string) {
	noop := func() {}
	userPath := cloudlistProviderConfigPath()
	userBody := ""
	userExists := false
	if userPath != "" {
		if data, err := os.ReadFile(userPath); err == nil {
			userBody = string(data)
			userExists = true
		}
	}
	res, err := resolveCredential("cloud")
	if err == nil && res.Source != "missing" {
		if body, ok := buildCloudlistProviderConfig(userBody, res.Entry); ok {
			tmp, terr := os.CreateTemp("", "shikari-cloudlist-pc-*.yaml")
			if terr == nil {
				if _, werr := tmp.WriteString(body); werr == nil {
					if cerr := tmp.Chmod(0o600); cerr == nil {
						_ = tmp.Close()
						return tmp.Name(), func() { _ = os.Remove(tmp.Name()) }, "generated",
							"cloudlist: stored cloud credentials injected via generated provider-config (-pc); your own provider-config.yaml untouched"
					}
				}
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
			}
			// Temp-file failure: fall through to the user
			// file (or none) — never fail the whole run for
			// a temp-file problem; the note says why.
			note = "cloudlist: could not write generated provider-config, falling back to your own config (stored cloud value NOT injected)"
		} else if res.Entry.Extra == nil || len(cloudCredentialLines(res.Entry)) == 0 {
			note = "cloudlist: stored cloud value has no provider/key names — gate only; run `shikari keys import cloud` to make it injectable"
		}
	}
	if userExists {
		return userPath, noop, "user-config", note
	}
	return "", noop, "none", note
}

// cloudlistArgvWithConfig builds the cloudlist argv with the
// -pc pointer when a config path is given, else the plain
// pipelines argv (cloudlistArgv).
func cloudlistArgvWithConfig(path, outFile, configPath string) []string {
	argv := []string{path, "-silent", "-json", "-ep", "-duc", "-o", outFile} // batch11: -ep exclude-private, -duc no update-check egress
	if strings.TrimSpace(configPath) != "" {
		argv = append(argv, "-pc", configPath)
	}
	return argv
}

// --- s3scanner ---

// S3ScannerSummary is s3scanner.json: public-read bucket
// findings for the buckets checked.
type S3ScannerSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	Buckets   []string `json:"buckets"`
	Public    []string `json:"public_buckets"`
	Anonymous bool     `json:"anonymous_only"`
}

// s3scannerArgv builds the s3scanner argv (pipelines argv,
// exact): -bucket-file <file> -json. -enumerate is NOT
// passed (it lists objects — slow, and not in the pipeline
// form). -provider is left at its default (aws) — the only
// provider with an injectable credential channel here.
func s3scannerArgv(path, bucketFile string) []string {
	// batch11: -threads vendor 4 -> 2; -enumerate/-db/-mq never.
	return []string{path, "-bucket-file", bucketFile, "-json", "-threads", "2"}
}

// s3scannerAWSEnv maps a stored cloud entry to the AWS child
// env for s3scanner: access_key-ish Extra key →
// AWS_ACCESS_KEY_ID, secret-ish Extra key →
// AWS_SECRET_ACCESS_KEY. Both halves must be present and
// the provider must be aws, or it returns nil (anonymous
// run — the AWS SDK ignores incomplete pairs anyway, so
// injecting half a pair would change nothing and only add
// noise). The returned env never contains the values in a
// loggable form; callers pass it only as cmd.Env.
func s3scannerAWSEnv(entry keys.Entry) []string {
	if !strings.EqualFold(cloudProviderFromNote(entry.Note), "aws") {
		return nil
	}
	var id, secret string
	for k, v := range entry.Extra {
		if !strings.HasPrefix(k, "credential_") {
			continue
		}
		name := strings.ToLower(strings.TrimPrefix(k, "credential_"))
		switch {
		case strings.Contains(name, "access_key") && !strings.Contains(name, "secret"):
			id = v
		case strings.Contains(name, "secret"):
			secret = v
		}
	}
	if id == "" || secret == "" {
		return nil
	}
	return []string{"AWS_ACCESS_KEY_ID=" + id, "AWS_SECRET_ACCESS_KEY=" + secret}
}

// hasS3ScannerCreds reports whether an injectable AWS pair
// is available for s3scanner (stored cloud entry, provider
// aws, both halves in Extra).
func hasS3ScannerCreds() bool {
	res, err := resolveCredential("cloud")
	if err != nil || res.Source == "missing" {
		return false
	}
	return len(s3scannerAWSEnv(res.Entry)) > 0
}

// RunS3Scanner runs s3scanner over the given bucket names
// (typically from cloud-enum / s3enum candidates) and writes
// s3scanner.json. It tests PUBLIC READ only: s3scanner
// reports whether a bucket is publicly readable; nothing is
// written to any bucket and -enumerate is never passed.
// Without an AWS pair the run is anonymous-only and says so
// — that is the honest mode for a public-bucket check, not
// a failure.
func RunS3Scanner(buckets []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if len(buckets) == 0 {
		return discovery.ToolStatus{Tool: "s3scanner", Found: false, Ran: false,
			Note: "s3scanner: no bucket names to check (feed it candidates from cloud-enum / s3enum first)"}
	}
	path, _, ok := tools.Resolve("s3scanner")
	if !ok {
		return discovery.ToolStatus{Tool: "s3scanner", Found: false, Ran: false,
			Note: "s3scanner not installed - run `shikari tools install s3scanner`"}
	}
	tmp, err := os.CreateTemp("", "shikari-s3scanner-buckets-*.txt")
	if err != nil {
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: false,
			Note: "s3scanner: cannot make bucket file: " + err.Error()}
	}
	tmpName := tmp.Name()
	var kept []string
	seen := map[string]bool{}
	for _, b := range buckets {
		b = strings.ToLower(strings.TrimSpace(b))
		// batch11: bucket names only (no URL/path/space
		// smuggling into the bucket file), cap 500 named.
		if b == "" || seen[b] || len(kept) >= 500 {
			continue
		}
		valid := len(b) >= 3 && len(b) <= 63
		for _, ch := range b {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.') {
				valid = false
			}
		}
		if !valid {
			continue
		}
		seen[b] = true
		kept = append(kept, b)
	}
	if len(kept) == 0 {
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: false,
			Note: "s3scanner: no valid bucket names after validation (cap 500)"}
	}
	if _, err := tmp.WriteString(strings.Join(kept, "\n") + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: false,
			Note: "s3scanner: cannot write bucket file: " + err.Error()}
	}
	_ = tmp.Close()
	defer os.Remove(tmpName)
	// Map the stored cloud entry to the AWS child env; nil
	// means anonymous-only (gate-only stored value, non-AWS
	// provider, or partial pair — all honest, see the file
	// header).
	// phase374 s3scanner SAFETY: public-read check is ALWAYS
	// anonymous. Stored AWS credentials are never injected here —
	// they contaminate the public verdict and expose the key to a
	// third-party bucket check. Own-account audit would be a
	// separate explicit approve-gated mode (not this runner).
	var env []string
	anon := true
	argv := s3scannerArgv(path, tmpName)
	out, _, timedOut, runErr := runReconEnvWithStrategy("", s3scannerTimeout, -1, env, strat, argv...)
	if timedOut {
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: true,
			Note: "s3scanner timed out after " + s3scannerTimeout.String()}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: true,
			Note: fmt.Sprintf("s3scanner failed: %v", runErr)}
	}
	public := parseS3Scanner(out)
	sum := S3ScannerSummary{Tool: "s3scanner", Found: true, Ran: true, Buckets: kept,
		Public: public, Anonymous: anon}
	if len(public) == 0 {
		sum.Note = fmt.Sprintf("s3scanner: %d bucket(s) checked, none publicly readable (anonymous-only: %v)", len(kept), anon)
	} else {
		sum.Note = fmt.Sprintf("s3scanner: %d of %d bucket(s) publicly readable (anonymous-only: %v) — public-read findings only, nothing written to any bucket", len(public), len(kept), anon)
	}
	if err := writeReconSummary(outDir, "s3scanner.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: true,
			Note: "s3scanner: cannot write s3scanner.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "s3scanner", Found: true, Ran: true, Note: sum.Note}
}

// parseS3Scanner parses s3scanner -json output. batch11 lab
// real shape (fake buckets): JSONL of {"bucket":{name,region,
// exists,perm_all_users_read,...},"level":"info"} -- the old
// flat {bucket:"name",public:bool} shape never matched, so
// every public bucket was missed. perm_* is tri-state:
// 1 allowed, 0 denied, 2 unknown (fake buckets: exists 0,
// perms 2). Only exists=1 + perm_all_users_read=1 is public.
// owner_id/owner_display_name are never carried.
func parseS3Scanner(out []byte) []string {
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r struct {
			Bucket struct {
				Name        string `json:"name"`
				Exists      int    `json:"exists"`
				PermAllRead int    `json:"perm_all_users_read"`
			} `json:"bucket"`
		}
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(r.Bucket.Name))
		if name == "" || seen[name] || r.Bucket.Exists != 1 || r.Bucket.PermAllRead != 1 {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// --- cloud-enum (keyless by design) ---

// CloudEnumSummary is cloud-enum.json: public-resource
// candidates found from keywords.
type CloudEnumSummary struct {
	Tool   string   `json:"tool"`
	Found  bool     `json:"found"`
	Ran    bool     `json:"ran"`
	Note   string   `json:"note,omitempty"`
	Target string   `json:"target"`
	Names  []string `json:"names"`
	Total  int      `json:"total"`
}

// cloudEnumArgv builds the cloud_enum argv: -k <keyword>
// -qs (quickscan: no mutations, no second-level scans —
// avoids depending on the install's fuzz.txt path) -l
// <logfile> -f json. The binary name is cloud_enum
// (catalog); there is no credential anywhere on it because
// there is no credential channel — the tool only checks
// PUBLIC resources (UNGATED-WITH-REASON, see file header).
func cloudEnumArgv(path, target, logFile string) []string {
	// Batch05: -t 1 (vendor default 5 threads); keyword is the
	// first DNS label -- mutations of "example.com" produce
	// invalid bucket names like "example.com-dev".
	return []string{path, "-k", cloudEnumKeyword(target), "-qs", "-t", "1", "-l", logFile, "-f", "json"}
}

// cloudEnumKeyword derives the brute keyword from a target:
// first label of a domain, the target itself otherwise.
func cloudEnumKeyword(target string) string {
	t := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	if i := strings.Index(t, "."); i > 0 {
		return t[:i]
	}
	return t
}

// parseCloudEnumLog parses the cloud-enum -f json logfile:
// JSON objects per line ({bucket/name/url/...} — the field
// name varies by provider), plus a plain-line fallback for
// names that look like buckets/URLs. Only in-scope names
// (the target keyword or *.target) are kept.
func parseCloudEnumLog(data []byte, target string) []string {
	target = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
		name = strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		if name == "" || seen[name] {
			return
		}
		// Batch05: segment-boundary match only. Substring kept
		// "notexample-assets" and "example.com.evil.com" as
		// in-scope candidates.
		kw := cloudEnumKeyword(target)
		seg := strings.FieldsFunc(name, func(r rune) bool {
			return r == '-' || r == '.' || r == '_'
		})
		ok := name == kw
		for _, part := range seg {
			if part == kw {
				ok = true
			}
		}
		// Dotted names are hosts: only known cloud suffixes
		// count (example.com.evil.com is not a bucket).
		if ok && strings.Contains(name, ".") &&
			!strings.Contains(name, "s3.amazonaws.com") &&
			!strings.Contains(name, "blob.core.windows.net") &&
			!strings.Contains(name, "storage.googleapis.com") {
			ok = false
		}
		if !ok {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err == nil {
				for _, k := range []string{"bucket", "name", "url", "resource", "storage_account"} {
					if v, ok := m[k].(string); ok && v != "" {
						add(v)
					}
				}
				continue
			}
		}
		// Batch05: plain lines count only in the real
		// OPEN/PROTECTED shape, never arbitrary log text.
		if strings.Contains(strings.ToUpper(line), "OPEN") ||
			strings.Contains(strings.ToUpper(line), "PROTECTED") {
			if i := strings.LastIndex(line, ":"); i >= 0 {
				add(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line[i+1:], "//"), " ")))
			}
		}
	}
	sort.Strings(names)
	return names
}

// RunCloudEnum runs cloud_enum for the scope target
// (keyword) and returns the candidate names plus the status.
// KEYLESS BY DESIGN (UNGATED-WITH-REASON): cloud_enum
// enumerates public resources only and has no credential
// channel, so no key gates it and no key is ever injected —
// a missing cloud key must NOT skip this runner. The
// returned names are candidates for s3scanner (public-read
// check), never findings on their own. cloud-enum is
// linux-only (Kali apt); a missing binary skips honestly.
func RunCloudEnum(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return discovery.ToolStatus{Tool: "cloud-enum", Found: false, Ran: false,
			Note: "cloud-enum: no scope target"}
	}
	// Batch05: apt/WSL lane first (native Resolve never found
	// the WSL install on Windows); native binary is fallback.
	lt, skip := resolveLinuxTool("cloud_enum", "cloud-enum")
	nativePath := ""
	if skip != "" {
		if p, _, ok := tools.Resolve("cloud_enum"); ok {
			nativePath = p
		} else {
			return discovery.ToolStatus{Tool: "cloud-enum", Found: false, Ran: false,
				Note: "cloud-enum: " + skip}
		}
	}
	tmp, err := os.CreateTemp("", "shikari-cloud-enum-*.log")
	if err != nil {
		return discovery.ToolStatus{Tool: "cloud-enum", Found: true, Ran: false,
			Note: "cloud-enum: cannot make log file: " + err.Error()}
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	var timedOut bool
	var runErr error
	if nativePath != "" {
		argv := cloudEnumArgv(nativePath, s.Target, tmpName)
		_, _, timedOut, runErr = runReconEnvWithStrategy("", cloudEnumTimeout, -1, nil, strat, argv...)
	} else {
		argv := cloudEnumArgv("", s.Target, lt.path(tmpName))[1:]
		_, _, timedOut, runErr = runResolvedToolStrat(lt, cloudEnumTimeout, -1, strat, argv...)
	}
	if timedOut {
		// phase374 B4: overwrite stale summary, never feed old names.
		_ = writeReconSummary(outDir, "cloud-enum.json", CloudEnumSummary{Tool: "cloud-enum", Found: true, Ran: true, Target: s.Target, Note: "cloud-enum timed out; no names from this run"})
		return discovery.ToolStatus{Tool: "cloud-enum", Found: true, Ran: true,
			Note: "cloud-enum timed out after " + cloudEnumTimeout.String() + " on " + s.Target}
	}
	data, _ := os.ReadFile(tmpName)
	if runErr != nil && len(parseCloudEnumLog(data, s.Target)) == 0 {
		_ = writeReconSummary(outDir, "cloud-enum.json", CloudEnumSummary{Tool: "cloud-enum", Found: true, Ran: true, Target: s.Target, Note: "cloud-enum failed; no names from this run"})
		return discovery.ToolStatus{Tool: "cloud-enum", Found: true, Ran: true,
			Note: fmt.Sprintf("cloud-enum failed on %s: %v", s.Target, runErr)}
	}
	names := parseCloudEnumLog(data, s.Target)
	total := len(names)
	stored, _ := capStored(names, maxCloudNames)
	sum := CloudEnumSummary{Tool: "cloud-enum", Found: true, Ran: true, Target: s.Target, Names: stored, Total: total}
	if total == 0 {
		sum.Note = fmt.Sprintf("cloud-enum: 0 public-resource candidates for %s (keyless run — public resources only)", s.Target)
	} else {
		sum.Note = fmt.Sprintf("cloud-enum: %d public-resource candidate(s) for %s (keyless run — candidates for s3scanner, not findings)", total, s.Target)
	}
	if err := writeReconSummary(outDir, "cloud-enum.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "cloud-enum", Found: true, Ran: true,
			Note: "cloud-enum: cannot write cloud-enum.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "cloud-enum", Found: true, Ran: true, Note: sum.Note}
}
