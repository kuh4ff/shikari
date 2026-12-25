// Batch 7 credentials (wire-all Phase 2): offline hash and archive
// crackers — john, hashcat, ophcrack, fcrackzip, pdfcrack, rarcrack,
// truecrack.
//
// Safety shape (INVENTORY.md "Exploitation shape" + Phase 2
// conventions):
//   - Every runner is behind its own --approve gate (--approve
//     crack, checked in main.go with one g.Check per phase) and
//     never runs by default. The runners below also take an
//     `approved` bool and refuse to run when it is false.
//   - Scope: cracking is OFFLINE — no target is ever contacted.
//     The only scope rule that applies is the INPUT rule: crack
//     ONLY hashes the pipeline itself found in-scope, or hashes
//     the hunter staged in the run dir for this run (hashes.txt,
//     or --crack-hashes <file>); crack ONLY protected files the
//     hunter staged in the run dir (crack-files/ or --crack-file).
//     An arbitrary user-supplied hash file is accepted ONLY
//     behind the --approve crack gate (the gate card names the
//     file). No hash or file is ever fetched from a target here.
//   - HONEST INPUT LIMIT (recorded, not hidden): today the
//     pipeline holds NO hash values to crack. Trufflehog records
//     sha256 only, never values, and core redaction strips
//     hash-shaped secrets at staging (the Batch 3 redaction
//     conflict), so there is no in-pipeline hash inventory for
//     these runners to consume yet. Until a hash inventory
//     exists, the staged file is the only input channel — the
//     hunter stages only in-scope hashes, and the gate approves
//     that staging. The runners validate the staged lines
//     (hash-shaped only, max 20) and refuse anything else.
//   - No secrets anywhere: candidate Proof and <tool>.json
//     summaries carry sha256 of the hash line / file ONLY, never
//     the hash value and never the recovered password. Tool
//     stdout is parsed in memory for a "found" marker and the
//     password itself is never stored, never logged, never put
//     on argv (wordlists/hashes travel as file paths).
//   - Archive crackers run on a TEMP COPY of the staged file, so
//     side effects (rarcrack's <file>.xml session file,
//     fcrackzip's -u extraction — never used here) never touch
//     the hunter's staged file or the run dir.
//   - Runners strengthen, never veto: a cracked hash / recovered
//     password becomes a candidate (Medium, CWE-521); a negative
//     only records "not cracked within the cap" and deletes
//     nothing.
//   - Caps: max 20 hash lines, max 3 archive files, 300 s per
//     tool run. john gets --max-run-time=300 as a second bound;
//     hashcat gets --runtime 300.
//
// pipelines.json drift (left UNCHANGED per convention; all seven
// tools are non_web_excluded with NO pipeline invocation — the
// real argv is what the runners below use):
//   - john: `john --wordlist=<wl> --max-run-time=300
//     --session=<tmp>/john --pot=<tmp>/john.pot <hashfile>`,
//     then the .pot file (or `john --show`) for results. Bare
//     hex staged lines get a forced --format (john's
//     auto-detect misreads a bare 32-hex MD5 as LM); anything
//     else keeps auto-detect.
//   - hashcat: `hashcat -m <mode> <hashfile> <wordlist>
//     --potfile-path <tmp>/hashcat.pot -o <tmp>/out.txt --quiet
//     --runtime 300`. The mode is REQUIRED — hashcat cannot
//     auto-detect it, so without --hashcat-mode <n> the runner
//     skips and names the flag.
//   - ophcrack: `ophcrack -g -b -d <tables> -f <hashfile>
//     -o <tmp>/out.txt -n 4` (tries "ophcrack" then
//     "ophcrack-cli"). -b disables the brute-force fallback —
//     tables only. Tables dir via SHIKARI_OPHCRACK_TABLES;
//     without it the runner skips and names the variable.
//   - fcrackzip: `fcrackzip -D -p <wordlist> <file>` (dictionary
//     mode; -u is NEVER used — it would extract the archive).
//     Wordlist via SHIKARI_CRACK_WORDLIST, else skip.
//   - pdfcrack: `pdfcrack -f <file> -w <wordlist>`. Wordlist
//     via SHIKARI_CRACK_WORDLIST, else skip.
//   - rarcrack: `rarcrack <file> --threads 4 --type <rar|zip|7z>`.
//     Brute-force only (no wordlist mode); the 300 s timeout is
//     the bound. Needs unrar/unzip/7z beside it for its type.
//   - truecrack: `truecrack -t <file> -w <wordlist>` (defaults:
//     ripemd160 + aes — the TrueCrypt defaults). Wordlist via
//     SHIKARI_CRACK_WORDLIST, else skip. TrueCrypt is
//     discontinued (2014); a .tc volume is the only input.
package external

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/tools"
)

const (
	// Batch 7 caps (same order of magnitude as the confirmer
	// runners these sit beside).
	maxCrackHashes = 20
	crackTimeout   = 300 * time.Second
	johnMaxRunTime = 300 // --max-run-time seconds, second bound
	hashcatRuntime = 300 // --runtime seconds, second bound
	bruteThreads   = 4
)

// Env vars that point the Batch 7 runners at hunter-owned data.
// All are files the hunter stages/owns; none is a secret.
const (
	crackWordlistEnv = "SHIKARI_CRACK_WORDLIST"
	bruteUsersEnv    = "SHIKARI_BRUTE_USERS"
	brutePassesEnv   = "SHIKARI_BRUTE_PASSWORDS"
)

// credProofHash is the sha256 hex of s, for candidate Proof
// fields and summaries (same shape as the nuclei/dalfox runners,
// defined here so Batch 7 does not depend on Batch 5's file).
func credProofHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// scopeBaseURL returns the first crawl base for crack candidates
// (a scope-rooted URL is not used: a cracked hash has no web
// target, and a file:// URL is fail-closed under validate's
// generic re-GET — see the validate branch).
func scopeBaseURL(s *core.Scope) string {
	if s != nil {
		if bases := s.CrawlBases(); len(bases) > 0 {
			return bases[0]
		}
		if s.Target != "" {
			return "https://" + s.Target
		}
	}
	return ""
}

// ---------------------------------------------------------------------
// Shared credential-tool resolution
// ---------------------------------------------------------------------

// credTool is a resolved credential binary: a native PATH binary,
// or a Linux-only binary routed through WSL on Windows
// (resolveLinuxTool, same as joomscan/wpscan). name is the binary
// name as invoked.
type credTool struct {
	native string
	lt     linuxTool
	viaWSL bool
	name   string
}

// resolveCredTool resolves one of names: a native binary first
// (these tools all ship native Windows builds too, and a native
// binary avoids a WSL round-trip), else the Linux/WSL route.
// skip is non-empty when the tool cannot run here.
func resolveCredTool(names ...string) (credTool, string) {
	for _, n := range names {
		if p, _, ok := tools.Resolve(n); ok {
			return credTool{native: p, name: n}, ""
		}
	}
	lt, skip := resolveLinuxTool(names...)
	if skip != "" {
		return credTool{}, skip
	}
	return credTool{lt: lt, viaWSL: true, name: lt.name}, ""
}

// path converts a file path for the tool's filesystem: under WSL
// it becomes /mnt/<drive>/..., natively it is unchanged. Callers
// MUST use it for every file path passed as an argument.
func (t credTool) path(p string) string {
	if t.viaWSL {
		return t.lt.path(p)
	}
	return p
}

// absPath returns the absolute form of p (a staged run-dir file
// is usually relative — WSL cannot resolve a relative Windows
// path, so every file arg is absolutised first).
func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// run executes the tool with a context timeout. It mirrors
// runRecon / runResolvedTool (ToolStart/ToolDone, timeout read
// before cancel) but unifies the native and WSL paths behind
// one call. toleratedExit is an exit code that counts as success
// (-1 means none). stdin is passed through only on the native
// path (no Batch 7 tool reads stdin).
func (t credTool) run(timeout time.Duration, toleratedExit int, args ...string) ([]byte, int, bool, error) {
	return t.runStrat(timeout, toleratedExit, nil, args...)
}

// runStrat is run with a Brain v2 strategy (Phase C H1): the
// strategy's argv fragments are merged into the tool's args
// before the WSL/native dispatch (strategy.ApplyFragments —
// the runner's explicit args win on collision; nil strat =
// fixed baseline, byte-identical).
func (t credTool) runStrat(timeout time.Duration, toleratedExit int, strat *strategy.Strategy, args ...string) ([]byte, int, bool, error) {
	args = strategy.ApplyFragments(args, strat)
	if t.viaWSL {
		return runResolvedTool(t.lt, timeout, toleratedExit, args...)
	}
	return runRecon("", timeout, toleratedExit, append([]string{t.native}, args...)...)
}

// ---------------------------------------------------------------------
// Staged hash input
// ---------------------------------------------------------------------

// hashLineRe accepts the hash shapes the runners can crack:
//   - a modular-crypt token ($1$, $2y$, $5$, $6$, $argon2i$, ...)
//   - a bare hex hash (16-128 chars: NTLM/MD5/SHA1/SHA256/...)
//   - a user:hash / pwdump-style line whose SOME field is a
//     16+ hex run or a modular-crypt token
//
// Lines with spaces are rejected (no hash format has them), as
// are lines over 500 chars. This is a SHAPE check, not a
// guarantee the tool will accept the line — the tool itself is
// the authority, and a line it rejects is recorded, not forced.
var hashLineRe = regexp.MustCompile(`(?i)(?:\$[0-9a-z]+\$[^\s]{1,400}|[0-9a-f]{16,128})`)

func isHashLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 500 || strings.ContainsAny(line, " \t") {
		return false
	}
	return hashLineRe.MatchString(line)
}

// loadStagedHashes reads a staged hash file and returns the
// validated lines (max maxCrackHashes), their sha256 hexes (for
// summaries — the values themselves are never recorded), and a
// skip reason when the file cannot be used. A line that fails
// the shape check is counted in rejected and never passed to a
// tool.
func loadStagedHashes(path string) (lines []string, hashes []string, rejected int, skip string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, 0, fmt.Sprintf("hash file %s unreadable: %v", path, err)
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !isHashLine(line) {
			rejected++
			continue
		}
		if len(lines) >= maxCrackHashes {
			rejected++
			continue
		}
		lines = append(lines, line)
		hashes = append(hashes, credProofHash(line))
	}
	if len(lines) == 0 {
		return nil, nil, rejected, fmt.Sprintf("hash file %s holds no hash-shaped lines (%d rejected)", path, rejected)
	}
	return lines, hashes, rejected, ""
}

// writeCappedHashCopy writes ONLY the validated, capped staged
// lines to a 0600 temp copy and returns its path. phase374
// reconcile: runners previously passed the ORIGINAL hash file to
// the tool, so loadStagedHashes' maxCrackHashes cap was a counting
// cap only - a 10,000-line file would be cracked in full. The tool
// now only ever sees the capped copy.
func writeCappedHashCopy(dir string, lines []string) (string, error) {
	path := filepath.Join(dir, "staged-hashes.txt")
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// redactCrackTail is the ONLY form of cracker output allowed in a
// failure reason. Cracker stdout can carry cracked plaintext
// (fcrackzip "PASSWORD FOUND!!!!: pw == ...", john/hashcat
// hash:password rows); a raw tail leaked it into stats/logs.
// Diagnostics are sacrificed for safety: byte count only.
func redactCrackTail(out []byte) string {
	return fmt.Sprintf("[tool output redacted: %d bytes]", len(out))
}

// crackHashFile resolves the hash file for a crack run: the
// --crack-hashes flag value when given, else <outDir>/hashes.txt.
func crackHashFile(flagFile, outDir string) string {
	if strings.TrimSpace(flagFile) != "" {
		return flagFile
	}
	return filepath.Join(outDir, "hashes.txt")
}

// wordlistFile validates a wordlist path from the environment:
// it must exist and be a regular file. "" when unset/unusable,
// plus the reason to print.
func wordlistFile(envVar string) (string, string) {
	p := strings.TrimSpace(os.Getenv(envVar))
	if p == "" {
		return "", fmt.Sprintf("$%s is not set — point it at a wordlist file", envVar)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", fmt.Sprintf("$%s points at %s, which is unreadable: %v", envVar, p, err)
	}
	if fi.IsDir() {
		return "", fmt.Sprintf("$%s points at %s, which is a directory, not a wordlist", envVar, p)
	}
	return p, ""
}

// readListLines reads a wordlist-style file (users, passwords)
// and returns its non-empty lines, capped at capN. Over the cap
// the file is refused with a reason — a brute-force run must
// never silently run a 10k-line list.
func readListLines(path string, capN int) ([]string, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Sprintf("list file %s unreadable: %v", path, err)
	}
	var out []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		if len(out) > capN {
			return nil, fmt.Sprintf("list file %s holds more than %d entries — trim it first (brute-force caps)", path, capN)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Sprintf("list file %s holds no entries", path)
	}
	return out, ""
}

// ---------------------------------------------------------------------
// Crack result plumbing
// ---------------------------------------------------------------------

// CrackStats is the per-tool crack summary (one entry per tool
// in crack.json). Hashes/Files are sha256 hexes ONLY — never
// hash values, never recovered passwords.
type CrackStats struct {
	Tool      string   `json:"tool"`
	Attempted bool     `json:"attempted"`
	Cracked   int      `json:"cracked"`
	Hashes    []string `json:"hashes_sha256,omitempty"`
	Files     []string `json:"files_sha256,omitempty"`
	Format    string   `json:"format,omitempty"`
	Skipped   bool     `json:"skipped"`
	Reason    string   `json:"reason,omitempty"`
}

// crackCandidate builds the candidate for one cracked hash /
// recovered archive password. The URL is a file:// pseudo-URL
// naming the staged input — a cracked hash has no web target,
// and a file:// URL is fail-closed under validate's generic
// re-GET (the Batch 7 validate branch confirms these by the
// tool's own output instead). Proof carries sha256 only.
func crackCandidate(module, tool, inputURL, hashSHA256, format string, n int) core.Candidate {
	proof := fmt.Sprintf("%s: cracked staged hash sha256:%s", tool, hashSHA256)
	if format != "" {
		proof += " format:" + format
	}
	proof += " | password value never recorded"
	return core.Candidate{
		ID:         fmt.Sprintf("EV-%s-%03d", strings.ToUpper(module), n),
		Module:     "tools_" + module,
		Title:      tool + " cracked a staged hash (format " + format + ")",
		URL:        inputURL,
		Severity:   "Medium",
		Confidence: "Medium",
		OWASP:      "A07",
		CWE:        "CWE-521",
		Proof:      proof,
	}
}

// ---------------------------------------------------------------------
// john - offline hash cracker (forced --format for bare-hex
// staged lines, auto-detect otherwise)
// ---------------------------------------------------------------------

// johnFormatRe pulls the format out of john's "Loaded N password
// hashes (...)" line, e.g. "Loaded 1 password hash (Raw-MD5)".
// The infix between "hash(es)" and "(" is tolerated ("Loaded 2
// password hashes with no different salts (LM ...)"), and only
// the bare format name is captured - not the bracketed detail
// ("Raw-MD5 [MD5 512/512 ...]" yields "Raw-MD5").
var johnFormatRe = regexp.MustCompile(`(?i)Loaded \d+ password hash(?:es)?[^(]*\(\s*([^\s\)\[]+)`)

func parseJohnLoaded(out string) string {
	if m := johnFormatRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// johnFormatForLines returns an explicit john --format for a
// staged hash file whose lines are ALL bare hex hashes of one
// length (32->Raw-MD5, 40->Raw-SHA1, 64->Raw-SHA256,
// 128->Raw-SHA512). john's auto-detect misreads a bare 32-hex
// MD5 as LM (proven live on the laptop: "Loaded 2 password
// hashes with no different salts (LM ...)", 0g), and LM-cracking
// an MD5 can never succeed - so bare-hex lines get a forced
// format. Modular-crypt ($...) and pwdump-style (user:hash)
// lines and mixed lengths return "" (auto-detect).
func johnFormatForLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	length := -1
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "$") || strings.Contains(line, ":") {
			return ""
		}
		if len(line) == 0 {
			return ""
		}
		for _, r := range line {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return ""
			}
		}
		if length == -1 {
			length = len(line)
		} else if len(line) != length {
			return ""
		}
	}
	switch length {
	case 32:
		return "Raw-MD5"
	case 40:
		return "Raw-SHA1"
	case 64:
		return "Raw-SHA256"
	case 128:
		return "Raw-SHA512"
	}
	return ""
}

// parseJohnPot parses a john .pot file: one "hash:password" line
// per cracked hash. Only the COUNT and the hash-side sha256 are
// returned — the password side is never kept. A pot line whose
// password side is empty is not a crack. A leading $dynamic_N$
// tag on the hash side is stripped first (john records dynamic
// formats as "$dynamic_0$<hash>:<password>").
func parseJohnPot(data []byte) []string {
	var hashes []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 || i == len(line)-1 {
			continue
		}
		hash := line[:i]
		// john's pot records dynamic formats as
		// "$dynamic_0$<hash>:<password>" - strip the tag so the
		// proof hash is the sha256 of the staged hash line.
		if strings.HasPrefix(hash, "$dynamic_") {
			if j := strings.Index(hash[len("$dynamic_"):], "$"); j >= 0 {
				hash = hash[len("$dynamic_")+j+1:]
			}
		}
		if hash == "" {
			continue
		}
		hashes = append(hashes, credProofHash(hash))
	}
	return hashes
}

// parseJohnShow parses `john --show` stdout: "user:password:..."
// rows plus a "N password hash(es) cracked, M left" summary
// line. Summary/banner lines are skipped; a row counts only
// when its password field (second colon field) is non-empty.
// Returns the sha256 of each row's first field (the hash or
// username the tool reports) — never the password.
func parseJohnShow(out string) []string {
	var hashes []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "password hash") && strings.Contains(lower, "cracked") {
			continue
		}
		if strings.HasPrefix(lower, "session") || strings.HasPrefix(lower, "loaded") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			continue
		}
		hashes = append(hashes, credProofHash(strings.TrimSpace(parts[0])))
	}
	return hashes
}

// RunJohn cracks the staged hash file with John the Ripper.
// john is WSL-installed on the laptop (inventory class (a)) —
// resolveCredTool takes the native binary when one exists, else
// the WSL route. The run uses a per-run session + pot file in a
// temp dir so no state leaks into ~/.john.
func RunJohn(c *core.Client, s *core.Scope, approved bool, hashFile, wordlist, outDir string, strat *strategy.Strategy) ([]core.Candidate, CrackStats, []string) {
	_ = c
	stats := CrackStats{Tool: "john"}
	if !approved {
		stats.Skipped = true
		stats.Reason = "john: needs --approve crack"
		return nil, stats, []string{stats.Reason}
	}
	if strings.TrimSpace(wordlist) == "" {
		stats.Skipped = true
		stats.Reason = "john: no wordlist — set $" + crackWordlistEnv + " to a wordlist file"
		return nil, stats, []string{stats.Reason}
	}
	lines, hashes, rejected, skip := loadStagedHashes(hashFile)
	if skip != "" {
		stats.Skipped = true
		stats.Reason = "john: " + skip
		return nil, stats, []string{stats.Reason}
	}
	_ = rejected
	stats.Hashes = hashes
	// Bare-hex staged lines get a forced --format (see
	// johnFormatForLines); anything else keeps auto-detect.
	johnFormat := johnFormatForLines(lines)
	tool, tskip := resolveCredTool("john")
	if tskip != "" {
		stats.Skipped = true
		stats.Reason = "john: " + tskip
		return nil, stats, []string{stats.Reason}
	}
	// Lane suitefix-C: stock john rejects the jumbo argv on
	// stderr (stdout empty, tail redacted) — name it up front.
	if !tool.viaWSL && tool.native != "" {
		if why := tools.CapabilityError("john", tool.native); why != "" {
			stats.Skipped = true
			stats.Reason = "john: " + why
			return nil, stats, []string{stats.Reason}
		}
	}
	tmp, err := os.MkdirTemp("", "shikari-john-*")
	if err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("john: cannot make temp dir: %v", err)
		return nil, stats, []string{stats.Reason}
	}
	defer os.RemoveAll(tmp)
	cappedHash, cerr := writeCappedHashCopy(tmp, lines)
	if cerr != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("john: cannot stage capped hash copy: %v", cerr)
		return nil, stats, []string{stats.Reason}
	}
	absHash := absPath(cappedHash)
	session := filepath.Join(tmp, "john")
	pot := filepath.Join(tmp, "john.pot")
	johnArgs := []string{
		"--wordlist=" + tool.path(absPath(wordlist)),
		"--max-run-time=" + strconv.Itoa(johnMaxRunTime),
		"--session=" + tool.path(session),
		"--pot=" + tool.path(pot),
	}
	if johnFormat != "" {
		johnArgs = append(johnArgs, "--format="+johnFormat)
	}
	johnArgs = append(johnArgs, tool.path(absHash))
	out, _, timedOut, runErr := tool.runStrat(crackTimeout, -1, strat, johnArgs...)
	stats.Attempted = true
	if timedOut {
		stats.Reason = fmt.Sprintf("john: timed out after %s (max %d hashes, run capped)", crackTimeout, len(lines))
		return nil, stats, []string{stats.Reason}
	}
	if runErr != nil {
		// Lane suitefix-C: stock john (non-jumbo) rejects
		// --pot/--max-run-time/Raw-* formats; name that env
		// fact instead of a redacted 0-byte tail.
		if strings.Contains(string(out), "Unknown option") || strings.Contains(string(out), "Unknown ciphertext format") {
			stats.Reason = "john: stock john without john-jumbo options/formats (--pot, --max-run-time, Raw-MD5) — install john-jumbo (Kali john); crack not run"
			return nil, stats, []string{stats.Reason}
		}
		stats.Reason = fmt.Sprintf("john: %s failed: %v (%s)", tool.name, runErr, redactCrackTail(out))
		return nil, stats, []string{stats.Reason}
	}
	stats.Format = parseJohnLoaded(string(out))
	// Results live in the .pot file; fall back to --show when
	// the pot file is absent (an older john may ignore --pot).
	var cracked []string
	if data, rerr := os.ReadFile(pot); rerr == nil {
		cracked = parseJohnPot(data)
	}
	if len(cracked) == 0 {
		showArgs := []string{
			"--show",
			"--session=" + tool.path(session),
			"--pot=" + tool.path(pot),
		}
		if johnFormat != "" {
			showArgs = append(showArgs, "--format="+johnFormat)
		}
		showArgs = append(showArgs, tool.path(absHash))
		showOut, _, _, _ := tool.runStrat(crackTimeout, -1, strat, showArgs...)
		cracked = parseJohnShow(string(showOut))
	}
	stats.Cracked = len(cracked)
	stats.Reason = fmt.Sprintf("john: %d of %d staged hash(es) cracked (format %s)", len(cracked), len(lines), stats.Format)
	var cands []core.Candidate
	for i, h := range cracked {
		cands = append(cands, crackCandidate("john", "john", "file://hashes.txt", h, stats.Format, i+1))
	}
	if werr := writeReconSummary(outDir, "john.json", stats); werr != nil {
		return cands, stats, []string{fmt.Sprintf("john: could not write john.json: %v", werr)}
	}
	return cands, stats, nil
}

// ---------------------------------------------------------------------
// hashcat — offline hash cracker (mode REQUIRED, no auto-detect)
// ---------------------------------------------------------------------

// parseHashcatOut parses hashcat's -o file: one "hash:password"
// line per cracked hash. Only the COUNT and the hash-side sha256
// are returned — the password side is never kept.
func parseHashcatOut(data []byte) []string {
	var hashes []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.LastIndex(line, ":")
		if i <= 0 || i == len(line)-1 {
			continue
		}
		hashes = append(hashes, credProofHash(line[:i]))
	}
	return hashes
}

// RunHashcat cracks the staged hash file with hashcat. Unlike
// john, hashcat CANNOT auto-detect the hash type: mode is the
// hashcat -m number (0 = MD5, 1000 = NTLM, 1800 = sha512crypt,
// ...). Without --hashcat-mode the runner skips and names the
// flag instead of guessing a mode and cracking the wrong thing.
func RunHashcat(c *core.Client, s *core.Scope, approved bool, hashFile, wordlist, mode, outDir string, strat *strategy.Strategy) ([]core.Candidate, CrackStats, []string) {
	_ = c
	stats := CrackStats{Tool: "hashcat"}
	if !approved {
		stats.Skipped = true
		stats.Reason = "hashcat: needs --approve crack"
		return nil, stats, []string{stats.Reason}
	}
	if strings.TrimSpace(wordlist) == "" {
		stats.Skipped = true
		stats.Reason = "hashcat: no wordlist — set $" + crackWordlistEnv + " to a wordlist file"
		return nil, stats, []string{stats.Reason}
	}
	if strings.TrimSpace(mode) == "" {
		stats.Skipped = true
		stats.Reason = "hashcat: no hash mode — pass --hashcat-mode <n> (hashcat -m; e.g. 0 MD5, 1000 NTLM, 1800 sha512crypt). Hashcat cannot auto-detect the mode."
		return nil, stats, []string{stats.Reason}
	}
	if _, err := strconv.Atoi(strings.TrimSpace(mode)); err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("hashcat: --hashcat-mode %q is not a number", mode)
		return nil, stats, []string{stats.Reason}
	}
	lines, hashes, _, skip := loadStagedHashes(hashFile)
	if skip != "" {
		stats.Skipped = true
		stats.Reason = "hashcat: " + skip
		return nil, stats, []string{stats.Reason}
	}
	stats.Hashes = hashes
	stats.Format = "mode-" + strings.TrimSpace(mode)
	tool, tskip := resolveCredTool("hashcat")
	if tskip != "" {
		stats.Skipped = true
		stats.Reason = "hashcat: " + tskip
		return nil, stats, []string{stats.Reason}
	}
	tmp, err := os.MkdirTemp("", "shikari-hashcat-*")
	if err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("hashcat: cannot make temp dir: %v", err)
		return nil, stats, []string{stats.Reason}
	}
	defer os.RemoveAll(tmp)
	cappedHash, cerr := writeCappedHashCopy(tmp, lines)
	if cerr != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("hashcat: cannot stage capped hash copy: %v", cerr)
		return nil, stats, []string{stats.Reason}
	}
	outFile := filepath.Join(tmp, "hashcat-out.txt")
	potFile := filepath.Join(tmp, "hashcat.pot")
	// hashcat exits 1 when it exhausts the wordlist without
	// cracking every hash — that is a result (0 cracked), not a
	// failure, so exit 1 is tolerated and the -o file decides.
	out, _, timedOut, runErr := tool.runStrat(crackTimeout, 1, strat,
		"-m", strings.TrimSpace(mode),
		tool.path(absPath(cappedHash)),
		tool.path(absPath(wordlist)),
		"--potfile-path", tool.path(potFile),
		"-o", tool.path(outFile),
		"--quiet",
		"--runtime", strconv.Itoa(hashcatRuntime))
	stats.Attempted = true
	if timedOut {
		stats.Reason = fmt.Sprintf("hashcat: timed out after %s (max %d hashes, run capped)", crackTimeout, len(lines))
		return nil, stats, []string{stats.Reason}
	}
	if runErr != nil {
		stats.Reason = fmt.Sprintf("hashcat: %s failed: %v (%s)", tool.name, runErr, redactCrackTail(out))
		return nil, stats, []string{stats.Reason}
	}
	var cracked []string
	if data, rerr := os.ReadFile(outFile); rerr == nil {
		cracked = parseHashcatOut(data)
	}
	stats.Cracked = len(cracked)
	stats.Reason = fmt.Sprintf("hashcat: %d of %d staged hash(es) cracked (mode %s)", len(cracked), len(lines), strings.TrimSpace(mode))
	var cands []core.Candidate
	for i, h := range cracked {
		cands = append(cands, crackCandidate("hashcat", "hashcat", "file://hashes.txt", h, stats.Format, i+1))
	}
	if werr := writeReconSummary(outDir, "hashcat.json", stats); werr != nil {
		return cands, stats, []string{fmt.Sprintf("hashcat: could not write hashcat.json: %v", werr)}
	}
	return cands, stats, nil
}

// ---------------------------------------------------------------------
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// RunCrackAll — the --approve crack phase orchestrator
// ---------------------------------------------------------------------

// CrackAllStats is the crack.json summary: one entry per offline
// tool, plus the staged-input inventory (sha256 only).
type CrackAllStats struct {
	Tool       string       `json:"tool"`
	HashFile   string       `json:"hash_file,omitempty"`
	Hashes     []string     `json:"hashes_sha256,omitempty"`
	Tools      []CrackStats `json:"tools"`
	Candidates int          `json:"candidates"`
	Skipped    bool         `json:"skipped"`
	Reason     string       `json:"reason,omitempty"`
}

// RunCrackAll runs the whole offline phase: john + hashcat +
// ophcrack over the staged hash file (when present), then one
// archive cracker per staged protected file. Each tool runs
// independently — one tool missing never blocks the others.
// Returns candidates (possibly empty) plus a skip reason per
// tool that did not run; main.go prints the skips and appends
// the candidates.
func RunCrackAll(c *core.Client, s *core.Scope, approved bool, hashFlagFile, wordlist, hashcatMode string, outDir string, strat *strategy.Strategy) ([]core.Candidate, CrackAllStats, []string) {
	_ = c
	stats := CrackAllStats{Tool: "crack"}
	var cands []core.Candidate
	var skips []string
	if !approved {
		stats.Skipped = true
		stats.Reason = "crack: needs --approve crack"
		return nil, stats, []string{stats.Reason}
	}
	hashFile := crackHashFile(hashFlagFile, outDir)
	if _, err := os.Stat(hashFile); err == nil {
		stats.HashFile = filepath.Base(hashFile)
		if _, hashes, _, skip := loadStagedHashes(hashFile); skip == "" {
			stats.Hashes = hashes
		}
		jCands, jStats, jSkips := RunJohn(c, s, true, hashFile, wordlist, outDir, nil)
		stats.Tools = append(stats.Tools, jStats)
		skips = append(skips, jSkips...)
		cands = append(cands, jCands...)
		hCands, hStats, hSkips := RunHashcat(c, s, true, hashFile, wordlist, hashcatMode, outDir, strat)
		stats.Tools = append(stats.Tools, hStats)
		skips = append(skips, hSkips...)
		cands = append(cands, hCands...)
	} else {
		skips = append(skips, "crack: no hash file staged — put in-scope hashes in "+hashFile+" (or pass --crack-hashes <file>)")
	}
	if len(stats.Tools) == 0 {
		skips = append(skips, "crack: nothing staged — no hash file and see crack.json")
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "crack", "hash_file": stats.HashFile, "hashes": stats.Hashes,
		"tools":      stats.Tools,
		"candidates": stats.Candidates, "skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "crack.json", summary); werr != nil {
		return cands, stats, append(skips, fmt.Sprintf("crack: could not write crack.json: %v", werr))
	}
	// A run that staged nothing AND recorded no tool attempt is
	// a skip, not "0 cracked" — the reasons above name what is
	// missing.
	if len(cands) == 0 && len(stats.Tools) == 0 {
		stats.Skipped = true
	}
	return cands, stats, skips
}
