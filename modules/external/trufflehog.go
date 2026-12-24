// trufflehog secret scan (tools lane, 2026-11-27).
//
// RunTrufflehog scans the JavaScript the hunt already collected —
// the inventory's .js endpoints, fetched through the scope-guarded
// client into a temp dir — with `trufflehog filesystem --json` and
// turns each detector hit into a tools_trufflehog candidate.
//
// Safety, three rules that are load-bearing:
//  1. --no-verification, ALWAYS. Verifying a found secret would
//     authenticate to a third-party service with a credential that
//     may be real and is not ours. Every hit is therefore
//     UNVERIFIED by construction: Low severity, Medium confidence,
//     "rotate the credential and re-scan" — never a confirmed
//     live-secret finding. (tools/pipelines.json documents a
//     verify-in-validate variant; this lane deliberately does NOT
//     implement it. Validate re-runs the scan and confirms only
//     that the same detector still flags the same secret hash —
//     pattern persistence, not liveness.)
//  2. The secret VALUE is never stored. The NDJSON Raw field is
//     hashed (sha256) at parse time and dropped; the candidate
//     carries detector + file + hash only. A re-run of trufflehog
//     reproduces the value for the triager; our artifacts never
//     hold it.
//  3. --no-update: no self-update HTTP check to github on every
//     hunt (the nuclei -disable-update-check precedent). The
//     documented argv in tools/pipelines.json omits it, so the run
//     carries a PIPELINE DRIFT note — accepted, the egress is
//     worse than the note.
//  4. Staging fetches the RAW body (GetFullRaw, not GetFull).
//     GetFull redacts secret shapes out of the body first: a
//     ghp_ token in an email-shaped URL, or an apiKey:/Bearer
//     shape in JS, would be stripped before trufflehog ever
//     sees the file, and the scan would correctly find nothing
//     (the Batch 3 redaction defect, same shape as the
//     .git/config case). The staged copies live in a temp dir
//     the caller deletes after the run, and candidates carry
//     sha256 hashes only; the raw body is never logged, stored
//     or emitted. Enforced by TestGetFullRawCallersRestricted
//     (root package), which allowlists this file.
package external

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// trufflehogTimeout bounds one trufflehog filesystem scan.
const trufflehogTimeout = 120 * time.Second

// maxTrufflehogFiles caps the JS files fetched per hunt (each is
// up to the client's 4 MiB GetFull cap; the temp dir is removed
// after the scan).
const maxTrufflehogFiles = 20

// trufflehogHit is one detector hit with the secret already
// reduced to its hash. Raw is NEVER stored in this struct — the
// parser hashes it and drops it (see the package comment, rule 2).
type trufflehogHit struct {
	Detector string // e.g. "AWS", "Github"
	File     string // temp path from the scan; the caller maps it back to the source URL
	RawHash  string // sha256 hex of the raw secret
	Verified bool
}

// trufflehogLine is one NDJSON line of `trufflehog filesystem
// --json` output. Only the fields the parser needs are modelled;
// Raw is read to hash it, then dropped.
type trufflehogLine struct {
	DetectorName   string `json:"DetectorName"`
	DetectorType   int    `json:"DetectorType"`
	Verified       bool   `json:"Verified"`
	Raw            string `json:"Raw"`
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}

// parseTrufflehog parses `trufflehog filesystem --json` NDJSON
// output into hits. A line without a detector name and a raw value
// is skipped (a detector that found nothing emits nothing); a line
// without a file path is skipped (it cannot be attributed to a
// source URL). The raw secret is hashed and never retained.
func parseTrufflehog(data []byte) []trufflehogHit {
	var hits []trufflehogHit
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var l trufflehogLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			continue
		}
		if l.Raw == "" {
			continue
		}
		detector := strings.TrimSpace(l.DetectorName)
		if detector == "" {
			if l.DetectorType == 0 {
				continue
			}
			detector = fmt.Sprintf("detector-%d", l.DetectorType)
		}
		file := strings.TrimSpace(l.SourceMetadata.Data.Filesystem.File)
		if file == "" {
			continue
		}
		sum := sha256.Sum256([]byte(l.Raw))
		hits = append(hits, trufflehogHit{
			Detector: detector,
			File:     file,
			RawHash:  hex.EncodeToString(sum[:]),
			Verified: l.Verified,
		})
	}
	return hits
}

// runTrufflehogScan runs trufflehog over dir (which holds only the
// files the caller staged) and returns the parsed hits. The argv
// matches tools/pipelines.json except --no-update (see the package
// comment, rule 3). A non-zero exit with parseable hits still
// returns the hits — the findings matter more than the exit code.
// assertTrufflehogNoVerification is the --no-verification
// assertion: after fragments, the pin must be present and no
// verification-enabling flag may appear in ANY form (exact or
// --flag=value; the old exact-token check let
// --no-no-verification=true / --verifier=x slip through).
// Fail closed.
func assertTrufflehogNoVerification(argv []string) error {
	hasNoVerify := false
	for _, a := range argv {
		key := a
		if i := strings.Index(a, "="); i >= 0 {
			key = a[:i]
		}
		switch key {
		case "--no-verification":
			hasNoVerify = true
		case "--no-no-verification", "--verifier", "--config", "--results", "--only-verified":
			return fmt.Errorf("trufflehog: verification-enabling fragment %q refused (gate breach prevented)", a)
		}
	}
	if !hasNoVerify {
		return fmt.Errorf("trufflehog: --no-verification missing after fragments; refusing to run")
	}
	return nil
}

func runTrufflehogScan(dir string, strat *strategy.Strategy) ([]trufflehogHit, string, error) {
	path, _, ok := tools.Resolve("trufflehog")
	if !ok {
		return nil, "", fmt.Errorf("trufflehog not installed - run `shikari tools install trufflehog`")
	}
	argv := []string{path, "filesystem", "--json", "--no-verification", "--no-update", "--concurrency=2", dir} // batch10: --no-verification permanent, never verify a found secret
	argv = strategy.ApplyFragments(argv, strat)
	if err := assertTrufflehogNoVerification(argv); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithCancel(core.HuntContext()) // lane C toolwatch soft below
	events.Emit(events.ToolStart(argv))
	start := time.Now()
	cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
	// Stdout only is returned (stderr captured separately):
	// mixing them into the NDJSON stream would break parsing.
	watched := runWatchedCmd(ctx, cancel, cmd, "trufflehog", argv, trufflehogTimeout, 0, nil)
	out, runErr := watched.Out, watched.Err
	timedOut := watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	if timedOut {
		hits := parseTrufflehog(out) // partial harvest kept
		note := watchNote("trufflehog", trufflehogTimeout, watched.Verdict)
		events.Emit(events.ToolDone(argv, -1, ms, note+" on "+dir))
		parsed := len(hits)
		core.JournalToolRunParsed("trufflehog", argv, -1, ms, out, watched.Stderr, note, &parsed, "partial harvest on watcher kill")
		if len(hits) > 0 {
			return hits, note + " (partial harvest: hits kept)", nil
		}
		return nil, "", fmt.Errorf("%s", note)
	}
	hits := parseTrufflehog(out)
	if runErr != nil && len(hits) == 0 {
		note := fmt.Sprintf("trufflehog failed (exit %d)", exit)
		events.Emit(events.ToolDone(argv, exit, ms, note))
		core.JournalToolRun("trufflehog", argv, exit, ms, out, nil, note)
		return nil, "", fmt.Errorf("%s", note)
	}
	events.Emit(events.ToolDone(argv, exit, ms, fmt.Sprintf("trufflehog: %d secret hit(s)", len(hits))))
	// Parsed NDJSON proof: 0 hits with empty stdout is a proven
	// clean scan (done, not degraded-empty); hits with a
	// non-zero exit are findings (done, not failed).
	parsed := len(hits)
	core.JournalToolRunParsed("trufflehog", argv, exit, ms, out, nil, "", &parsed, "parsed NDJSON hits; --no-verification")
	return hits, "", nil
}

// collectTrufflehogJS returns the inventory's JavaScript file URLs:
// path suffix .js, in-scope hosts only, capped at
// maxTrufflehogFiles (first-seen order). JS endpoints are Kind
// "static" rows, so the filter is by path suffix, not Kind.
func collectTrufflehogJS(inv discovery.Inventory, s *core.Scope) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= maxTrufflehogFiles {
			break
		}
		if !strings.HasSuffix(strings.ToLower(ep.Path), ".js") {
			continue
		}
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, ep.URL)
	}
	return out
}

// stageTrufflehogJS fetches each URL through the scope-guarded
// client into tmp - one file per URL, named by the URL's sha256
// (a URL path must never become a filesystem path) - and returns
// the temp-path -> source-URL map and the fetch count. The fetch
// is GetFullRaw, NOT GetFull: GetFull redacts secret shapes out
// of the body first (a ghp_ token in an email-shaped URL, or an
// apiKey:/Bearer shape in JS, becomes [EMAIL-REDACTED] /
// [KEY-REDACTED] / [TOKEN-REDACTED]) before trufflehog ever sees
// the file, and the scan would correctly find nothing - the
// identical defect the Batch 3 redaction fix closed for the
// secrets runners. The staged copies hold raw bytes only until
// the caller removes the temp dir; candidates carry sha256 hashes
// only, never secret values. Enforced by
// TestGetFullRawCallersRestricted (root package).
func stageTrufflehogJS(c *core.Client, jsURLs []string, tmp string) (map[string]string, int) {
	fileOf := map[string]string{} // temp path -> source URL
	fetched := 0
	for _, u := range jsURLs {
		res, err := c.GetFullRaw(u)
		if err != nil || res == nil || res.Status != 200 {
			continue
		}
		sum := sha256.Sum256([]byte(u))
		p := filepath.Join(tmp, hex.EncodeToString(sum[:])+".js")
		if err := os.WriteFile(p, []byte(res.Body), 0o644); err != nil {
			continue
		}
		fileOf[p] = u
		fetched++
	}
	return fileOf, fetched
}

// RunTrufflehog fetches the inventory's JavaScript files through
// the scope-guarded client, scans the staged copies with
// trufflehog, and returns one candidate per distinct secret
// (dedup key: detector + file + secret hash — two different
// secrets of the same detector in one file are two candidates).
// skip is non-empty when the run did not happen (missing binary,
// no JS files, nothing fetchable); err is non-nil only when the
// scan itself failed. The secret value never appears in a
// candidate (see the package comment, rule 2).
func RunTrufflehog(c *core.Client, inv discovery.Inventory, s *core.Scope, strat *strategy.Strategy) ([]core.Candidate, string, error) {
	if _, _, ok := tools.Resolve("trufflehog"); !ok {
		return nil, "trufflehog not installed - run `shikari tools install trufflehog`", nil
	}
	jsURLs := collectTrufflehogJS(inv, s)
	if len(jsURLs) == 0 {
		return nil, "trufflehog: no JavaScript files in the inventory", nil
	}
	tmp, err := os.MkdirTemp("", "shikari-trufflehog-*")
	if err != nil {
		return nil, "", fmt.Errorf("trufflehog: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	// Stage each fetched file under its URL's sha256 (a URL path
	// must never become a filesystem path — "../" in a chunk URL
	// would escape the temp dir).
	fileOf, fetched := stageTrufflehogJS(c, jsURLs, tmp)
	if fetched == 0 {
		return nil, "trufflehog: no JavaScript files could be fetched", nil
	}
	hits, _, err := runTrufflehogScan(tmp, strat)
	if err != nil {
		return nil, "", err
	}
	seen := map[string]bool{}
	var cands []core.Candidate
	n := 0
	for _, h := range hits {
		src, ok := fileOf[h.File]
		if !ok {
			// A hit on a file this run did not stage (should not
			// happen — the temp dir holds only staged files).
			continue
		}
		key := h.Detector + "\n" + src + "\n" + h.RawHash
		if seen[key] {
			continue
		}
		seen[key] = true
		n++
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-TRUFFLEHOG-%03d", n),
			Module:     "tools_trufflehog",
			Title:      "Trufflehog: " + h.Detector + " secret pattern in " + src,
			URL:        src,
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A07",
			CWE:        "CWE-798",
			Proof: fmt.Sprintf("trufflehog:%s sha256:%s file=%s verified=%v | %s pattern in %s; secret value never stored — rotate the credential and re-scan to confirm removal",
				h.Detector, h.RawHash, src, h.Verified, h.Detector, src),
		})
	}
	return cands, "", nil
}

// ReconfirmTrufflehogFile re-runs trufflehog on one file (by URL)
// and reports whether the same detector still flags the same
// secret hash. It confirms PATTERN PERSISTENCE, never liveness —
// the scan runs with --no-verification (see the package comment,
// rule 1), so a re-confirmed candidate stays Low with a
// rotate-manually note.
func ReconfirmTrufflehogFile(c *core.Client, fileURL, detector, wantHash string) (bool, string) {
	if fileURL == "" || detector == "" || wantHash == "" {
		return false, "no file/detector/hash in proof — cannot re-confirm"
	}
	if _, _, ok := tools.Resolve("trufflehog"); !ok {
		return false, "trufflehog not installed - cannot re-confirm"
	}
	// Raw body, same reason as the hunt staging: re-confirmation
	// re-scans the staged file, so it must hold the real bytes.
	res, err := c.GetFullRaw(fileURL)
	if err != nil || res == nil || res.Status != 200 {
		return false, "re-fetch of the file failed"
	}
	tmp, err := os.MkdirTemp("", "shikari-trufflehog-reconfirm-*")
	if err != nil {
		return false, fmt.Sprintf("cannot make temp dir: %v", err)
	}
	defer os.RemoveAll(tmp)
	sum := sha256.Sum256([]byte(fileURL))
	p := filepath.Join(tmp, hex.EncodeToString(sum[:])+".js")
	if err := os.WriteFile(p, []byte(res.Body), 0o644); err != nil {
		return false, fmt.Sprintf("cannot stage the file: %v", err)
	}
	hits, _, err := runTrufflehogScan(tmp, nil)
	if err != nil {
		return false, err.Error()
	}
	for _, h := range hits {
		if h.Detector == detector && h.RawHash == wantHash {
			return true, "reproduced: " + detector + " still flags the same secret hash in " + fileURL
		}
	}
	return false, "secret pattern no longer present in " + fileURL
}
