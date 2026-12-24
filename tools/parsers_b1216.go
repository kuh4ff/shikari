package tools

// Batch12-16: redacted crack-lane parser. Cracked plaintext must
// never enter the asset store, logs, proof or session book: each
// found line becomes a Candidate carrying only a sha256
// fingerprint of the line and the tool name. Error tails and
// banner lines are not candidates.

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var crackFoundRe = regexp.MustCompile(`(?i)(password found|pw ==|cracked|good_password|found password|login:|password:)`)

// ParseCrackFoundLines parses cracker output into hash-only
// candidate records. The raw line (which may contain the
// plaintext password) is hashed, never stored.
func ParseCrackFoundLines(tool, raw string) []ParsedRecord {
	var out []ParsedRecord
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !crackFoundRe.MatchString(line) {
			continue
		}
		// Negative phrasing guard: not-found lines never confirm.
		low := strings.ToLower(line)
		if strings.Contains(low, "not found") || strings.Contains(low, "no password") || strings.Contains(low, "0 cracked") {
			continue
		}
		sum := sha256.Sum256([]byte(line))
		fp := "sha256:" + hex.EncodeToString(sum[:])[:16]
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, ParsedRecord{
			Kind:   KindCandidate,
			Value:  "cracked:" + fp,
			Source: tool,
			Fields: map[string]string{"class": "credential-cracked", "proof": fp, "plaintext": "redacted-never-stored"},
		})
	}
	return out
}
