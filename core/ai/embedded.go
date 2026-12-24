package ai

import (
	_ "embed"
	"encoding/json"
)

// Embedded knowledge base (plan/34): the signed RAG entries,
// compiled into the binary so `ai --plan` works from any working
// directory — a scratch scan dir has no ai/knowledge.json, and
// the old cwd-relative fallback silently left the KB empty (the
// final4 run retrieved only past-evidence docs; K01..K05 were
// never in the corpus).
//
// Precedence: a knowledge.json file next to the run (dir/ai/ or
// ./ai/) always wins over the embedded copy, so the KB can still
// be updated without rebuilding. The embedded copy is only the
// fallback, and it is hash-verified exactly like the file — a
// tampered entry is dropped, never used.
//
// The embedded file is a COPY of ai/knowledge.json (go:embed
// cannot reach outside the package directory). The two must stay
// byte-identical — TestEmbeddedKBMatchesRepoCopy fails the build
// if they drift. Update both, or update ai/knowledge.json and
// copy it here.
//
//go:embed knowledge.json
var embeddedKnowledge []byte

// LoadEmbedded parses the embedded knowledge base and returns
// only the entries whose hash verifies.
func LoadEmbedded() ([]Entry, error) {
	var entries []Entry
	if err := json.Unmarshal(embeddedKnowledge, &entries); err != nil {
		return nil, err
	}
	var valid []Entry
	for _, e := range entries {
		if e.Hash == HashText(e.Text) {
			valid = append(valid, e)
		}
	}
	if valid == nil {
		valid = []Entry{}
	}
	return valid, nil
}
