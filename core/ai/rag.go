package ai

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
)

// Entry is one signed RAG knowledge entry. Hash is SHA-256 of Text;
// an entry whose hash does not match is ignored (tamper-evident).
type Entry struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Hash string `json:"hash"`
}

// HashText computes the canonical hash of an entry's text.
func HashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Load reads a knowledge base and returns only entries whose hash
// verifies. Tampered entries are dropped, never used.
func Load(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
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
