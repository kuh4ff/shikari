// Lexical retrieval over the signed knowledge base + past hunt
// evidence (core/ai/rag.go, second half).
//
// This is TF-IDF cosine retrieval over tokens — lexical, not
// "vector embeddings". There is no embedding model, no external
// service, and none is claimed: the score is a cosine over
// TF-IDF-weighted token vectors, computed locally from the corpus
// itself. Honest naming matters: a triager who reads "vector
// embeddings" here would rightly ask which model produced them.
//
// The corpus is the signed knowledge entries (K01..K18, hash-verified
// by Load) plus past hunt evidence (candidates.json / findings.json
// rows, turned into documents by BuildCorpus). Retrieval never
// changes a severity and never creates a finding — it only tells
// the DAG which knowledge entry a proposal is about, so drafts can
// cite it.
package ai

import (
	"math"
	"regexp"
	"sort"
	"strings"
)

// Doc is one retrievable document: a knowledge entry or one row of
// past hunt evidence. ID is the stable citation (K01.. or a
// candidate ID like EV-H13-001).
type Doc struct {
	ID   string
	Text string
}

// Scored is one retrieval hit with its cosine score (0..1).
type Scored struct {
	Doc   Doc
	Score float64
}

// stopwords are dropped before indexing: they carry no topic signal
// and would otherwise dominate the cosine.
var stopwords = map[string]bool{
	"the": true, "a": true, "an": true, "is": true, "are": true,
	"was": true, "were": true, "be": true, "been": true, "being": true,
	"of": true, "to": true, "in": true, "on": true, "for": true,
	"and": true, "or": true, "with": true, "by": true, "at": true,
	"from": true, "as": true, "it": true, "its": true, "this": true,
	"that": true, "only": true, "when": true, "must": true, "not": true,
	"no": true, "do": true, "does": true, "did": true, "can": true,
	"will": true, "would": true, "should": true, "if": true, "then": true,
	"than": true, "into": true, "over": true, "under": true, "after": true,
	"before": true, "between": true, "each": true, "any": true, "all": true,
	"how": true, "what": true, "which": true, "who": true, "whom": true,
	"where": true, "why": true, "there": true, "here": true,
}

var tokenRe = regexp.MustCompile(`[a-z0-9]+`)

// tokenize lowercases, splits on non-alphanumerics, and drops
// stopwords and 1-letter tokens. "H01" survives as "h01"; "BOLA"
// survives as "bola".
func tokenize(text string) []string {
	var out []string
	for _, tok := range tokenRe.FindAllString(strings.ToLower(text), -1) {
		if len(tok) < 2 || stopwords[tok] {
			continue
		}
		out = append(out, tok)
	}
	return out
}

// Index is a TF-IDF index over a fixed corpus. IDF comes from the
// corpus itself; there is no pretrained model anywhere in this file.
type Index struct {
	docs []Doc
	df   map[string]int // term -> number of docs containing it
	vecs []map[string]float64
	norm []float64
}

// BuildIndex indexes docs. An empty corpus yields an empty index
// whose Retrieve always returns nothing.
func BuildIndex(docs []Doc) *Index {
	ix := &Index{docs: docs, df: map[string]int{}}
	for _, d := range docs {
		seen := map[string]bool{}
		for _, tok := range tokenize(d.Text) {
			if !seen[tok] {
				seen[tok] = true
				ix.df[tok]++
			}
		}
	}
	ix.vecs = make([]map[string]float64, len(docs))
	ix.norm = make([]float64, len(docs))
	for i, d := range docs {
		tf := map[string]int{}
		for _, tok := range tokenize(d.Text) {
			tf[tok]++
		}
		// Sorted keys: the norm sum must accumulate in a fixed
		// order, or float rounding varies run to run (same class
		// of bug as the dot product — see Retrieve).
		keys := make([]string, 0, len(tf))
		for tok := range tf {
			keys = append(keys, tok)
		}
		sort.Strings(keys)
		vec := map[string]float64{}
		sum := 0.0
		for _, tok := range keys {
			w := (1 + math.Log(float64(tf[tok]))) * ix.idf(tok)
			vec[tok] = w
			sum += w * w
		}
		ix.vecs[i] = vec
		ix.norm[i] = math.Sqrt(sum)
	}
	return ix
}

// idf is log((N+1)/(df+1)) + 1: unseen terms get the max weight,
// terms in every document get ~1.
func (ix *Index) idf(term string) float64 {
	return math.Log(float64(len(ix.docs)+1)/float64(ix.df[term]+1)) + 1
}

// Retrieve returns the topN documents by cosine similarity to the
// query, best first. A query with no indexed term, or an empty
// corpus, returns nothing — never a zero-score hit dressed up as
// a match. Ties break by document ID so results are deterministic.
func (ix *Index) Retrieve(query string, topN int) []Scored {
	if topN <= 0 || len(ix.docs) == 0 {
		return nil
	}
	qtf := map[string]int{}
	for _, tok := range tokenize(query) {
		qtf[tok]++
	}
	if len(qtf) == 0 {
		return nil
	}
	// Sorted query tokens, built BEFORE the weights: both the
	// query-norm sum and the dot product must accumulate in a
	// fixed order (see the note at the dot loop below).
	qtokens := make([]string, 0, len(qtf))
	for tok := range qtf {
		qtokens = append(qtokens, tok)
	}
	sort.Strings(qtokens)
	qvec := map[string]float64{}
	qsum := 0.0
	for _, tok := range qtokens {
		if ix.df[tok] == 0 {
			continue // term never seen: contributes nothing
		}
		w := (1 + math.Log(float64(qtf[tok]))) * ix.idf(tok)
		qvec[tok] = w
		qsum += w * w
	}
	if len(qvec) == 0 {
		return nil
	}
	qnorm := math.Sqrt(qsum)
	// Sorted query tokens: the dot product below accumulates over
	// them, and Go map iteration order would make the float sum
	// vary run to run (TestRetrieveDeterministic caught this once
	// the KB grew to 18 entries — identical calls scored K17 as
	// 0.12944737154926128 vs ...13). Determinism is a contract:
	// same corpus, same query, same scores, every run.
	var scored []Scored
	for i, d := range ix.docs {
		dot := 0.0
		for _, tok := range qtokens {
			dot += qvec[tok] * ix.vecs[i][tok]
		}
		if dot == 0 || ix.norm[i] == 0 {
			continue
		}
		scored = append(scored, Scored{Doc: d, Score: dot / (qnorm * ix.norm[i])})
	}
	sort.Slice(scored, func(a, b int) bool {
		if scored[a].Score != scored[b].Score {
			return scored[a].Score > scored[b].Score
		}
		return scored[a].Doc.ID < scored[b].Doc.ID
	})
	if len(scored) > topN {
		scored = scored[:topN]
	}
	return scored
}

// KnowledgeDocs turns signed knowledge entries into retrievable
// documents. Shared by BuildCorpus and the golden-set eval, so the
// test corpus and the production corpus build the same documents.
func KnowledgeDocs(entries []Entry) []Doc {
	var docs []Doc
	for _, e := range entries {
		docs = append(docs, Doc{ID: e.ID, Text: e.Text})
	}
	return docs
}

// BuildCorpus turns a run's knowledge entries + past hunt evidence
// into retrievable documents. Knowledge entries keep their K-IDs;
// candidates and findings keep their candidate IDs, with the module
// and title as text. Duplicate IDs are kept once (findings win —
// they are the confirmed version of a candidate).
//
// NOTE: the URL is deliberately NOT in the document text. A
// proposal and a candidate for the same endpoint share the whole
// URL (host, path, chunk hash) — those rare tokens would swamp
// the cosine and retrieval would match on "same URL" instead of
// "same topic". Retrieval is topic matching; the URL stays in the
// candidate record, where a human can see it.
func BuildCorpus(rd *RunData) []Doc {
	docs := KnowledgeDocs(rd.Knowledge)
	seen := map[string]bool{}
	for _, d := range docs {
		seen[d.ID] = true
	}
	add := func(id, text string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		docs = append(docs, Doc{ID: id, Text: text})
	}
	for _, f := range rd.Findings {
		add(f.ID, f.Module+" "+f.Title)
	}
	for _, cd := range rd.Candidates {
		add(cd.ID, cd.Module+" "+cd.Title)
	}
	return docs
}
