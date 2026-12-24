package ai

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Wave4-B plan-diff compiler + strategy queue routing.
//
// Research pattern (wave4-orchestration-research.md): the model
// proposes a structured plan diff, deterministic code compiles it.
// The compiler is the only path from an AI suggestion to the
// strategy queue (ai-queue.json): unknown hunter/tool ids,
// out-of-inventory URLs, duplicates and shell-shaped text are
// rejected with a recorded reason, never silently dropped and
// never executed. The queue schema deliberately has NO severity,
// status or confirmed field - AI cannot set them because there is
// nowhere to write them. Queue items are advisory work proposals;
// the existing hunt/plan approval gates still own execution.

// QueueItem is one compiled advisory work proposal.
type QueueItem struct {
	Hunter    string `json:"hunter"`
	URL       string `json:"url,omitempty"`
	Rationale string `json:"rationale,omitempty"`
	Source    string `json:"source"`
	Advisory  bool   `json:"advisory"`
}

// RejectedItem is a compiler receipt for a refused suggestion.
type RejectedItem struct {
	Proposal string `json:"proposal"`
	Reason   string `json:"reason"`
	Source   string `json:"source"`
}

// PlanQueue is the ai-queue.json artifact: the single routing
// contract from planner/correlate suggestions into the strategy
// queue. Deterministic (AI OFF) and model-assisted runs write the
// same shape.
type PlanQueue struct {
	SchemaVersion int            `json:"schema_version"`
	Kind          string         `json:"kind"`
	Advisory      bool           `json:"advisory"`
	Source        string         `json:"source"`
	Items         []QueueItem    `json:"items"`
	Rejected      []RejectedItem `json:"rejected"`
}

// QueueFileName is the queue artifact name inside a run dir.
const QueueFileName = "ai-queue.json"

// knownToolIDs are the only hunter/tool ids a suggestion may name:
// the DAG hunter set plus every tool the deterministic correlate
// rules themselves recommend. Anything else is an invented id and
// the compiler rejects it.
var knownToolIDs = map[string]bool{
	"a01": true, "a05": true, "h01": true, "h02": true, "h05": true,
	"h06": true, "h08": true, "h11": true, "h16": true,
	"wpscan": true, "wpprobe": true, "nuclei": true, "gitleaks": true,
	"trufflehog": true, "s3scanner": true, "s3enum": true,
	"cloud-enum": true, "jsluice": true, "jsleak": true,
	"jsubfinder": true, "dalfox": true, "nikto": true,
	"testssl": true, "sslyze": true, "nmap": true,
	"kiterunner": true, "arjun": true, "ffuf": true, "gobuster": true,
	"gau": true, "subjack": true, "subzy": true,
}

// IsKnownToolID reports whether id may be named by a suggestion.
func IsKnownToolID(id string) bool {
	return knownToolIDs[strings.ToLower(strings.TrimSpace(id))]
}

var toolIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// CompileProposals compiles "<hunter> [(desc)] on <url>" proposal
// lines into a queue. inventoryURLs, when non-empty, is the scope
// allowlist: a URL outside it is rejected as out of inventory.
func CompileProposals(proposals []string, source string, inventoryURLs map[string]bool) PlanQueue {
	q := PlanQueue{SchemaVersion: 1, Kind: "ai-plan-queue", Advisory: true, Source: source,
		Items: []QueueItem{}, Rejected: []RejectedItem{}}
	seen := map[string]bool{}
	reject := func(p, reason string) {
		clean, _ := Scan(p)
		q.Rejected = append(q.Rejected, RejectedItem{Proposal: clean, Reason: reason, Source: source})
	}
	for _, p := range proposals {
		parts := strings.SplitN(p, " on ", 2)
		if len(parts) != 2 {
			reject(p, "malformed proposal (want '<hunter> on <url>')")
			continue
		}
		hunter := strings.ToLower(strings.Fields(strings.TrimSpace(parts[0]))[0])
		u := strings.TrimSpace(parts[1])
		if !toolIDRe.MatchString(hunter) || !IsKnownToolID(hunter) {
			reject(p, "unknown hunter/tool id "+hunter)
			continue
		}
		if len(inventoryURLs) > 0 && !inventoryURLs[u] {
			reject(p, "url not in inventory (out of scope for this run)")
			continue
		}
		key := hunter + "|" + u
		if seen[key] {
			reject(p, "duplicate of an earlier queue item")
			continue
		}
		seen[key] = true
		rationale := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), hunter))
		rationale, _ = Scan(rationale)
		q.Items = append(q.Items, QueueItem{Hunter: hunter, URL: u, Rationale: rationale, Source: source, Advisory: true})
	}
	return q
}

// CompileDecisions compiles correlate decisions (rule + model) into
// queue items, one per hunter/tool, validated and deduplicated.
// Model decisions keep their provider source label.
func CompileDecisions(decisions []Decision) PlanQueue {
	q := PlanQueue{SchemaVersion: 1, Kind: "ai-plan-queue", Advisory: true, Source: "correlate",
		Items: []QueueItem{}, Rejected: []RejectedItem{}}
	seen := map[string]bool{}
	for _, d := range decisions {
		for _, h := range d.Hunters {
			hunter := strings.ToLower(strings.TrimSpace(h))
			if !toolIDRe.MatchString(hunter) || !IsKnownToolID(hunter) {
				q.Rejected = append(q.Rejected, RejectedItem{
					Proposal: "HUNTER: " + h, Reason: "unknown hunter/tool id " + hunter, Source: d.Source})
				continue
			}
			if seen[hunter] {
				continue
			}
			seen[hunter] = true
			rationale, _ := Scan(d.Title + " - " + d.Reason)
			q.Items = append(q.Items, QueueItem{Hunter: hunter, Rationale: rationale, Source: d.Source, Advisory: true})
		}
	}
	sort.SliceStable(q.Items, func(i, j int) bool { return q.Items[i].Hunter < q.Items[j].Hunter })
	return q
}

// MergeQueues appends extra items/receipts into q, deduplicating
// items by hunter+url.
func MergeQueues(q PlanQueue, extra PlanQueue) PlanQueue {
	seen := map[string]bool{}
	for _, it := range q.Items {
		seen[it.Hunter+"|"+it.URL] = true
	}
	for _, it := range extra.Items {
		if seen[it.Hunter+"|"+it.URL] {
			q.Rejected = append(q.Rejected, RejectedItem{
				Proposal: it.Hunter + " on " + it.URL, Reason: "duplicate of an earlier queue item", Source: it.Source})
			continue
		}
		seen[it.Hunter+"|"+it.URL] = true
		q.Items = append(q.Items, it)
	}
	q.Rejected = append(q.Rejected, extra.Rejected...)
	if q.Items == nil {
		q.Items = []QueueItem{}
	}
	if q.Rejected == nil {
		q.Rejected = []RejectedItem{}
	}
	return q
}

// WriteQueue writes ai-queue.json into dir (0600: it names target
// URLs). Write-then-rename so a reader never sees a torn queue.
func WriteQueue(dir string, q PlanQueue) error {
	if q.Items == nil {
		q.Items = []QueueItem{}
	}
	if q.Rejected == nil {
		q.Rejected = []RejectedItem{}
	}
	raw, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	// Random temp name (deterministic .tmp = symlink-plantable;
	// the queue names target URLs, 0600).
	tf, err := os.CreateTemp(dir, ".shikari-queue-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if _, err := tf.Write(append(raw, '\n')); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Chmod(0o600); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, QueueFileName))
}

// LoadQueue reads ai-queue.json from dir. A corrupt queue is an
// error naming the file, never a silent empty queue.
func LoadQueue(dir string) (PlanQueue, error) {
	raw, err := os.ReadFile(filepath.Join(dir, QueueFileName))
	if err != nil {
		return PlanQueue{}, err
	}
	var q PlanQueue
	if err := json.Unmarshal(raw, &q); err != nil {
		return PlanQueue{}, fmt.Errorf("ai: %s unparsable: %w", QueueFileName, err)
	}
	if q.SchemaVersion != 1 {
		return PlanQueue{}, fmt.Errorf("ai: %s schema_version %d unsupported (want 1)", QueueFileName, q.SchemaVersion)
	}
	return q, nil
}

var urlQueryRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// RedactForModel is the outbound firewall: applied to every prompt
// BEFORE it leaves the process. Query-string values in URLs are
// replaced (endpoint shape stays, token values never egress), then
// the inbound Scan patterns run as a second line.
func RedactForModel(text string) string {
	clean := urlQueryRe.ReplaceAllStringFunc(text, func(u string) string {
		i := strings.Index(u, "?")
		if i < 0 {
			return u
		}
		base, query := u[:i], u[i+1:]
		frag := ""
		if j := strings.Index(query, "#"); j >= 0 {
			frag = query[j:]
			query = query[:j]
		}
		pairs := strings.Split(query, "&")
		for k, pair := range pairs {
			if eq := strings.Index(pair, "="); eq >= 0 {
				pairs[k] = pair[:eq+1] + "REDACTED"
			}
		}
		return base + "?" + strings.Join(pairs, "&") + frag
	})
	clean, _ = Scan(clean)
	return clean
}
