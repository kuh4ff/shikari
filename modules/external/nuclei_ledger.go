package external

// Lane B (2026-12-17): nuclei coverage ledger + resume, blind OAST.
//
// Audit B14: 14,507 templates at <=5 req/sec in a 5-minute run can
// dispatch at most ~1,500 requests, every run timed out partial,
// and with no ledger the next run restarted from the same first
// templates - coverage never advanced. Blind (interactsh) templates
// were dead via -no-interactsh even when SHIKARI had an OAST server.
//
// Ledger design (honest labels, no fake execution claims):
//   - Templates are enumerated under the SELECTED -t dir only (the
//     old note summed every candidate dir, ~29k, while -t was one).
//   - Each run dispatches one SHARD sized to the rate x timeout
//     budget (templates x roots x est. requests/template), passed
//     to nuclei as a -t list file (nuclei: "-t ... (comma-
//     separated, file)").
//   - A shard is marked done ONLY on a clean nuclei exit. Nuclei
//     JSONL carries findings, not executed-template receipts, so
//     "done" means "shard dispatched and the run completed", and
//     severity/tag filters inside nuclei may still have skipped
//     individual templates - the ledger key includes the filter
//     signature so different filters never share coverage.
//   - Timeout marks NOTHING done and halves the next shard size
//     (persisted), so a too-big shard shrinks instead of retrying
//     the same impossible slice forever.
//   - When a cycle completes, done resets and Cycles increments:
//     the next run starts a fresh full pass, labelled as cycle N+1.
//   - Ledger lives under the user config dir (SHIKARI_STATE_DIR
//     overrides; tests use it). Any ledger failure degrades to the
//     old whole-dir run with the reason in the note - never a hunt
//     failure, never silent.
//
// Fixwave lane A (2026-12-18): the shard is drawn ONLY from
// templates runnable under the exact argv filters. The old
// enumerate-everything shard was alphabetical, so shard 1 of the
// dist bundle was 11 cloud/alibaba code-protocol templates and
// argv -ept headless,code,javascript,file filtered every one out:
// nuclei FTL "no templates provided for scan" on all 3 attempts,
// and the tags/severity retry could never fix a protocol-empty
// shard. Now enumerate head-parses each candidate template
// (protocol keys, info severity/tags, self-contained) and keeps
// only known-runnable ones; a filter set with zero runnable
// templates is a preflight error, never an empty -t list handed
// to nuclei. Known mismatch is excluded; unknown metadata is
// kept (nuclei decides) so nonstandard templates are not silently
// dropped by a head-parse miss.
//
// Fixwave timeout fix (2026-12-18 lab acceptance): the shard was
// sized by template COUNT with an assumed 1 request/template.
// The lab shard (33 medium/exposure misconfiguration templates x
// 34 targets at 5 req/s) actually cost ~59 requests/target by
// the templates' own max-request metadata (52 declared + ~7 for
// 4 undeclared), i.e. ~2,006 requests = ~401s of dispatch at
// 5/s against a 300s timeout - a guaranteed timeout, not a slow
// target. The bundle-wide median max-request is 1, but a shard
// is an alphabetical slice of one subdir/filter, not a median
// sample (http/misconfiguration mean max-request is 2.16). The
// shard is now packed by summed per-template request COST
// (max-request, else path/block count) against the
// rate x timeout x safety / targets budget, and the old
// template-count floor (20, then 5 after halving) is gone: at
// 200 targets that floor alone dispatched ~20x200x~2 = 8,000
// requests into a 1,125-request budget. At least one template
// is always dispatched so coverage can still advance; a single
// template whose own cost exceeds the budget goes alone and is
// labelled oversize in the summary.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/oast"
	"shikari/core/strategy"
)

const (
	// nucleiShardSafety reserves 50% of the rate x timeout
	// request budget for nuclei startup/template-load, tail
	// latency and cost-estimate error. The budget itself is
	// spent on summed per-template request cost (see the
	// timeout-fix note above), never on a template count times
	// an assumed requests/template. 0.75 proved too thin live:
	// 0.148 shard est 225s dispatch timed out at 300s (done=0,
	// scale halved); 0.149 est 210s took 180s clean. Safety
	// 0.5 (next2 lane, adopted laneB) prices dispatch at half
	// the timeout so the multi-shard loop can run a second
	// clean, done-marked shard inside the same lane budget
	// instead of one timeout that marks nothing done.
	nucleiShardSafety = 0.5
	// nucleiShardMax caps templates per shard regardless of
	// cost, so a huge rate/timeout cannot hand nuclei an
	// unbounded -t list. There is deliberately NO minimum
	// template floor: a floor above the cost budget is a
	// guaranteed timeout at many targets. Packing always
	// takes at least the first remaining template.
	nucleiShardMax = 2500
	// nucleiTemplateCostCap sanity-caps a parsed max-request
	// so one corrupt/hostile metadata value cannot poison
	// the packing arithmetic.
	nucleiTemplateCostCap = 10000
	// Argv filter constants shared by nucleiArgvEx, the ledger
	// filter signature and the shard prefilter, so the three can
	// never drift apart again (that drift was the FTL bug).
	nucleiExcludeTagsCSV      = "intrusive,dos,fuzz,bruteforce,default-login"
	nucleiExcludeProtocolsCSV = "headless,code,javascript,file"
	// NucleiBlindEnv is the explicit opt-in for the blind lane.
	// Blind templates make the TARGET call back to the operator's
	// interactsh server; that is never default-on and aggression
	// does not imply it (runopts binding rules).
	NucleiBlindEnv = "SHIKARI_NUCLEI_BLIND"
	// NucleiStateDirEnv overrides the ledger state root.
	NucleiStateDirEnv = "SHIKARI_STATE_DIR"
)

type nucleiLedger struct {
	Version   int    `json:"version"`
	TDir      string `json:"tdir"`
	FilterSig string `json:"filter_sig"`
	RootsHash string `json:"roots_hash"`
	// Total is the RUNNABLE template count under this filter set
	// (the shard universe). RawTotal is every yaml under TDir and
	// FilteredOut = RawTotal - Total, so notes can name both the
	// selected dir's real size and what the filters removed.
	Total       int `json:"total"`
	RawTotal    int `json:"raw_total,omitempty"`
	FilteredOut int `json:"filtered_out,omitempty"`
	// FilterReasons (Lane D): per-reason filtered counts; sums
	// to FilteredOut. The journal summary names the breakdown so
	// "995 selected, 994 filtered (<reasons>), 1 runnable" is
	// reconstructable without re-running the prefilter.
	FilterReasons map[string]int `json:"filter_reasons,omitempty"`
	Done          []string       `json:"done"`
	Cycles        int            `json:"cycles"`
	ShardScale    float64        `json:"shard_scale"`
	// LastShardCost is the summed per-target request cost of
	// LastShard; with LastShardTargets/Rate it makes the
	// dispatched request estimate auditable from the ledger
	// alone (est requests = cost x targets, dispatch seconds
	// = est / rate).
	LastShardCost    int      `json:"last_shard_cost,omitempty"`
	LastShardTargets int      `json:"last_shard_targets,omitempty"`
	LastShardRate    int      `json:"last_shard_rate,omitempty"`
	LastShard        []string `json:"last_shard,omitempty"`
	LastOutcome      string   `json:"last_outcome,omitempty"`
	UpdatedAt        string   `json:"updated_at"`

	path        string   `json:"-"`
	shard       []string `json:"-"`
	all         []string `json:"-"`
	shardBudget int      `json:"-"`
}

// nucleiFilterSig identifies the filter set a ledger covers:
// strategy picks + aggressive all-severities + blind on/off. A
// different signature is a different ledger - coverage under
// sev-critical says nothing about sev-low coverage.
func nucleiFilterSig(strat *strategy.Strategy, opts core.RunOptions, blindServer string) string {
	sev, tag, set := "", "", ""
	if strat != nil {
		sev = nucleiSeverity(strat.Picks["severity"])
		tag = nucleiTag(strat.Picks["tags"])
		set = strat.Picks["template-set"]
	}
	blind := "off"
	if blindServer != "" {
		blind = "on:" + blindServer
	}
	// prefilter=v2: coverage semantics changed (shard universe is
	// runnable templates only), so old ledgers are orphaned rather
	// than inheriting done-marks earned under the old universe.
	return fmt.Sprintf("set=%s sev=%s tag=%s aggressive=%v blind=%s etags=%s ept=%s prefilter=v2",
		set, sev, tag, opts.NucleiFull(), blind, nucleiExcludeTagsCSV, nucleiExcludeProtocolsCSV)
}

// enumerateNucleiTemplates lists template files under dir as sorted
// slash-separated relative paths (the ledger's stable keys).
func enumerateNucleiTemplates(dir string) ([]string, error) {
	var out []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			rel, rerr := filepath.Rel(dir, p)
			if rerr == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// nucleiTemplateFilter is the argv filter set the shard must be
// runnable under: strategy severity/tag (empty = no filter),
// the fixed -etags/-ept exclusions, and DAST (argv never passes
// -dast, so dast templates are not runnable in this lane).
type nucleiTemplateFilter struct {
	Severity string
	Tag      string
	// Tags (NEXT115 multiflow tech-shard): csv tag set from
	// the tech fingerprint; nuclei -tags a,b matches ANY, so
	// the prefilter keeps a template carrying any one of
	// them. Empty = Tag alone decides (legacy shape).
	Tags []string
	DAST bool
}

// nucleiTemplateFilterFor mirrors nucleiArgvEx's filter choices
// exactly: a strategy's severity/tag win; aggressive's explicit
// all-severities selection filters nothing out.
func nucleiTemplateFilterFor(strat *strategy.Strategy, opts core.RunOptions) nucleiTemplateFilter {
	f := nucleiTemplateFilter{}
	if strat != nil {
		f.Severity = nucleiSeverity(strat.Picks["severity"])
		f.Tag = nucleiTag(strat.Picks["tags"])
	}
	return f
}

func (f nucleiTemplateFilter) describe() string {
	sev, tag := f.Severity, f.Tag
	if len(f.Tags) > 0 {
		tag = strings.Join(f.Tags, ",")
	}
	if sev == "" {
		sev = "any"
	}
	if tag == "" {
		tag = "any"
	}
	return fmt.Sprintf("severity=%s tag=%s etags=%s ept=%s dast=%v",
		sev, tag, nucleiExcludeTagsCSV, nucleiExcludeProtocolsCSV, f.DAST)
}

var (
	// Protocols nuclei may run against a target in this lane.
	nucleiAllowedProtocols = map[string]bool{
		"http": true, "dns": true, "network": true, "ssl": true, "websocket": true,
	}
	// Protocols argv -ept excludes, plus workflows (not a target
	// template at all). A template carrying any of these is
	// filtered out by nuclei even if it also has an http block.
	nucleiExcludedProtocols = map[string]bool{
		"headless": true, "code": true, "javascript": true, "file": true, "workflows": true,
	}
	// Top-level bundle dirs that hold no runnable target template
	// under this argv: cloud/code/file/headless/javascript are
	// excluded-protocol sets, helpers/profiles/workflows are not
	// templates. Skipping the dir avoids head-parsing ~1,700
	// files that can never enter a shard. Only the FIRST path
	// component is matched, so http/cloud/... is unaffected.
	nucleiExcludedTopDirs = map[string]bool{
		"cloud": true, "code": true, "file": true, "headless": true,
		"javascript": true, "helpers": true, "profiles": true, "workflows": true,
	}
	nucleiExcludeTagSet = func() map[string]bool {
		m := map[string]bool{}
		for _, t := range strings.Split(nucleiExcludeTagsCSV, ",") {
			m[t] = true
		}
		return m
	}()
)

// errNucleiNoRunnable is the preflight verdict: the filter set
// matches zero templates in the selected dir. Callers must relax
// filters or skip with a named note - never hand nuclei an empty
// set and eat the FTL.
var errNucleiNoRunnable = errors.New("no runnable nuclei templates for this filter set")

type nucleiTemplateMeta struct {
	Severity      string
	Tags          []string
	Protocols     []string
	SelfContained bool
	// Cost inputs (timeout fix): MaxRequest is the template's
	// declared info.metadata.max-request (0 = undeclared);
	// PathCount counts {{BaseURL}} path entries and BlockCount
	// counts http request blocks, the fallback cost signal;
	// HasPayloads marks a payloads: block, whose value count
	// multiplies requests in a way a line scan cannot price
	// exactly.
	MaxRequest  int
	PathCount   int
	BlockCount  int
	HasPayloads bool
}

// cost is the planning estimate of requests this template makes
// against ONE target. Declared max-request wins (it is the
// bundle's own upper-bound metadata); otherwise the larger of
// path entries / request blocks, at least 1. An undeclared
// payload template is priced at no less than 10: only 3 of the
// 995 http/misconfiguration templates are undeclared-with-
// payloads (measured 2026-12-18), and underpricing one is how
// a shard blows its budget.
func (m nucleiTemplateMeta) cost() int {
	if m.MaxRequest > 0 {
		if m.MaxRequest > nucleiTemplateCostCap {
			return nucleiTemplateCostCap
		}
		return m.MaxRequest
	}
	c := m.PathCount
	if m.BlockCount > c {
		c = m.BlockCount
	}
	if c < 1 {
		c = 1
	}
	if m.HasPayloads && c < 10 {
		c = 10
	}
	return c
}

// parseNucleiTemplateHead is a cheap line scan (no YAML dep) of
// the parts the prefilter needs: top-level protocol keys,
// self-contained, and info severity/tags. It reads at most
// 512KB; real templates carry all of this in the first KBs.
func parseNucleiTemplateHead(path string) nucleiTemplateMeta {
	var meta nucleiTemplateMeta
	f, err := os.Open(path)
	if err != nil {
		return meta
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 512*1024))
	if err != nil {
		return meta
	}
	inInfo := false
	inTagsList := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		trimmed := strings.TrimSpace(line)
		if !indented {
			inTagsList = false
			key, val, found := strings.Cut(trimmed, ":")
			if !found {
				inInfo = false
				continue
			}
			key = strings.ToLower(strings.TrimSpace(key))
			val = strings.TrimSpace(val)
			inInfo = key == "info"
			switch key {
			case "http", "requests":
				meta.Protocols = append(meta.Protocols, "http")
			case "tcp":
				meta.Protocols = append(meta.Protocols, "network")
			case "dns", "network", "ssl", "websocket",
				"headless", "code", "javascript", "file", "workflows":
				meta.Protocols = append(meta.Protocols, key)
			case "self-contained":
				v := strings.ToLower(strings.Trim(val, "\"'"))
				meta.SelfContained = v == "true" || v == "yes"
			}
			continue
		}
		// Cost signals live outside info: (http path lists,
		// request blocks, payloads), so count them on every
		// indented line before the info-only handling below.
		switch {
		case strings.HasPrefix(trimmed, "- \"{{BaseURL}}"),
			strings.HasPrefix(trimmed, "- '{{BaseURL}}"),
			strings.HasPrefix(trimmed, "- {{BaseURL}}"):
			meta.PathCount++
		case strings.HasPrefix(trimmed, "- method:"),
			strings.HasPrefix(trimmed, "- raw:"):
			meta.BlockCount++
		case trimmed == "payloads:":
			meta.HasPayloads = true
		}
		if !inInfo {
			continue
		}
		if inTagsList && strings.HasPrefix(trimmed, "- ") {
			meta.Tags = append(meta.Tags, strings.ToLower(strings.Trim(strings.TrimSpace(trimmed[2:]), "\"',[]")))
			continue
		}
		inTagsList = false
		key, val, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "max-request":
			// info.metadata.max-request, nested under info:.
			if n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(val), "\"'")); err == nil && n > 0 {
				meta.MaxRequest = n
			}
		case "severity":
			meta.Severity = strings.ToLower(strings.Trim(strings.TrimSpace(val), "\"'"))
		case "tags":
			val = strings.Trim(strings.TrimSpace(val), "[]")
			if val == "" {
				inTagsList = true
				continue
			}
			for _, t := range strings.Split(val, ",") {
				if t = strings.ToLower(strings.Trim(strings.TrimSpace(t), "\"'")); t != "" {
					meta.Tags = append(meta.Tags, t)
				}
			}
		}
	}
	return meta
}

// runnableUnder reports whether nuclei would keep this template
// under the argv filters. Known mismatch excludes; unknown
// metadata (no protocol/severity/tags found) is kept - nuclei
// decides, and a head-parse miss must not silently drop coverage.
func (m nucleiTemplateMeta) runnableUnder(f nucleiTemplateFilter) bool {
	// Lane D: one filter truth - the reason breakdown and the
	// runnable verdict can never disagree.
	return m.filterReason(f) == ""
}

type nucleiTemplateCache struct {
	Fingerprint string   `json:"fingerprint"`
	RawTotal    int      `json:"raw_total"`
	Runnable    []string `json:"runnable"`
	// Costs is parallel to Runnable (per-target request cost).
	// A pre-cost cache file has no Costs and is treated as a
	// miss, then overwritten.
	Costs []int `json:"costs,omitempty"`
	// Severities parallel to Runnable (next20261222 shard
	// priority: critical/high first, not alphabetical).
	Severities []string `json:"severities,omitempty"`
	// Reasons (Lane D) is the filter-reason breakdown; a cache
	// without it (pre-Lane-D) is a miss when anything filtered.
	Reasons map[string]int `json:"reasons,omitempty"`
}

func nucleiStateRoot() (string, error) {
	root := strings.TrimSpace(os.Getenv(NucleiStateDirEnv))
	if root != "" {
		return root, nil
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfg, "shikari", "state"), nil
}

// enumerateRunnableNucleiTemplates returns the sorted runnable
// template rel paths under dir for filter f, their per-target
// request costs (parallel slice), plus the raw yaml count.
// Head-parsing ~12k http templates every hunt is the expensive
// part, so the runnable list + costs are cached under the state
// dir keyed by dir + filter + a fingerprint (rel path, size,
// mtime of every yaml). Any template update changes the
// fingerprint and the cache rebuilds; cache failures are
// fail-open (recompute, never fail the hunt).
func enumerateRunnableNucleiTemplates(dir string, f nucleiTemplateFilter) (runnable []string, costs []int, rawTotal int, reasons map[string]int, err error) {
	runnable, costs, _, rawTotal, reasons, err = enumerateRunnableNucleiTemplatesSev(dir, f)
	return runnable, costs, rawTotal, reasons, err
}

func enumerateRunnableNucleiTemplatesSev(dir string, f nucleiTemplateFilter) (runnable []string, costs []int, severities []string, rawTotal int, reasons map[string]int, err error) {
	reasons = map[string]int{}
	type cand struct{ rel, full string }
	var cands []cand
	fp := sha256.New()
	werr := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		lower := strings.ToLower(p)
		if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		rawTotal++
		fmt.Fprintf(fp, "%s\x00%d\x00%d\n", rel, info.Size(), info.ModTime().UnixNano())
		top := rel
		if i := strings.Index(rel, "/"); i >= 0 {
			top = rel[:i]
		}
		if nucleiExcludedTopDirs[top] || (top == "dast" && !f.DAST) || strings.HasPrefix(top, ".") {
			// Lane D: excluded dirs are filtered templates too;
			// count them by reason, never silently.
			switch {
			case top == "dast" && !f.DAST:
				reasons["dast-dir"]++
			case strings.HasPrefix(top, "."):
				reasons["hidden-dir"]++
			default:
				reasons["excluded-dir:"+top]++
			}
			return nil
		}
		cands = append(cands, cand{rel: rel, full: p})
		return nil
	})
	if werr != nil {
		return nil, nil, nil, rawTotal, reasons, werr
	}
	fingerprint := hex.EncodeToString(fp.Sum(nil))
	cachePath := ""
	if root, rerr := nucleiStateRoot(); rerr == nil {
		abs, aerr := filepath.Abs(dir)
		if aerr != nil {
			abs = dir
		}
		key := sha256.Sum256([]byte(abs + "\n" + f.describe()))
		cachePath = filepath.Join(root, "nuclei-template-cache", hex.EncodeToString(key[:])[:24]+".json")
		if data, rerr := os.ReadFile(cachePath); rerr == nil {
			var c nucleiTemplateCache
			if json.Unmarshal(data, &c) == nil && c.Fingerprint == fingerprint && c.RawTotal == rawTotal && len(c.Costs) == len(c.Runnable) && len(c.Severities) == len(c.Runnable) &&
				(c.Reasons != nil || rawTotal == len(c.Runnable)) {
				return c.Runnable, c.Costs, c.Severities, rawTotal, c.Reasons, nil
			}
		}
	}
	type priced struct {
		rel  string
		cost int
		sev  string
	}
	var kept []priced
	for _, c := range cands {
		meta := parseNucleiTemplateHead(c.full)
		if reason := meta.filterReason(f); reason != "" {
			reasons[reason]++
			continue
		}
		kept = append(kept, priced{rel: c.rel, cost: meta.cost(), sev: meta.Severity})
	}
	// Costs/severities must stay parallel to runnable.
	sort.Slice(kept, func(i, j int) bool { return kept[i].rel < kept[j].rel })
	for _, k := range kept {
		runnable = append(runnable, k.rel)
		costs = append(costs, k.cost)
		severities = append(severities, k.sev)
	}
	if cachePath != "" {
		if data, merr := json.Marshal(nucleiTemplateCache{Fingerprint: fingerprint, RawTotal: rawTotal, Runnable: runnable, Costs: costs, Severities: severities, Reasons: reasons}); merr == nil {
			if os.MkdirAll(filepath.Dir(cachePath), 0o755) == nil {
				tmp := fmt.Sprintf("%s.tmp-%d", cachePath, os.Getpid())
				if os.WriteFile(tmp, append(data, '\n'), 0o644) == nil {
					_ = os.Rename(tmp, cachePath)
				}
			}
		}
	}
	return runnable, costs, severities, rawTotal, reasons, nil
}

func nucleiLedgerPath(tdir string, roots []string, sig string) (string, error) {
	root, err := nucleiStateRoot()
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(tdir)
	if err != nil {
		abs = tdir
	}
	sortedRoots := append([]string{}, roots...)
	sort.Strings(sortedRoots)
	sum := sha256.Sum256([]byte(abs + "\n" + strings.Join(sortedRoots, "\n") + "\n" + sig))
	return filepath.Join(root, "nuclei-ledger", hex.EncodeToString(sum[:])[:24]+".json"), nil
}

// nucleiShardCostBudget is the per-target request-cost budget
// for one shard: rate x seconds x safety / targets, scaled by
// the persisted timeout correction. Templates are packed until
// their summed cost reaches it, so endpoint count, granted
// rate and run timeout all bind the shard, and a template that
// makes 8 requests spends 8x the budget of a 1-request one.
// Lab math: 5/s x 300s x 0.75 / 34 targets = 33 cost/target;
// the old count-based shard spent ~59 and timed out at 300s
// with ~401s of dispatch queued.
func nucleiShardCostBudget(rate int, timeout time.Duration, targets int, scale float64) int {
	if rate < 1 {
		rate = 1
	}
	if targets < 1 {
		targets = 1
	}
	if scale <= 0 {
		scale = 1
	}
	n := int(float64(rate) * timeout.Seconds() * nucleiShardSafety / float64(targets) * scale)
	if n < 1 {
		n = 1
	}
	return n
}

// planNucleiShard loads (or starts) the ledger for this
// dir/roots/filter and selects the next shard. The returned ledger
// carries the shard; commitNucleiShard records the outcome.
func planNucleiShard(tdir string, roots []string, sig string, rate int, timeout time.Duration, filter nucleiTemplateFilter) (*nucleiLedger, error) {
	all, costs, severities, rawTotal, filterReasons, err := enumerateRunnableNucleiTemplatesSev(tdir, filter)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		// Preflight: never hand nuclei an empty set. The ledger
		// shell carries the counts so the caller can name the
		// selected dir, its raw size and the filter in the note.
		led := &nucleiLedger{Version: 1, TDir: tdir, FilterSig: sig, ShardScale: 1,
			RawTotal: rawTotal, FilteredOut: rawTotal, FilterReasons: filterReasons}
		return led, fmt.Errorf("%w: selected dir %s holds %d template file(s), 0 runnable under %s",
			errNucleiNoRunnable, tdir, rawTotal, filter.describe())
	}
	path, err := nucleiLedgerPath(tdir, roots, sig)
	if err != nil {
		return nil, err
	}
	led := &nucleiLedger{Version: 1, TDir: tdir, FilterSig: sig, ShardScale: 1, path: path, all: all}
	sortedRoots := append([]string{}, roots...)
	sort.Strings(sortedRoots)
	rh := sha256.Sum256([]byte(strings.Join(sortedRoots, "\n")))
	led.RootsHash = hex.EncodeToString(rh[:])[:16]
	if data, rerr := os.ReadFile(path); rerr == nil {
		var prev nucleiLedger
		if json.Unmarshal(data, &prev) == nil && prev.Version == 1 {
			led.Done = prev.Done
			led.Cycles = prev.Cycles
			if prev.ShardScale > 0 {
				led.ShardScale = prev.ShardScale
			}
		}
		// Corrupt/foreign ledger: start fresh, never crash the hunt.
	}
	led.Total = len(all)
	led.RawTotal = rawTotal
	led.FilteredOut = rawTotal - len(all)
	led.FilterReasons = filterReasons
	doneSet := map[string]bool{}
	for _, d := range led.Done {
		doneSet[d] = true
	}
	type priced struct {
		rel  string
		cost int
		sev  string
	}
	var remaining []priced
	var keptDone []string
	for i, rel := range all {
		if doneSet[rel] {
			keptDone = append(keptDone, rel)
		} else {
			c := 1
			if i < len(costs) && costs[i] > 0 {
				c = costs[i]
			}
			sev := ""
			if i < len(severities) {
				sev = severities[i]
			}
			remaining = append(remaining, priced{rel: rel, cost: c, sev: sev})
		}
	}
	led.Done = keptDone // templates deleted since last run drop out
	if len(remaining) == 0 {
		// Cycle finished outside a commit (e.g. templates removed):
		// start the next labelled cycle.
		led.Cycles++
		led.Done = nil
		for i, rel := range all {
			c := 1
			if i < len(costs) && costs[i] > 0 {
				c = costs[i]
			}
			sev := ""
			if i < len(severities) {
				sev = severities[i]
			}
			remaining = append(remaining, priced{rel: rel, cost: c, sev: sev})
		}
	}
	// Pack by summed request cost, not template count. The
	// first remaining template is always taken (progress even
	// when it alone exceeds the budget - summary labels that
	// oversize); after that, stop before exceeding the budget
	// or the template-count cap.
	// next20261222: severity priority (rel order within a
	// severity, ledger-stable) - alphabetical shards spent
	// letter came first.
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5, "unknown": 5}
	sort.SliceStable(remaining, func(i, j int) bool {
		ri, rj := sevRank[remaining[i].sev], sevRank[remaining[j].sev]
		if _, ok := sevRank[remaining[i].sev]; !ok {
			ri = 5
		}
		if _, ok := sevRank[remaining[j].sev]; !ok {
			rj = 5
		}
		if ri != rj {
			return ri < rj
		}
		return remaining[i].rel < remaining[j].rel
	})
	budget := nucleiShardCostBudget(rate, timeout, len(roots), led.ShardScale)
	spent := 0
	for _, r := range remaining {
		if len(led.shard) >= nucleiShardMax {
			break
		}
		if len(led.shard) > 0 && spent+r.cost > budget {
			break
		}
		led.shard = append(led.shard, r.rel)
		spent += r.cost
	}
	led.LastShard = led.shard
	led.LastShardCost = spent
	led.LastShardTargets = len(roots)
	led.LastShardRate = rate
	led.shardBudget = budget
	return led, nil
}

// writeShardList writes the shard as a nuclei -t list file
// (absolute template paths, one per line).
func (l *nucleiLedger) writeShardList(dir string) (string, error) {
	var lines []string
	for _, rel := range l.shard {
		lines = append(lines, filepath.Join(l.TDir, filepath.FromSlash(rel)))
	}
	p := filepath.Join(dir, "nuclei-shard.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// commitNucleiShard records the run outcome. Clean exit marks the
// shard done (cycle reset when coverage completes); timeout marks
// nothing and halves the next shard; other failure changes nothing.
func (l *nucleiLedger) commit(outcome string) error {
	switch outcome {
	case "clean":
		doneSet := map[string]bool{}
		for _, d := range l.Done {
			doneSet[d] = true
		}
		for _, rel := range l.shard {
			if !doneSet[rel] {
				l.Done = append(l.Done, rel)
				doneSet[rel] = true
			}
		}
		sort.Strings(l.Done)
		// AIMD recovery: a clean exit earns back toward the
		// full budget (double, capped at 1). Without this one
		// timeout halved the shard forever - the lab ledger
		// sat at scale 0.50 with no path back.
		if l.ShardScale < 1 {
			l.ShardScale *= 2
			if l.ShardScale > 1 {
				l.ShardScale = 1
			}
		}
		l.LastOutcome = "clean"
		if len(l.Done) >= len(l.all) {
			l.Cycles++
			l.Done = nil
			l.LastOutcome = "cycle-complete"
		}
	case "timeout", "stalled":
		// Lane C: a toolwatch stall kill halves the next
		// shard exactly like a timeout, named distinctly.
		l.ShardScale *= 0.5
		if l.ShardScale < 0.05 {
			l.ShardScale = 0.05
		}
		l.LastOutcome = outcome + "-shard-halved"
	default:
		l.LastOutcome = outcome
	}
	l.Total = len(l.all)
	if l.RawTotal < l.Total {
		l.RawTotal = l.Total
	}
	l.FilteredOut = l.RawTotal - l.Total
	l.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return err
	}
	// Random temp name (deterministic .tmp = symlink-plantable).
	tf, err := os.CreateTemp(filepath.Dir(l.path), ".shikari-ledger-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if _, err := tf.Write(append(data, '\n')); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// summary is the honest one-line coverage label for notes/proof:
// dispatched-and-completed shards, never "executed templates".
// It names the selected dir, raw vs runnable counts, and the
// shard as "shard X of Y runnable, cycle N" with the implied
// runs-per-cycle at the current shard size, so a 1,319-run cycle
// can never again hide behind a bare shard count.
func (l *nucleiLedger) summary() string {
	runsPerCycle := 0
	if len(l.shard) > 0 && l.Total > 0 {
		runsPerCycle = (l.Total + len(l.shard) - 1) / len(l.shard)
	}
	sum := fmt.Sprintf("ledger shard %d of %d runnable templates (%d raw in selected dir %s, %d filtered out: %s), done=%d, cycle %d (~%d runs/cycle at this shard size) outcome=%s scale=%.2f",
		len(l.shard), l.Total, l.RawTotal, l.TDir, l.FilteredOut, nucleiReasonBreakdown(l.FilterReasons),
		len(l.Done), l.Cycles+1, runsPerCycle, l.LastOutcome, l.ShardScale)
	if w := nucleiCoverageWarning(l.RawTotal, l.Total); w != "" {
		sum += " - " + w
	}
	if l.LastShardCost > 0 && l.LastShardTargets > 0 && l.LastShardRate > 0 {
		est := l.LastShardCost * l.LastShardTargets
		sum += fmt.Sprintf(" est_req=%dx%d=%d at %d/s (~%ds dispatch)",
			l.LastShardCost, l.LastShardTargets, est, l.LastShardRate,
			(est+l.LastShardRate-1)/l.LastShardRate)
		if l.shardBudget > 0 && l.LastShardCost > l.shardBudget {
			sum += fmt.Sprintf(" OVERSIZE single-template cost %d > budget %d/target",
				l.LastShardCost, l.shardBudget)
		}
	}
	return sum
}

// nucleiBlindServer decides the blind (interactsh) lane. Returns
// the interactsh server host to pass as -iserver, or "" plus the
// exact reason the lane stays off (-no-interactsh). A webhook-style
// OAST URL cannot serve the interactsh protocol and a payload URL
// is not a server - both stay off, named, never guessed.
func nucleiBlindServer(s *core.Scope) (string, string) {
	if strings.TrimSpace(os.Getenv(NucleiBlindEnv)) != "1" {
		return "", "blind off (opt-in: " + NucleiBlindEnv + "=1 with an interactsh OAST server)"
	}
	if s == nil || strings.TrimSpace(s.OASTURL) == "" {
		return "", "blind off (no OAST URL configured)"
	}
	if oast.IsInteractshPayloadURL(s.OASTURL) {
		return "", "blind off (OAST URL is an interactsh payload domain, not a server)"
	}
	if ClassifyOASTURL(s.OASTURL, os.Getenv(InteractshForceEnv) == "1") != OASTInteractsh {
		return "", "blind off (OAST URL is webhook-style, not an interactsh server)"
	}
	server, err := serverHostFromOASTURL(s.OASTURL)
	if err != nil || server == "" {
		return "", "blind off (cannot derive interactsh server from OAST URL)"
	}
	return server, "blind on (interactsh server " + server + ")"
}
