// Per-tool pipelines (plan/67): the machine-readable form of
// tools/pipelines.json — one pipeline definition per web-pipeline
// tool (117 of them), giving each tool its exact invocation per
// phase (discover / hunt / validate), its output parsing, its
// downstream consumer, and its empty-output behaviour (named
// fallback tool or named SKIP with a reason — never silent
// continuation on empty input).
//
// The 136 non-web tools are recorded explicitly in the file as
// excluded, with the reason per class — they are NEVER forced into
// web hunts. A pipeline entry must never be invented for them.
//
// Ground truth: flags are verified against the tool's own --help
// output where the tool is installed in bin/ (flags_verified).
// Where --help could not verify a flag the entry is marked
// flags_verified=false and carries the safe minimal invocation —
// except the single attested case (amass), whose argv is attested
// by the live DAG fallback in core/orchestrate/runners.go because
// amass --help hangs in this VM. Nothing in this file invents a
// flag: an unverified flag is either minimal or attested, and the
// verification string says which.
//
// The loader fails loudly: a pipeline file that does not cover
// every web-pipeline tool in flow.json, whose downstream does not
// match flow.json, or whose fallback names a tool that does not
// exist, is rejected at load. The DAG (core/orchestrate) validates
// its wired invocations against this file at build time via
// ValidateWiredInvocations, so a runner that drifts from its
// pipeline definition fails before any target is touched.
package tools

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

//go:embed pipelines.json
var embeddedPipelines []byte

// PipelinesVersion is the only pipelines schema version accepted.
const PipelinesVersion = 1

// Pipeline phases. A tool may define invocations in any subset.
const (
	PhaseDiscover = "discover"
	PhaseHunt     = "hunt"
	PhaseValidate = "validate"
)

// ValidPhases is the closed phase set.
var ValidPhases = map[string]bool{
	PhaseDiscover: true, PhaseHunt: true, PhaseValidate: true,
}

// ValidParseFormats is the closed output-format set.
var ValidParseFormats = map[string]bool{
	"jsonl": true, "json": true, "lines": true, "grepable": true,
	"directory": true, "raw": true, "none": true, "xml": true,
	"chaos-json": true, // batch06: one {domain,subdomains[]} object
}

// ValidStdinKinds is the closed stdin-input set ("" = no stdin).
var ValidStdinKinds = map[string]bool{
	"": true, "target": true, "hosts": true, "urls": true,
	"ips": true, "wordlist": true, "json": true,
}

// ValidEmptyActions is the closed empty-output action set.
var ValidEmptyActions = map[string]bool{
	"fallback": true, "skip": true,
}

// PipelineInvocation is one exact invocation: argv template with
// {placeholder} tokens (see Pipelines.Placeholders), stdin kind,
// and whether its flags were verified against the tool's --help.
type PipelineInvocation struct {
	Phase         string   `json:"phase"`
	Variant       string   `json:"variant"`
	Argv          []string `json:"argv"`
	Stdin         string   `json:"stdin"`
	FlagsVerified bool     `json:"flags_verified"`
	Verification  string   `json:"verification"`
}

// PipelineParse says how raw stdout/files become structured
// artifacts: format, artifact file, fields, and the Go parser
// in discovery/ when one exists ("" = plain lines/raw).
type PipelineParse struct {
	Format   string   `json:"format"`
	Artifact string   `json:"artifact"`
	Fields   []string `json:"fields"`
	Parser   string   `json:"parser"`
}

// PipelineEmpty is the empty-output behaviour: "fallback" names
// the tool to run next (a flow.json tool or "shikari:<runner>"),
// "skip" names no tool and must carry a reason.
type PipelineEmpty struct {
	Action   string `json:"action"`
	Fallback string `json:"fallback"`
	Reason   string `json:"reason"`
}

// Pipeline is one web-pipeline tool's full definition. Downstream
// is copied verbatim from flow.json; the loader cross-checks it.
type Pipeline struct {
	Name        string               `json:"name"`
	Binary      string               `json:"binary"`
	Category    string               `json:"category"`
	Class       string               `json:"class"`
	Inputs      string               `json:"inputs"`
	Outputs     string               `json:"outputs"`
	Downstream  []string             `json:"downstream"`
	BugClasses  []string             `json:"bug_classes"`
	Purpose     string               `json:"purpose"`
	Invocations []PipelineInvocation `json:"invocations"`
	Parse       PipelineParse        `json:"parse"`
	Empty       PipelineEmpty        `json:"empty"`
	Notes       string               `json:"notes"`
}

// NonWebExclusion records one non-web tool that is explicitly
// excluded from web hunts, with the class reason.
type NonWebExclusion struct {
	Name     string `json:"name"`
	Binary   string `json:"binary"`
	Category string `json:"category"`
	Class    string `json:"class"`
	Reason   string `json:"reason"`
}

// Pipelines is the whole tools/pipelines.json document.
type Pipelines struct {
	Version             int               `json:"version"`
	Generated           string            `json:"generated"`
	Placeholders        map[string]string `json:"placeholders"`
	StdinKinds          map[string]string `json:"stdin_kinds"`
	ScopeGuard          string            `json:"scope_guard"`
	TotalWebPipeline    int               `json:"total_web_pipeline"`
	TotalNonWebExcluded int               `json:"total_non_web_excluded"`
	Tools               []Pipeline        `json:"tools"`
	NonWebExcluded      []NonWebExclusion `json:"non_web_excluded"`
}

// placeholderInTokenRe finds {name} placeholders anywhere inside
// an argv token — "{base_url}/FUZZ" is a literal "/FUZZ" suffix on
// a placeholder, not a malformed token.
var placeholderInTokenRe = regexp.MustCompile(`\{[a-z_]+\}`)

// placeholdersIn returns every {name} placeholder inside tok.
func placeholdersIn(tok string) []string {
	return placeholderInTokenRe.FindAllString(tok, -1)
}

// malformedPlaceholder reports a tok with a "{" or "}" that is
// not part of a well-formed {name} placeholder.
func malformedPlaceholder(tok string) bool {
	rest := placeholderInTokenRe.ReplaceAllString(tok, "")
	return strings.ContainsAny(rest, "{}")
}

// LoadPipelines parses the embedded pipelines.json and validates
// it against the embedded flow.json. A bad file fails loudly at
// load — never silently drops a tool.
func LoadPipelines() (*Pipelines, error) {
	p, err := parsePipelines(embeddedPipelines)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// LoadPipelinesFile parses and validates a pipelines file at path
// (tests / a newer file). Same loud validation as LoadPipelines.
func LoadPipelinesFile(path string) (*Pipelines, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tools pipelines: cannot read %s: %w", path, err)
	}
	p, err := parsePipelines(data)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func parsePipelines(data []byte) (*Pipelines, error) {
	var p Pipelines
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("tools pipelines: invalid JSON: %w", err)
	}
	if p.Version != PipelinesVersion {
		return nil, fmt.Errorf("tools pipelines: unsupported version %d (want %d)", p.Version, PipelinesVersion)
	}
	return &p, nil
}

// PipelineFor returns the pipeline definition for a tool, or false.
func (p *Pipelines) PipelineFor(name string) (Pipeline, bool) {
	for _, t := range p.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Pipeline{}, false
}

// PipelineForBinary returns the pipeline whose installed binary is
// this name, or false.
func (p *Pipelines) PipelineForBinary(binary string) (Pipeline, bool) {
	for _, t := range p.Tools {
		if t.Binary == binary {
			return t, true
		}
	}
	return Pipeline{}, false
}

// Excluded returns the non-web exclusion record for a tool, or
// false when the tool is a web-pipeline tool (or unknown).
func (p *Pipelines) Excluded(name string) (NonWebExclusion, bool) {
	for _, e := range p.NonWebExcluded {
		if e.Name == name {
			return e, true
		}
	}
	return NonWebExclusion{}, false
}

// Validate cross-checks the pipelines document against flow.json:
// every web-pipeline tool has exactly one entry, downstream matches
// flow.json, fallbacks resolve, every entry has a valid invocation,
// and the non-web exclusion set is exactly flow.json's non-web set.
// Any mismatch is an error naming the tool — a drifted file must
// fail loudly, never silently run a wrong invocation.
func (p *Pipelines) Validate() error {
	flow, err := LoadFlow()
	if err != nil {
		return fmt.Errorf("tools pipelines: cannot load flow.json for cross-check: %w", err)
	}
	flowByName := map[string]FlowEntry{}
	for _, e := range flow.Tools {
		flowByName[e.Name] = e
	}
	if p.TotalWebPipeline != len(flow.FlowByClass(FlowWebPipeline)) {
		return fmt.Errorf("tools pipelines: total_web_pipeline %d != flow.json web-pipeline %d",
			p.TotalWebPipeline, len(flow.FlowByClass(FlowWebPipeline)))
	}
	if p.TotalNonWebExcluded != len(flow.Tools)-len(flow.FlowByClass(FlowWebPipeline)) {
		return fmt.Errorf("tools pipelines: total_non_web_excluded %d != flow.json non-web %d",
			p.TotalNonWebExcluded, len(flow.Tools)-len(flow.FlowByClass(FlowWebPipeline)))
	}
	seen := map[string]bool{}
	for i := range p.Tools {
		t := &p.Tools[i]
		label := fmt.Sprintf("pipeline %q (entry %d)", t.Name, i)
		if strings.TrimSpace(t.Name) == "" {
			return fmt.Errorf("tools pipelines: entry %d has an empty name", i)
		}
		if seen[t.Name] {
			return fmt.Errorf("tools pipelines: duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
		fe, ok := flowByName[t.Name]
		if !ok {
			return fmt.Errorf("tools pipelines: %s is not in flow.json", label)
		}
		if fe.Class != FlowWebPipeline {
			return fmt.Errorf("tools pipelines: %s is class %q in flow.json, not web-pipeline — non-web tools must never get a pipeline entry", label, fe.Class)
		}
		if t.Binary != fe.Binary || t.Category != fe.Category || t.Inputs != fe.Inputs ||
			t.Outputs != fe.Outputs || t.Purpose != fe.Purpose {
			return fmt.Errorf("tools pipelines: %s drifts from flow.json (binary/category/inputs/outputs/purpose must match)", label)
		}
		if !sameStringSet(t.Downstream, fe.Downstream) {
			return fmt.Errorf("tools pipelines: %s downstream %v != flow.json %v", label, t.Downstream, fe.Downstream)
		}
		if !sameStringSet(t.BugClasses, fe.BugClasses) {
			return fmt.Errorf("tools pipelines: %s bug_classes drift from flow.json", label)
		}
		if len(t.Invocations) == 0 {
			return fmt.Errorf("tools pipelines: %s has no invocation", label)
		}
		for j := range t.Invocations {
			inv := &t.Invocations[j]
			ilabel := fmt.Sprintf("%s invocation %q/%q", label, inv.Phase, inv.Variant)
			if !ValidPhases[inv.Phase] {
				return fmt.Errorf("tools pipelines: %s has unknown phase %q", ilabel, inv.Phase)
			}
			if strings.TrimSpace(inv.Variant) == "" {
				return fmt.Errorf("tools pipelines: %s has an empty variant", ilabel)
			}
			if !ValidStdinKinds[inv.Stdin] {
				return fmt.Errorf("tools pipelines: %s has unknown stdin kind %q", ilabel, inv.Stdin)
			}
			if strings.TrimSpace(inv.Verification) == "" {
				return fmt.Errorf("tools pipelines: %s has no verification string", ilabel)
			}
			if !inv.FlagsVerified && !strings.Contains(strings.ToLower(inv.Verification), "unverified") {
				return fmt.Errorf("tools pipelines: %s is flags_verified=false but its verification string does not say unverified", ilabel)
			}
			for _, tok := range inv.Argv {
				if malformedPlaceholder(tok) {
					return fmt.Errorf("tools pipelines: %s has malformed placeholder in %q", ilabel, tok)
				}
				for _, ph := range placeholdersIn(tok) {
					if _, ok := p.Placeholders[ph]; !ok {
						return fmt.Errorf("tools pipelines: %s uses undocumented placeholder %q", ilabel, ph)
					}
				}
			}
		}
		if !ValidParseFormats[t.Parse.Format] {
			return fmt.Errorf("tools pipelines: %s has unknown parse format %q", label, t.Parse.Format)
		}
		if strings.TrimSpace(t.Parse.Artifact) == "" {
			return fmt.Errorf("tools pipelines: %s has an empty parse artifact", label)
		}
		if !ValidEmptyActions[t.Empty.Action] {
			return fmt.Errorf("tools pipelines: %s has unknown empty action %q", label, t.Empty.Action)
		}
		switch t.Empty.Action {
		case "fallback":
			if strings.TrimSpace(t.Empty.Fallback) == "" {
				return fmt.Errorf("tools pipelines: %s fallback action names no tool", label)
			}
			if !strings.HasPrefix(t.Empty.Fallback, "shikari:") {
				if _, ok := flowByName[t.Empty.Fallback]; !ok {
					return fmt.Errorf("tools pipelines: %s fallback %q is not in flow.json", label, t.Empty.Fallback)
				}
			}
		case "skip":
			if strings.TrimSpace(t.Empty.Fallback) != "" {
				return fmt.Errorf("tools pipelines: %s skip action names a fallback %q", label, t.Empty.Fallback)
			}
			if strings.TrimSpace(t.Empty.Reason) == "" {
				return fmt.Errorf("tools pipelines: %s skip action has no reason", label)
			}
		}
		if strings.TrimSpace(t.Empty.Reason) == "" {
			return fmt.Errorf("tools pipelines: %s has no empty-output reason", label)
		}
	}
	for _, e := range flow.Tools {
		if e.Class == FlowWebPipeline && !seen[e.Name] {
			return fmt.Errorf("tools pipelines: web-pipeline tool %q has no pipeline entry", e.Name)
		}
	}
	// Fallback chains must be acyclic (flow-tool fallbacks only;
	// shikari:<internal> and skip are terminals). A cycle would
	// loop forever at runtime, so it fails loudly here.
	byName := map[string]*Pipeline{}
	for i := range p.Tools {
		byName[p.Tools[i].Name] = &p.Tools[i]
	}
	for _, t := range p.Tools {
		walked := map[string]bool{t.Name: true}
		cur := t
		for cur.Empty.Action == "fallback" && !strings.HasPrefix(cur.Empty.Fallback, "shikari:") {
			next, ok := byName[cur.Empty.Fallback]
			if !ok {
				break // already reported above as an unknown fallback
			}
			if walked[next.Name] {
				return fmt.Errorf("tools pipelines: fallback cycle at %q (chain from %q loops back)", next.Name, t.Name)
			}
			walked[next.Name] = true
			cur = *next
		}
	}
	// Non-web exclusion set must be exactly flow.json's non-web set.
	excluded := map[string]bool{}
	for _, e := range p.NonWebExcluded {
		if excluded[e.Name] {
			return fmt.Errorf("tools pipelines: duplicate non-web exclusion %q", e.Name)
		}
		excluded[e.Name] = true
		fe, ok := flowByName[e.Name]
		if !ok {
			return fmt.Errorf("tools pipelines: excluded tool %q is not in flow.json", e.Name)
		}
		if fe.Class == FlowWebPipeline {
			return fmt.Errorf("tools pipelines: excluded tool %q is web-pipeline in flow.json — it needs a pipeline entry, not an exclusion", e.Name)
		}
		if e.Class != fe.Class || e.Binary != fe.Binary || e.Category != fe.Category {
			return fmt.Errorf("tools pipelines: excluded tool %q drifts from flow.json", e.Name)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return fmt.Errorf("tools pipelines: excluded tool %q has no reason", e.Name)
		}
	}
	for _, e := range flow.Tools {
		if e.Class != FlowWebPipeline && !excluded[e.Name] {
			return fmt.Errorf("tools pipelines: non-web tool %q (%s) has no exclusion record", e.Name, e.Class)
		}
	}
	return nil
}

// MatchesTemplate reports whether args match an argv template:
// equal length, equal literal tokens, and any {placeholder} —
// whole-token or embedded in a literal ("{base_url}/FUZZ") —
// matches any single argument value (with the literal parts
// around it matching exactly).
func MatchesTemplate(template, args []string) bool {
	if len(template) != len(args) {
		return false
	}
	for i, tok := range template {
		if !strings.Contains(tok, "{") {
			if tok != args[i] {
				return false
			}
			continue
		}
		// Build an anchored regex: literal parts quoted, each
		// placeholder becomes .+ (any non-empty value).
		var b strings.Builder
		b.WriteString("^")
		rest := tok
		for {
			loc := placeholderInTokenRe.FindStringIndex(rest)
			if loc == nil {
				b.WriteString(regexp.QuoteMeta(rest))
				break
			}
			b.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
			b.WriteString(".+")
			rest = rest[loc[1]:]
		}
		b.WriteString("$")
		re, err := regexp.Compile(b.String())
		if err != nil || !re.MatchString(args[i]) {
			return false
		}
	}
	return true
}

// MatchesAnyInvocation reports whether args match any invocation
// of the tool's pipeline definition. False with nil error means
// the tool has a pipeline but the args match none of its
// invocations (drift). An error means the tool has no pipeline.
func (p *Pipelines) MatchesAnyInvocation(name string, args []string) (bool, error) {
	pipe, ok := p.PipelineFor(name)
	if !ok {
		return false, fmt.Errorf("tools pipelines: no pipeline entry for %q", name)
	}
	for _, inv := range pipe.Invocations {
		if MatchesTemplate(inv.Argv, args) {
			return true, nil
		}
	}
	return false, nil
}

// ResolveInvocation builds the real argv for one invocation:
// phase + variant select the template, vars supplies the
// placeholder values (keys are the "{...}" tokens). Unknown
// placeholders and missing values are errors — an invocation is
// never built with a placeholder left in it.
func (p *Pipelines) ResolveInvocation(name, phase, variant string, vars map[string]string) ([]string, string, error) {
	pipe, ok := p.PipelineFor(name)
	if !ok {
		return nil, "", fmt.Errorf("tools pipelines: no pipeline entry for %q", name)
	}
	for _, inv := range pipe.Invocations {
		if inv.Phase != phase || inv.Variant != variant {
			continue
		}
		argv := make([]string, 0, len(inv.Argv))
		for _, tok := range inv.Argv {
			if !strings.Contains(tok, "{") {
				argv = append(argv, tok)
				continue
			}
			var subErr error
			resolved := placeholderInTokenRe.ReplaceAllStringFunc(tok, func(ph string) string {
				v, ok := vars[ph]
				if !ok || strings.TrimSpace(v) == "" {
					subErr = fmt.Errorf("tools pipelines: %s %s/%s needs placeholder %s", name, phase, variant, ph)
					return ph
				}
				return v
			})
			if subErr != nil {
				return nil, "", subErr
			}
			argv = append(argv, resolved)
		}
		return argv, inv.Stdin, nil
	}
	return nil, "", fmt.Errorf("tools pipelines: %s has no %s/%s invocation", name, phase, variant)
}

// DefaultInvocation returns the "default" variant of a phase for a
// tool, resolved with vars. Most tools have exactly one default
// per phase they define.
func (p *Pipelines) DefaultInvocation(name, phase string, vars map[string]string) ([]string, string, error) {
	return p.ResolveInvocation(name, phase, "default", vars)
}

// ValidateWiredInvocations checks the exact argv lists a caller
// is about to run against the pipeline definitions: every named
// tool must have a pipeline entry and its args must match one of
// that entry's invocations. This is the drift gate the DAG and
// discovery call — a runner that changes flags without updating
// tools/pipelines.json fails here, before any target is touched.
func (p *Pipelines) ValidateWiredInvocations(wired map[string][][]string) error {
	for name, argLists := range wired {
		for _, args := range argLists {
			ok, err := p.MatchesAnyInvocation(name, args)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("tools pipelines: wired invocation of %q (%q) matches no pipeline invocation — update tools/pipelines.json or the runner", name, strings.Join(args, " "))
			}
		}
	}
	return nil
}

// ValidateDefaultWiredInvocations is ValidateWiredInvocations
// against the embedded pipelines.json.
func ValidateDefaultWiredInvocations(wired map[string][][]string) error {
	p, err := LoadPipelines()
	if err != nil {
		return err
	}
	return p.ValidateWiredInvocations(wired)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		if seen[v] == 0 {
			return false
		}
		seen[v]--
	}
	return true
}
