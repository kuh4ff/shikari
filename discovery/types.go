// Package discovery implements L2 Discovery: ports, subdomains, endpoints.
// External tools are *called*, never reimplemented. If a tool is missing,
// the step logs clearly and writes an empty result — it never fakes data.
// See plan/02-DISCOVERY.md.
package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Form is one HTML form found on a crawled page. Action is the raw
// action attribute (empty = the page itself); Method defaults to GET
// when absent; Inputs are the named fields in document order.
// POST forms are recorded, never probed, in this pass: sending a
// state-changing request needs explicit per-form approval.
type Form struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

// Endpoint is one row of inventory.json (canonical shape, see plan/01).
type Endpoint struct {
	Subdomain string   `json:"subdomain"`
	Method    string   `json:"method"`
	Path      string   `json:"path"`
	URL       string   `json:"url"`
	Params    []string `json:"params"`
	Forms     []Form   `json:"forms,omitempty"`
	// JSONFields are the JSON body field names of a POST/PUT/PATCH API
	// route, extracted from JS call sites (plan/25). They are the
	// injectable points for POST probing; empty for GET rows.
	JSONFields []string `json:"json_fields,omitempty"`
	Auth       bool     `json:"auth_required"`
	Source     string   `json:"source"`
	FirstSeen  string   `json:"first_seen"`
	Protocol   string   `json:"protocol"` // rest | graphql | websocket | grpc (Wave 3; default rest)
	// Kind splits the inventory into what a hunter can actually
	// test (plan/50): "route" (an app page), "api" (an API route),
	// "static" (a bundle chunk, image, font or other asset).
	// Static assets stay in the inventory as rows — they are the
	// bundle the miners read — but they are NOT endpoints: the
	// headline endpoint count excludes them. A missing Kind on an
	// old inventory file is treated as "route" by EndpointCounts
	// only when the path is not recognisably static or API.
	Kind string `json:"kind,omitempty"`
	// Sources: every tool that found this endpoint (wave9 provenance).
	Sources []string `json:"sources,omitempty"`
	// InScope/Routes are stamped by AssetStore.RouteAll (next-wave
	// A): the typed store is the single truth, so an endpoint row
	// carries its scope verdict and the queues it feeds exactly
	// like host/service rows. Additive: old inventory files read
	// as in_scope=false until RouteAll re-stamps them.
	InScope bool     `json:"in_scope,omitempty"`
	Routes  []string `json:"routes,omitempty"`
	// Operation is the schema operationId when this row came
	// from OpenAPI/GraphQL schema discovery (lane B).
	Operation string `json:"operation,omitempty"`
	// AuthRoles are the own-account roles (test-a/test-b) whose
	// authenticated crawl/schema pass saw this endpoint. Role
	// names only — never cookie/header values. The A/B diff of
	// these sets is the IDOR surface seed.
	AuthRoles []string `json:"auth_roles,omitempty"`
	// ParamTypes is the schema type per param name when schema
	// discovery (OpenAPI/GraphQL) knew it: string|integer|
	// number|boolean|file|ID (NEXT132 profile schema_type).
	// Type naam hi, observed value kabhi nahi.
	ParamTypes map[string]string `json:"param_types,omitempty"`
	// GraphQLFields (NEXT144): schema discovery se mile
	// query/mutation field + arg, isi endpoint row par.
	// Field pehchan hai, naya endpoint nahi -- endpoint
	// denominator field gin-ti se nahi badhta, URL jhootha
	// (/graphql#user) kabhi nahi banta. Arg type sirf
	// GraphQLArg.Type me rehta hai, ParamTypes me nahi
	// (same-naam arg takraav wahi se band hota hai).
	GraphQLFields []GraphQLField `json:"graphql_fields,omitempty"`
}

// GraphQLField is one root query/mutation field preserved
// from introspection/SDL (NEXT144). Input-object andar ke
// field isme nahi hain (named baki, chup nahi).
type GraphQLField struct {
	Name       string       `json:"name"`
	Kind       string       `json:"kind"` // QUERY|MUTATION
	Args       []GraphQLArg `json:"args,omitempty"`
	Deprecated bool         `json:"deprecated,omitempty"`
	Source     string       `json:"source"` // graphql-introspection|graphql-sdl
}

// GraphQLArg is one field argument with its schema type.
type GraphQLArg struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"` // ID! / [String!]! jaisa schema type
	Required bool   `json:"required,omitempty"`
}

// MergeGraphQLFields unions src fields into dst by Kind+Name
// (NEXT144): args union by name, type takraav par pehla
// jeeta AUR wajah note me (chup overwrite 0), Deprecated
// OR-merge, deterministic sort (fields Kind phir Name,
// args Name). Notes caller Sources me jodta hai.
func MergeGraphQLFields(dst, src []GraphQLField) ([]GraphQLField, []string) {
	var notes []string
	idx := map[string]int{}
	for i, f := range dst {
		idx[f.Kind+"\x00"+f.Name] = i
	}
	for _, f := range src {
		key := f.Kind + "\x00" + f.Name
		if i, ok := idx[key]; ok {
			if f.Deprecated {
				dst[i].Deprecated = true
			}
			argIdx := map[string]int{}
			for j, a := range dst[i].Args {
				argIdx[a.Name] = j
			}
			for _, a := range f.Args {
				if j, ok := argIdx[a.Name]; ok {
					if a.Type != "" && dst[i].Args[j].Type != "" && a.Type != dst[i].Args[j].Type {
						notes = append(notes, "graphql-arg-type-conflict:"+f.Name+"."+a.Name+" pehla="+dst[i].Args[j].Type+" dusra="+a.Type+" (pehla jeeta)")
					}
					if dst[i].Args[j].Type == "" {
						dst[i].Args[j].Type = a.Type
					}
					if a.Required {
						dst[i].Args[j].Required = true
					}
					continue
				}
				argIdx[a.Name] = len(dst[i].Args)
				dst[i].Args = append(dst[i].Args, a)
			}
			continue
		}
		cp := f
		cp.Args = append([]GraphQLArg{}, f.Args...)
		idx[key] = len(dst)
		dst = append(dst, cp)
	}
	SortGraphQLFields(dst)
	return dst, notes
}

// SortGraphQLFields orders fields Kind phir Name, args Name
// se -- inventory diff stable rahe (NEXT144).
func SortGraphQLFields(fields []GraphQLField) {
	for i := range fields {
		args := fields[i].Args
		for a := 1; a < len(args); a++ {
			for b := a; b > 0 && args[b].Name < args[b-1].Name; b-- {
				args[b], args[b-1] = args[b-1], args[b]
			}
		}
	}
	for a := 1; a < len(fields); a++ {
		for b := a; b > 0; b-- {
			x, y := fields[b], fields[b-1]
			if x.Kind < y.Kind || (x.Kind == y.Kind && x.Name < y.Name) {
				fields[b], fields[b-1] = y, x
				continue
			}
			break
		}
	}
}

// assetExts are file extensions that mark a path as a static asset,
// not an app route. Checked after the API test in EndpointKind, so
// /api/export.csv stays "api".
var assetExts = map[string]bool{
	".js": true, ".css": true, ".map": true, ".json": true, ".xml": true,
	".txt": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
	".mp4": true, ".webm": true, ".mp3": true, ".pdf": true,
}

// IsStaticAsset reports whether a path is a static asset (bundle
// chunk, image, font, manifest, robots.txt) rather than an app
// route or API route.
func IsStaticAsset(path string) bool {
	return EndpointKind(path, "") == "static"
}

// EndpointKind classifies one inventory path. API first (an
// /api/*.json export is API, not static), then static assets,
// then app routes. Vendor-injected paths (/cdn-cgi/* Cloudflare
// challenge/email-decode, /beacon.min.js/* Cloudflare analytics)
// are static assets, not app routes — they are served by the CDN,
// not the app (plan/50: the beacon row was counted as a route).
func EndpointKind(path, protocol string) string {
	lower := strings.ToLower(path)
	if strings.HasPrefix(lower, "/api/") || lower == "/api" || protocol == "graphql" {
		return "api"
	}
	if strings.HasPrefix(lower, "/_next/static/") || strings.HasPrefix(lower, "/static/") ||
		strings.HasPrefix(lower, "/cdn-cgi/") || strings.HasPrefix(lower, "/beacon.min.js/") {
		return "static"
	}
	if i := strings.LastIndex(lower, "."); i >= 0 {
		if assetExts[lower[i:]] {
			return "static"
		}
	}
	return "route"
}

// EndpointCounts splits an inventory into (nonStatic, total,
// static): nonStatic is the headline endpoint count (routes +
// API), total is every row, static is the asset rows. Rows with
// no Kind (old files) are classified from their path.
func (inv Inventory) EndpointCounts() (nonStatic, total, static int) {
	total = len(inv.Endpoints)
	for _, ep := range inv.Endpoints {
		kind := ep.Kind
		if kind == "" {
			kind = EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "static" {
			static++
		} else {
			nonStatic++
		}
	}
	return nonStatic, total, static
}

// Inventory is the merged endpoint list.
type Inventory struct {
	Target    string     `json:"target"`
	Generated string     `json:"generated"`
	Endpoints []Endpoint `json:"endpoints"`
	// Lane B (19 Dec 2026): Generation is monotonic per run dir,
	// bumped on every write (WriteInventoryGen); Stage is "seed"
	// (RunEndpoints, before crawl) or "final" (after crawl/JS/
	// fingerprint/schema/content-discovery merges). A legacy
	// inventory.json without the fields loads as generation 0,
	// stage "" -- the next write is generation 1. Consumers stamp
	// the generation they consumed (ToolStatus.InventoryGeneration)
	// so a seed-inventory result is never mistaken for final.
	Generation int    `json:"generation,omitempty"`
	Stage      string `json:"stage,omitempty"`
}

// writeAtomicFile writes data to path atomically: the bytes
// land in path+".tmp" in the SAME directory and are then
// renamed over path, so no consumer can ever read a
// half-written file (gap-fix §4.1D — a discover that rewrites
// inventory.json mid-run used to expose an early/partial
// version to any concurrent reader). The rename is same-dir,
// hence same-filesystem. A failed rename removes the tmp.
func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Random temp name: a deterministic path+".tmp" can be
	// pre-planted as a symlink/junction redirecting the write.
	tf, err := os.CreateTemp(filepath.Dir(path), ".shikari-atomic-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if _, err := tf.Write(data); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Chmod(perm); err != nil {
		tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteInventory writes inventory.json under dir, atomically
// (tmp + rename — gap-fix §4.1D). Lane B: it always bumps the
// generation and restamps Generated (the old code kept a stale
// Generated stamp, so a rewritten inventory looked untouched).
func WriteInventory(dir string, inv Inventory) error {
	_, err := WriteInventoryGen(dir, inv, inv.Stage)
	return err
}

// WriteInventoryGen writes inventory.json with the next monotonic
// generation for dir (max of the on-disk generation and
// inv.Generation, +1) and the given stage ("" keeps inv.Stage).
// Returns the inventory as written, so callers carry the true
// generation/stage forward.
func WriteInventoryGen(dir string, inv Inventory, stage string) (Inventory, error) {
	gen := inv.Generation
	if prev, err := LoadInventory(dir); err == nil && prev.Generation > gen {
		gen = prev.Generation
	}
	inv.Generation = gen + 1
	if stage != "" {
		inv.Stage = stage
	}
	inv.Generated = time.Now().UTC().Format(time.RFC3339)
	if inv.Endpoints == nil {
		inv.Endpoints = []Endpoint{}
	}
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return inv, err
	}
	if err := writeAtomicFile(filepath.Join(dir, "inventory.json"), data, 0o644); err != nil {
		return inv, err
	}
	return inv, nil
}

// LoadInventory reads inventory.json if present.
func LoadInventory(dir string) (Inventory, error) {
	var inv Inventory
	data, err := os.ReadFile(filepath.Join(dir, "inventory.json"))
	if err != nil {
		return inv, err
	}
	err = json.Unmarshal(data, &inv)
	return inv, err
}

// ToolStatus records whether an external tool was found and run.
type ToolStatus struct {
	Tool  string `json:"tool"`
	Found bool   `json:"found"`
	Ran   bool   `json:"ran"`
	Note  string `json:"note"`
	// Wave9 funnel counts + honest feed label. A ran tool with
	// parsed>0 and routed=0 is DEAD-END, never green.
	Funnel Funnel `json:"funnel,omitempty"`
	Feed   string `json:"feed,omitempty"`
	// Root-cause lane B: structured exec outcome from the tool
	// choke point (runToolCmd). Status is ok | degraded-empty |
	// failed | timeout | skipped; empty output is never plain
	// success. Callers that parse a summary file may refine Note,
	// but exit/duration/status stay as executed.
	Status      string `json:"status,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
	StdoutBytes int    `json:"stdout_bytes,omitempty"`
	// Lane A outcome truth (19 Dec 2026). Parsed/NewItems are
	// the counts the strategy outcome is derived from: a
	// discovery tool that parsed records or merged new
	// inventory items is "productive", never "empty".
	// Runners fill them directly or via Funnel.Parsed /
	// Funnel.Routed (EffectiveParsed/EffectiveNewItems read
	// both). StderrBytes/FileBytes complete the output-channel
	// picture so degraded judgement never rests on stdout
	// alone (nextr4y wrote 46KB to stderr/file, 0 to stdout).
	Parsed        int    `json:"parsed,omitempty"`
	NewItems      int    `json:"new_items,omitempty"`
	StderrBytes   int    `json:"stderr_bytes,omitempty"`
	FileBytes     int    `json:"file_bytes,omitempty"`
	OutputChannel string `json:"output_channel,omitempty"` // stdout|file|stderr|summary
	// Reason is the skip/error/degraded reason (taxonomy code
	// + note, redacted, capped). Empty only for a clean run.
	Reason string `json:"reason,omitempty"`
	// Lane B (19 Dec 2026, additive): the inventory generation
	// this tool consumed (pure transforms like unfurl/uro), 0 =
	// not inventory-fed / not stamped. Lets the report prove a
	// transform ran on the final inventory, not only the seed.
	InventoryGeneration int `json:"inventory_generation,omitempty"`
	// Lane G empty truth (19 Dec 2026): the proof an "empty"
	// claim must carry. RefineParsed stamps ParserRan; runners
	// that save raw output stamp RawSaved (+RawPath); checks
	// with a benign control stamp ControlApplicable/ControlRan.
	// Absent proof, toolStatusOutcome records degraded, never
	// empty. Additive JSON: old summaries read as unproven,
	// which is the honest direction.
	RawSaved          bool   `json:"raw_saved,omitempty"`
	RawPath           string `json:"raw_path,omitempty"`
	ParserRan         bool   `json:"parser_ran,omitempty"`
	ControlApplicable bool   `json:"control_applicable,omitempty"`
	ControlRan        bool   `json:"control_ran,omitempty"`
}

// EffectiveParsed is the parsed-record count from whichever
// field the runner filled (Parsed directly, or Funnel.Parsed).
func (st ToolStatus) EffectiveParsed() int {
	if st.Parsed > st.Funnel.Parsed {
		return st.Parsed
	}
	return st.Funnel.Parsed
}

// EffectiveNewItems is the new-surface count (NewItems, or
// Funnel.Routed as the merged-into-inventory proxy).
func (st ToolStatus) EffectiveNewItems() int {
	if st.NewItems > st.Funnel.Routed {
		return st.NewItems
	}
	return st.Funnel.Routed
}

// WriteJSON writes any result struct as indented JSON,
// atomically (tmp + rename — gap-fix §4.1D, same for
// coverage.json, which is written through here).
func WriteJSON(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeAtomicFile(filepath.Join(dir, name), data, 0o644)
}

// WriteRaw keeps unparseable tool stdout under dir/raw/ for debugging.
func WriteRaw(dir, name string, data []byte) error {
	rawDir := filepath.Join(dir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(rawDir, name), data, 0o644)
}
