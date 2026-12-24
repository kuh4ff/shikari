// Package zipslip implements the BC46 Zip Slip hunter. Mode is
// identify: it inventories zip/archive upload/extract endpoints.
// Slip needs a crafted zip upload, which is never sent, so
// candidates are Info notes.
//
// Batch13 (P164): segment match (was substring: /zip-code/upload
// and /archived/upload counted), tar/gz/7z/rar + extract/unzip/
// restore surfaces added (was zip/archive+upload only, so a
// server-side unzip endpoint with no upload word was missed),
// dedup + strong-first + cap truncation named, proof grants no
// chain position.
package zipslip

import (
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC46", Slug: "zip-slip", Name: "Zip Slip",
		CWE: "CWE-22", Ceiling: "Low", Mode: "identify",
		Summary: "Zip/archive upload endpoints inventoried; crafted zip upload never sent.",
	}
}

func archivePath(path string) bool {
	// zip-code / postal shapes are not archives.
	segs := spec.PathSegments(path)
	for i, s := range segs {
		if s == "zipcode" || s == "postal" {
			return false
		}
		if s == "zip" && i+1 < len(segs) && segs[i+1] == "code" {
			return false
		}
	}
	return spec.HasSegment(path, "zip", "archive", "archives", "tar", "gzip", "7z", "rar", "tgz")
}

func uploadContextPath(path string) bool {
	return spec.HasSegment(path, "upload", "uploads", "import", "extract", "unzip", "restore", "install")
}

func isZipUploadEndpoint(ep discovery.Endpoint) (bool, string) {
	hit, why, _ := zipTier(ep)
	return hit, why
}

func zipTier(ep discovery.Endpoint) (bool, string, int) {
	mentions := archivePath(ep.Path)
	ctx := uploadContextPath(ep.Path)
	extract := spec.HasSegment(ep.Path, "extract", "unzip")
	for _, f := range ep.Forms {
		actionPath := spec.FormActionPath(f.Action, ep.Path)
		if archivePath(actionPath) {
			mentions = true
		}
		if uploadContextPath(actionPath) {
			ctx = true
		}
		if spec.HasSegment(actionPath, "extract", "unzip") {
			extract = true
		}
		for _, in := range f.Inputs {
			switch strings.ToLower(strings.TrimSpace(in)) {
			case "zipfile", "archivefile", "tarfile", "archive":
				mentions = true
				ctx = true
			case "zip":
				mentions = true // weak: needs upload ctx elsewhere
			case "file", "upload":
				ctx = true
			}
		}
	}
	if mentions && ctx {
		strength := 1
		if strings.EqualFold(ep.Method, "POST") || extract {
			strength = 2
		}
		why := "zip/archive upload surface"
		if extract {
			why = "archive extract/unzip surface"
		}
		return true, why, strength
	}
	return false, "", 0
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	type hit struct {
		ep       discovery.Endpoint
		why      string
		strength int
	}
	var hits []hit
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		ok, why, strength := zipTier(ep)
		if !ok {
			continue
		}
		key := strings.ToUpper(ep.Method) + " " + ep.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, hit{ep, why, strength})
	}
	if len(hits) == 0 {
		return nil, []string{"zip-slip: no-surface (no zip/archive upload or extract endpoint in inventory)"}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].strength > hits[j].strength })
	var out []core.Candidate
	var skips []string
	for i, h := range hits {
		if len(out) >= 10 {
			skips = append(skips, "zip-slip: "+spec.Itoa(len(hits))+" archive surfaces, 10 minted (cap 10, strong-first)")
			break
		}
		out = append(out, spec.Cand(spec.IDFor("BC46", i+1), "bc_zip-slip",
			"Zip upload endpoint: "+h.why, h.ep.URL, "Info", "Low",
			"A01:2021-Broken Access Control", "CWE-22",
			"zip/archive endpoint inventoried ("+h.why+"); crafted zip never sent - slip unproven; identification only, NOT chain-eligible"))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
