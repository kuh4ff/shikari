// Package uploadfiles implements the BC40 insecure file upload
// hunter. Mode is identify: it inventories upload endpoints. It
// NEVER uploads any file, so candidates are Info notes.
//
// Batch13 (P159): segment match (was substring: /uploaded-files
// listing and /upload-guide docs counted), dedup + strong-first
// (POST/file-input before GET page) + cap truncation named (was
// silent cap-10 flood of duplicate rows), proof no longer claims
// "missing extension validation" from absence of evidence
// (validation is unknown), import/attachment/presigned surfaces
// added, and the note explicitly grants no upload-xss chain
// position.
package uploadfiles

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
		ID: "BC40", Slug: "upload-insecure-files", Name: "Upload of Insecure Files",
		CWE: "CWE-434", Ceiling: "Medium", Mode: "identify",
		Summary: "Upload endpoints inventoried; missing extension-validation evidence noted. Never uploads a file.",
	}
}

// Strong input names suggest a file field; weak names (image/
// avatar/media/photo) are often a URL/text field - they count
// only on a POST form, tiered as name-only evidence. Form inputs
// carry names only, no type=file, so no tier claims more.
var strongFileInputs = map[string]bool{
	"file": true, "upload": true, "attachment": true, "document": true,
	"archive": true, "zip": true, "zipfile": true, "uploaded_file": true,
}
var weakFileInputs = map[string]bool{
	"image": true, "avatar": true, "media": true, "photo": true, "picture": true,
}

func uploadPath(path string) bool {
	if spec.HasSegment(path, "guide", "docs", "help", "tutorial", "uploaded") {
		return false
	}
	return spec.HasSegment(path, "upload", "uploads", "attachment", "attachments", "presigned", "presign")
}

// isUploadEndpoint reports hit + why. Kept signature for callers.
func isUploadEndpoint(ep discovery.Endpoint) (bool, string) {
	hit, why, _ := uploadTier(ep)
	return hit, why
}

// uploadTier also returns strength (2 strong, 1 weak) for ordering.
func uploadTier(ep discovery.Endpoint) (bool, string, int) {
	best, why := 0, ""
	consider := func(strength int, reason string) {
		if strength > best {
			best, why = strength, reason
		}
	}
	if uploadPath(ep.Path) {
		if strings.EqualFold(ep.Method, "POST") || strings.EqualFold(ep.Method, "PUT") {
			consider(2, "upload path ("+strings.ToUpper(ep.Method)+")")
		} else {
			consider(1, "upload path (method "+ep.Method+", may be the form page)")
		}
	}
	for _, f := range ep.Forms {
		actionPath := spec.FormActionPath(f.Action, ep.Path)
		if uploadPath(actionPath) {
			consider(2, "form action targets upload")
		}
		for _, in := range f.Inputs {
			name := strings.ToLower(strings.TrimSpace(in))
			if strongFileInputs[name] {
				consider(2, "file input \""+in+"\"")
			} else if weakFileInputs[name] && strings.EqualFold(f.Method, "POST") {
				consider(1, "possible file input \""+in+"\" (name only, type unknown)")
			}
		}
		// Import form with a file-ish input is an upload surface
		// even without the word upload.
		if spec.HasSegment(actionPath, "import") {
			for _, in := range f.Inputs {
				if strongFileInputs[strings.ToLower(strings.TrimSpace(in))] {
					consider(2, "import form with file input \""+in+"\"")
				}
			}
		}
	}
	return best > 0, why, best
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
		ok, why, strength := uploadTier(ep)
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
		return nil, []string{"upload-insecure-files: no-surface (no upload endpoint in inventory)"}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].strength > hits[j].strength })
	var out []core.Candidate
	var skips []string
	for i, h := range hits {
		if len(out) >= 10 {
			skips = append(skips, "upload-insecure-files: "+spec.Itoa(len(hits))+" upload surfaces, 10 minted (cap 10, strong-first)")
			break
		}
		out = append(out, spec.Cand(spec.IDFor("BC40", i+1), "bc_upload-insecure-files",
			"File upload endpoint: "+h.why, h.ep.URL, "Info", "Low",
			"A08:2021-Software and Data Integrity Failures", "CWE-434",
			"upload endpoint inventoried ("+h.why+"); no file uploaded - extension/content validation unknown (not evidenced either way); identification only, NOT upload-xss chain-eligible; manual own-file test with harmless marker + delete after"))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
