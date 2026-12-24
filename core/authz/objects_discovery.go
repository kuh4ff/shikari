package authz

// objects_discovery.go — object discovery widening
// (improvement 4): JSON-body IDs (nested, *_id/*Id/slug/uuid
// keys), GraphQL variables + node ids, header IDs, slug and
// UUID in query. Year/version path segments are NOT objects.
// Every harvested object carries Location+Field and, when the
// source session is known, an owner label; swap/substitution
// cells require the owner label (OwnerLabelled).

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// OwnerLabelled filters to objects with a known owner. A swap
// cell is never planned for an unlabelled object: without an
// owner there is no expected-deny claim to test.
func OwnerLabelled(pool []HarvestedObject) []HarvestedObject {
	var out []HarvestedObject
	for _, o := range pool {
		if o.OwnerAccount != "" {
			out = append(out, o)
		}
	}
	return out
}

func isYearSegment(seg string) bool {
	if len(seg) != 4 || !numericVal.MatchString(seg) {
		return false
	}
	n, err := strconv.Atoi(seg)
	return err == nil && n >= 1900 && n <= 2099
}

func isVersionSegment(seg string) bool {
	s := strings.ToLower(seg)
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	return numericVal.MatchString(s[1:])
}

// classifyHarvestValue kinds one id-like value, "" = not an object id.
func classifyHarvestValue(key, val string) string {
	lk := strings.ToLower(key)
	switch {
	case val == "" || strings.Contains(val, "[REDACTED"):
		return ""
	case lk == "slug":
		if slugVal.MatchString(val) {
			return KindSlug
		}
		return ""
	case numericVal.MatchString(val):
		if isYearSegment(val) {
			return ""
		}
		return KindNumeric
	case uuidRe.MatchString(val):
		return KindUUID
	case emailRe.MatchString(val):
		return KindEmail
	case base64Val.MatchString(val):
		return KindBase64
	case slugVal.MatchString(val) && strings.Contains(val, "-"):
		return KindSlug
	}
	return ""
}

// harvestJSONWalk walks decoded JSON; location is body-json or
// graphql-variables. GraphQL: {"query":..., "variables":{...}}
// variables walk with graphql location; a bare "id" inside
// variables is a node id.
func harvestJSONWalk(v any, key, location string, add func(id, kind, loc, field string)) {
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			loc := location
			if strings.EqualFold(k, "variables") {
				loc = "graphql-variables"
			}
			harvestJSONWalk(val, k, loc, add)
		}
	case []any:
		for _, e := range tv {
			harvestJSONWalk(e, key, location, add)
		}
	case string:
		if idLikeName(key) || location == "graphql-variables" {
			if kind := classifyHarvestValue(key, tv); kind != "" {
				id := tv
				if kind == KindUUID || kind == KindEmail {
					id = strings.ToLower(id)
				}
				add(id, kind, location, key)
			}
		}
	case float64:
		if idLikeName(key) {
			val := strconv.FormatFloat(tv, 'f', -1, 64)
			if kind := classifyHarvestValue(key, val); kind != "" {
				add(val, kind, location, key)
			}
		}
	}
}

// HarvestBodyObjects harvests from a JSON/GraphQL body text.
func HarvestBodyObjects(body, sourceReqID, owner, firstSeen string) []HarvestedObject {
	var out []HarvestedObject
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		// Form body: user_id=123&slug=...
		if vals, err := url.ParseQuery(trimmed); err == nil {
			for name, vs := range vals {
				if !idLikeName(name) {
					continue
				}
				for _, v := range vs {
					if kind := classifyHarvestValue(name, v); kind != "" {
						out = append(out, HarvestedObject{ID: v, Kind: kind, SourceRequestID: sourceReqID,
							OwnerAccount: owner, FirstSeen: firstSeen, Location: "body-form", Field: name})
					}
				}
			}
		}
		return out
	}
	var v any
	if json.Unmarshal([]byte(trimmed), &v) != nil {
		return nil
	}
	harvestJSONWalk(v, "", "body-json", func(id, kind, loc, field string) {
		out = append(out, HarvestedObject{ID: id, Kind: kind, SourceRequestID: sourceReqID,
			OwnerAccount: owner, FirstSeen: firstSeen, Location: loc, Field: field})
	})
	return out
}

// HarvestHeaderObjects harvests id-like header values
// (X-User-Id, X-Account-Id, ...). Auth headers never harvest.
func HarvestHeaderObjects(headers map[string]string, sourceReqID, owner, firstSeen string) []HarvestedObject {
	var out []HarvestedObject
	for name, v := range headers {
		ln := strings.ToLower(name)
		if ln == "authorization" || ln == "cookie" || strings.Contains(ln, "token") || strings.Contains(ln, "secret") {
			continue
		}
		if !idLikeName(strings.ReplaceAll(name, "-", "_")) {
			continue
		}
		if kind := classifyHarvestValue(name, strings.TrimSpace(v)); kind != "" {
			out = append(out, HarvestedObject{ID: strings.TrimSpace(v), Kind: kind, SourceRequestID: sourceReqID,
				OwnerAccount: owner, FirstSeen: firstSeen, Location: "header", Field: name})
		}
	}
	return out
}

// replaceBodyObjectID swaps oldID for newID in a JSON/form
// body exactly once (quoted or bare). "" when absent.
func replaceBodyObjectID(body []byte, oldID, newID string) []byte {
	if len(body) == 0 || oldID == "" || newID == "" || oldID == newID {
		return nil
	}
	s := string(body)
	if !strings.Contains(s, oldID) {
		return nil
	}
	return []byte(strings.Replace(s, oldID, newID, 1))
}
