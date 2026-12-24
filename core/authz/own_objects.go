package authz

// own_objects.go — next20261222 authz-diff P0/P1: own-object
// registry gate + canonical diff. Enumeration is already
// deleted (phase374); this makes the allowlist explicit:
// an authz request may only address an object ID harvested
// from an own account's traffic, labelled with its owner.
// Registry-outside IDs are refused before send.

import (
	"encoding/json"
	"sort"
	"strings"
)

// OwnObject is one registry row: an object an own account
// owns, with an optional canary marker hash.
type OwnObject struct {
	Template   string `json:"template"`
	ObjectID   string `json:"object_id"`
	OwnerRole  string `json:"owner_role"`
	MarkerHash string `json:"marker_hash,omitempty"`
}

// OwnRegistry is the allowlist request builder gate.
type OwnRegistry struct {
	byID map[string]OwnObject
}

func NewOwnRegistry(objs []OwnObject) *OwnRegistry {
	r := &OwnRegistry{byID: map[string]OwnObject{}}
	for _, o := range objs {
		if o.ObjectID != "" && o.OwnerRole != "" {
			r.byID[o.ObjectID] = o
		}
	}
	return r
}

// RegistryFromHarvested builds the registry from harvested
// own-traffic objects (owner-labelled only).
func RegistryFromHarvested(pool []HarvestedObject) *OwnRegistry {
	var objs []OwnObject
	for _, o := range OwnerLabelled(pool) {
		objs = append(objs, OwnObject{ObjectID: o.ID, OwnerRole: o.OwnerAccount})
	}
	return NewOwnRegistry(objs)
}

// AllowID reports whether id is a registered own object.
// Empty registry allows nothing (fail-closed).
func (r *OwnRegistry) AllowID(id string) bool {
	if r == nil || id == "" {
		return false
	}
	_, ok := r.byID[id]
	return ok
}

// OwnerOf returns the owning role for a registered ID.
func (r *OwnRegistry) OwnerOf(id string) string {
	if r == nil {
		return ""
	}
	return r.byID[id].OwnerRole
}

func (r *OwnRegistry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.byID)
}

// FilterOwnSubstitutions drops substitutions whose new ID is
// not in the registry. Returns kept + refused count (named,
// never silently sent).
func FilterOwnSubstitutions(subs []Substitution, r *OwnRegistry) (kept []Substitution, refused int) {
	for _, s := range subs {
		if r.AllowID(s.Mutation.New) {
			kept = append(kept, s)
		} else {
			refused++
		}
	}
	return kept, refused
}

// --- canonical diff (volatile-aware) ---

// CanonDiff is the structural diff verdict input: leaked
// field paths + marker presence. Body equality is never
// the verdict; partial field leak counts.
type CanonDiff struct {
	MarkerLeak   bool
	LeakedFields []string
	Soft401      bool
	Volatile     []string
}

// LearnVolatile returns JSON key paths whose value changed
// between two baselines of the same response (timestamps,
// nonces, request-ids) - excluded from leak judgement.
func LearnVolatile(baseline1, baseline2 string) []string {
	a, b := flattenJSON(baseline1), flattenJSON(baseline2)
	var out []string
	for k, va := range a {
		if vb, ok := b[k]; ok && va != vb {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// DiffCanon compares a cross-account response against the
// requester's own response: fields present in cross but
// absent/different in own (volatile excluded), marker scan,
// soft-401 detection.
func DiffCanon(ownBody, crossBody, marker string, volatile []string) CanonDiff {
	d := CanonDiff{Volatile: volatile}
	lower := strings.ToLower(crossBody)
	if strings.Contains(lower, `type="password"`) || strings.Contains(lower, "sign in to continue") {
		d.Soft401 = true
	}
	if marker != "" && strings.Contains(crossBody, marker) {
		d.MarkerLeak = true
	}
	vol := map[string]bool{}
	for _, v := range volatile {
		vol[v] = true
	}
	own, cross := flattenJSON(ownBody), flattenJSON(crossBody)
	for k, vc := range cross {
		if vol[k] {
			continue
		}
		if vo, ok := own[k]; !ok || vo != vc {
			// Only sensitive-named or marker-bearing fields
			// count as leak fields; generic shape diff is
			// needs-review material, not a leak list.
			if sensitiveField(k) || (marker != "" && strings.Contains(vc, marker)) {
				d.LeakedFields = append(d.LeakedFields, k)
			}
		}
	}
	sort.Strings(d.LeakedFields)
	return d
}

func sensitiveField(path string) bool {
	l := strings.ToLower(path)
	for _, w := range []string{"email", "phone", "address", "amount", "balance", "token", "secret", "name", "owner", "user", "account", "invoice", "order"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func flattenJSON(body string) map[string]string {
	out := map[string]string{}
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return out
	}
	var walk func(prefix string, x any)
	walk = func(prefix string, x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, raw := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, raw)
			}
		case []any:
			for _, raw := range t {
				walk(prefix+"[]", raw)
			}
		default:
			b, _ := json.Marshal(t)
			out[prefix] = string(b)
		}
	}
	walk("", v)
	return out
}
