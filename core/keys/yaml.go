package keys

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Hand-rolled YAML for the fixed keys.yaml format (DESIGN §3.1).
// No YAML library is in go.mod; this parser handles exactly the
// shape emitKeysYAML writes, plus the tolerated variations below,
// and rejects anything else as malformed (strict like
// core/scope.go LoadScope — a bad credential file is a startup
// error, never a half-read).
//
// Accepted shape:
//
//	version: 1
//	keys:
//	  wpscan:
//	    value: "<PASTE_TOKEN_HERE>"
//	    added: "2026-11-27T00:00:00+05:30"
//	    last_validated: ""
//	    last_status: ok
//	    note: "free tier, 25/day"
//	    scopes: ["public_repo"]
//	    expires: "2027-11-27T00:00:00Z"
//	    previous_value: "<OLD_TOKEN_HERE>"
//	  censys_legacy:
//	    id: "<PASTE_ID_HERE>"
//	    secret: "<PASTE_SECRET_HERE>"
//
// Tolerated: unquoted scalars, single-quoted scalars, block lists
// under `scopes:` ("    scopes:\n      - public_repo"), unknown
// identity fields (kept in Entry.Extra and re-emitted), unknown
// identities (kept as entries), unknown top-level scalar keys
// (ignored). Values are never logged by this parser.

var knownEntryFields = map[string]bool{
	"value": true, "id": true, "secret": true, "added": true,
	"last_validated": true, "last_status": true, "note": true,
	"scopes": true, "expires": true, "previous_value": true,
	"previous_id": true, "previous_secret": true, "previous_added": true,
}

func parseKeysYAML(data []byte) (map[string]*Entry, error) {
	entries := map[string]*Entry{}
	var cur *Entry
	var curListField string // field collecting "- item" lines (scopes)
	lineNo := 0
	for _, raw := range strings.Split(string(data), "\n") {
		lineNo++
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if strings.HasPrefix(trim, "- ") {
			if cur == nil || curListField == "" {
				return nil, fmt.Errorf("keys.yaml line %d: list item %q outside a list field", lineNo, trim)
			}
			item := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trim, "- ")))
			if curListField == "scopes" {
				cur.Scopes = append(cur.Scopes, item)
			} else {
				cur.Extra[curListField] = cur.Extra[curListField] + "\n- " + item
			}
			continue
		}
		curListField = ""
		parts := strings.SplitN(trim, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("keys.yaml line %d: malformed line %q (want `key: value`)", lineNo, trim)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch {
		case indent == 0:
			cur = nil
			if key == "version" {
				if v, err := strconv.Atoi(unquoteYAML(val)); err != nil || v != 1 {
					return nil, fmt.Errorf("keys.yaml line %d: unsupported version %q (want 1)", lineNo, val)
				}
				continue
			}
			if key == "keys" && val == "" {
				continue
			}
			// Unknown top-level scalar keys are ignored (forward
			// compatibility), like LoadScope ignores unknown keys.
			continue
		case indent == 2:
			if val != "" {
				return nil, fmt.Errorf("keys.yaml line %d: identity %q must have no inline value", lineNo, key)
			}
			cur = &Entry{Extra: map[string]string{}}
			entries[key] = cur
		case indent == 4:
			if cur == nil {
				return nil, fmt.Errorf("keys.yaml line %d: field %q outside any identity", lineNo, key)
			}
			if val == "" {
				// A field with no inline value starts a block
				// list (only scopes is a list today; anything
				// else is collected verbatim into Extra).
				curListField = key
				continue
			}
			setEntryField(cur, key, unquoteYAML(val))
		default:
			return nil, fmt.Errorf("keys.yaml line %d: unexpected indent %d (want 0, 2 or 4 spaces)", lineNo, indent)
		}
	}
	for _, e := range entries {
		if e.Extra != nil && len(e.Extra) == 0 {
			e.Extra = nil
		}
	}
	return entries, nil
}

func setEntryField(e *Entry, key, val string) {
	switch key {
	case "value":
		e.Value = val
	case "id":
		e.ID = val
	case "secret":
		e.Secret = val
	case "added":
		e.Added = val
	case "last_validated":
		e.LastValidated = val
	case "last_status":
		e.LastStatus = Status(val)
	case "note":
		e.Note = val
	case "scopes":
		e.Scopes = parseInlineList(val)
	case "expires":
		e.Expires = val
	case "previous_value":
		e.PreviousValue = val
	case "previous_id":
		e.PreviousID = val
	case "previous_secret":
		e.PreviousSecret = val
	case "previous_added":
		e.PreviousAdded = val
	default:
		if e.Extra == nil {
			e.Extra = map[string]string{}
		}
		e.Extra[key] = val
	}
}

// parseInlineList parses `["a", "b"]` (also `[a, b]` and `[]`).
func parseInlineList(val string) []string {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		if val == "" {
			return nil
		}
		return []string{unquoteYAML(val)}
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(inner, ",") {
		if p := unquoteYAML(strings.TrimSpace(part)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// unquoteYAML strips one layer of double or single quotes. A
// double-quoted value is unquoted with strconv.Unquote (so \" and
// \\ escapes round-trip); anything else is returned as-is after
// stripping matching single quotes.
func unquoteYAML(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
		return v[1 : len(v)-1]
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'")
	}
	return v
}

func emitKeysYAML(entries map[string]*Entry) []byte {
	var b strings.Builder
	b.WriteString("# config/keys.yaml — SHIKARI credential store. NEVER commit, NEVER paste in chat.\n")
	b.WriteString("# Values are read at run start; a missing file means \"no stored keys\" (not an error).\n")
	b.WriteString("version: 1\nkeys:\n")
	ids := make([]string, 0, len(entries))
	for _, ident := range Registry {
		if _, ok := entries[ident.ID]; ok {
			ids = append(ids, ident.ID)
		}
	}
	var rest []string
	for id := range entries {
		if _, known := Lookup(id); !known {
			rest = append(rest, id)
		}
	}
	sort.Strings(rest)
	ids = append(ids, rest...)
	for _, id := range ids {
		e := entries[id]
		b.WriteString("  " + id + ":\n")
		writeField := func(key, val string) {
			if val == "" {
				return
			}
			fmt.Fprintf(&b, "    %s: %s\n", key, strconv.Quote(val))
		}
		writeField("value", e.Value)
		writeField("id", e.ID)
		writeField("secret", e.Secret)
		writeField("added", e.Added)
		writeField("last_validated", e.LastValidated)
		if e.LastStatus != "" {
			fmt.Fprintf(&b, "    last_status: %s\n", e.LastStatus)
		}
		writeField("note", e.Note)
		if len(e.Scopes) > 0 {
			quoted := make([]string, len(e.Scopes))
			for i, s := range e.Scopes {
				quoted[i] = strconv.Quote(s)
			}
			fmt.Fprintf(&b, "    scopes: [%s]\n", strings.Join(quoted, ", "))
		}
		writeField("expires", e.Expires)
		writeField("previous_value", e.PreviousValue)
		writeField("previous_id", e.PreviousID)
		writeField("previous_secret", e.PreviousSecret)
		writeField("previous_added", e.PreviousAdded)
		extraKeys := make([]string, 0, len(e.Extra))
		for k := range e.Extra {
			if !knownEntryFields[k] {
				extraKeys = append(extraKeys, k)
			}
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			writeField(k, e.Extra[k])
		}
	}
	return []byte(b.String())
}
