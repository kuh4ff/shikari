package twin

// NEXT129 deep GraphQL twin surface (design Surface 4,
// shikari-https-cms-twin-prep-2026-12-28). The old stub
// answered only GET {__typename} and "bad query" for
// everything else, so graphw00f/graphql-cop/clairvoyance
// had no real GraphQL behaviour to measure. This is a
// small hand-written engine with a seeded schema and
// field-level execution:
//
//   /graphql (deep): introspection (__schema/__type with
//     nested subselections), field suggestions ("Did you
//     mean"), Apollo-shaped validation errors (directive
//     argument/location messages graphw00f fingerprints),
//     alias + array batching, fragments, variables, and
//     mutation-over-GET. Mutations answer but change no
//     state (twin read-only rule, named in GraphQLImpossible).
//   /graphql-strict (negative control): POST only,
//     introspection disabled, no suggestions, no array
//     batching, alias cap. Same benign POST {__typename}
//     answers, so the differential is hardening, not 404.
//
// Seeded shape only: the error format mimics Apollo
// (graphql-js) so fingerprint tools measure a real shape;
// this is not Apollo and no report may claim it is.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// GraphQLImpossible names what the lab cannot honestly serve.
var GraphQLImpossible = []string{
	"real Apollo/graphql-js engine: seeded Apollo-shaped error format only, engine fingerprint is shape proof, not vendor proof",
	"mutation state change: twin is read-only, deleteDeal/updateProfile answer seeded values and persist nothing",
	"real user data behind viewer/user fields: seeded twin-a/twin-b accounts only, field-level authz proof is own-account lab shape",
	"subscription/websocket transport: not served, subscriptionType is null in introspection",
}

type gqlArg struct {
	Name string
	Type string
}

type gqlFieldDef struct {
	Name string
	Type string
	Args []gqlArg
}

var gqlSchema = map[string][]gqlFieldDef{
	"Query": {
		{Name: "viewer", Type: "User"},
		{Name: "user", Type: "User", Args: []gqlArg{{"id", "ID!"}}},
		{Name: "node", Type: "Node", Args: []gqlArg{{"id", "ID!"}}},
		{Name: "deal", Type: "Deal", Args: []gqlArg{{"id", "ID!"}}},
		{Name: "deals", Type: "[Deal]"},
		{Name: "search", Type: "[Deal]", Args: []gqlArg{{"q", "String"}}},
		{Name: "version", Type: "String"},
	},
	"Mutation": {
		{Name: "updateProfile", Type: "User", Args: []gqlArg{{"name", "String"}}},
		{Name: "createDeal", Type: "Deal", Args: []gqlArg{{"title", "String"}}},
		{Name: "deleteDeal", Type: "Boolean", Args: []gqlArg{{"id", "ID!"}}},
	},
	"User": {
		{Name: "id", Type: "ID"}, {Name: "name", Type: "String"},
		{Name: "email", Type: "String"}, {Name: "role", Type: "String"},
		{Name: "deals", Type: "[Deal]"},
	},
	"Deal": {
		{Name: "id", Type: "ID"}, {Name: "title", Type: "String"},
		{Name: "amount", Type: "Int"}, {Name: "owner", Type: "User"},
	},
	"Node": {{Name: "id", Type: "ID"}},
	"__Schema": {
		{Name: "description", Type: "String"}, {Name: "queryType", Type: "__Type"},
		{Name: "mutationType", Type: "__Type"}, {Name: "subscriptionType", Type: "__Type"},
		{Name: "types", Type: "[__Type]"}, {Name: "directives", Type: "[__Directive]"},
	},
	"__Type": {
		{Name: "kind", Type: "__TypeKind"}, {Name: "name", Type: "String"},
		{Name: "description", Type: "String"},
		{Name: "fields", Type: "[__Field]", Args: []gqlArg{{"includeDeprecated", "Boolean"}}},
		{Name: "interfaces", Type: "[__Type]"}, {Name: "possibleTypes", Type: "[__Type]"},
		{Name: "enumValues", Type: "[__EnumValue]", Args: []gqlArg{{"includeDeprecated", "Boolean"}}},
		{Name: "inputFields", Type: "[__InputValue]"}, {Name: "ofType", Type: "__Type"},
		{Name: "specifiedByURL", Type: "String"},
	},
	"__Field": {
		{Name: "name", Type: "String"}, {Name: "description", Type: "String"},
		{Name: "args", Type: "[__InputValue]"}, {Name: "type", Type: "__Type"},
		{Name: "isDeprecated", Type: "Boolean"}, {Name: "deprecationReason", Type: "String"},
	},
	"__InputValue": {
		{Name: "name", Type: "String"}, {Name: "description", Type: "String"},
		{Name: "type", Type: "__Type"}, {Name: "defaultValue", Type: "String"},
	},
	"__Directive": {
		{Name: "name", Type: "String"}, {Name: "description", Type: "String"},
		{Name: "locations", Type: "[String]"}, {Name: "args", Type: "[__InputValue]"},
		{Name: "isRepeatable", Type: "Boolean"},
	},
	"__EnumValue": {
		{Name: "name", Type: "String"}, {Name: "description", Type: "String"},
		{Name: "isDeprecated", Type: "Boolean"}, {Name: "deprecationReason", Type: "String"},
	},
}

var gqlScalars = map[string]bool{"String": true, "Int": true, "Boolean": true, "ID": true, "Float": true}

func gqlFieldOf(typeName, field string) (gqlFieldDef, bool) {
	for _, f := range gqlSchema[typeName] {
		if f.Name == field {
			return f, true
		}
	}
	return gqlFieldDef{}, false
}

// gqlSuggestion mirrors graphql-js suggestedList:
// Jaro-Winkler similarity above threshold, best only.
// Edit-distance<=2 har chhote random word ko suggestion
// de raha tha -- clairvoyance wordlist ke har probe par
// jhootha field mint ho raha tha (21MB junk schema,
// lab proof 29 Dec).
func gqlSuggestion(typeName, field string) string {
	best, bestSim := "", 0.7
	for _, f := range gqlSchema[typeName] {
		sim := gqlJaroWinkler(strings.ToLower(field), strings.ToLower(f.Name))
		if sim > bestSim {
			best, bestSim = f.Name, sim
		}
	}
	return best
}

func gqlJaroWinkler(a, b string) float64 {
	if a == b {
		return 1
	}
	la, lb := len(a), len(b)
	if la == 0 || lb == 0 {
		return 0
	}
	matchDist := max(la, lb)/2 - 1
	if matchDist < 0 {
		matchDist = 0
	}
	aMatch := make([]bool, la)
	bMatch := make([]bool, lb)
	matches := 0
	for i := 0; i < la; i++ {
		lo := max(0, i-matchDist)
		hi := min(i+matchDist+1, lb)
		for j := lo; j < hi; j++ {
			if !bMatch[j] && a[i] == b[j] {
				aMatch[i], bMatch[j] = true, true
				matches++
				break
			}
		}
	}
	if matches == 0 {
		return 0
	}
	transpositions, k := 0, 0
	for i := 0; i < la; i++ {
		if !aMatch[i] {
			continue
		}
		for !bMatch[k] {
			k++
		}
		if a[i] != b[k] {
			transpositions++
		}
		k++
	}
	m := float64(matches)
	jaro := (m/float64(la) + m/float64(lb) + (m-float64(transpositions)/2)/m) / 3
	prefix := 0
	for prefix < min(4, min(la, lb)) && a[prefix] == b[prefix] {
		prefix++
	}
	return jaro + float64(prefix)*0.1*(1-jaro)
}

// gqlValidateSelection recursive schema validation hai,
// execution value se alag: viewer null ho tab bhi nested
// unknown field parent type ke saath error deta hai
// (clairvoyance typename probe), missing arg + leaf
// dono collect hote hain (graphql-js validation).
func gqlValidateSelection(parentType string, sel []gqlField, frags map[string]gqlField, strict bool, depth int) []string {
	if depth > 32 {
		return []string{"Query depth limit exceeded."}
	}
	var errs []string
	for _, f := range sel {
		if f.Spread != "" {
			if frag, ok := frags[f.Spread]; ok {
				cond := frag.TypeCond
				if cond == "" || cond == "Node" {
					cond = parentType
				}
				errs = append(errs, gqlValidateSelection(cond, frag.Selection, frags, strict, depth+1)...)
			}
			continue
		}
		if f.TypeCond != "" {
			cond := f.TypeCond
			if cond == "Node" {
				cond = parentType
			}
			errs = append(errs, gqlValidateSelection(cond, f.Selection, frags, strict, depth+1)...)
			continue
		}
		if strict && (f.Name == "__schema" || f.Name == "__type") {
			errs = append(errs, "GraphQL introspection is disabled.")
			continue
		}
		def, known := gqlFieldOf(parentType, f.Name)
		if f.Name == "__typename" {
			known, def = true, gqlFieldDef{Name: "__typename", Type: "String"}
		}
		if f.Name == "__schema" && parentType == "Query" {
			known, def = true, gqlFieldDef{Name: "__schema", Type: "__Schema"}
		}
		if f.Name == "__type" && parentType == "Query" {
			known, def = true, gqlFieldDef{Name: "__type", Type: "__Type", Args: []gqlArg{{"name", "String!"}}}
		}
		if !known {
			msg := fmt.Sprintf("Cannot query field %q on type %q.", f.Name, parentType)
			if !strict {
				if sug := gqlSuggestion(parentType, f.Name); sug != "" {
					msg += fmt.Sprintf(" Did you mean %q?", sug)
				}
			}
			errs = append(errs, msg)
			continue
		}
		for argName := range f.Args {
			found := false
			for _, a := range def.Args {
				if a.Name == argName {
					found = true
				}
			}
			if !found {
				msg := fmt.Sprintf("Unknown argument %q on field %q of type %q.", argName, f.Name, parentType)
				if !strict && len(def.Args) > 0 {
					best, bestSim := "", 0.7
					for _, a := range def.Args {
						if sim := gqlJaroWinkler(strings.ToLower(argName), strings.ToLower(a.Name)); sim > bestSim {
							best, bestSim = a.Name, sim
						}
					}
					if best != "" {
						msg += fmt.Sprintf(" Did you mean %q?", best)
					}
				}
				errs = append(errs, msg)
			}
		}
		for _, a := range def.Args {
			if strings.HasSuffix(a.Type, "!") {
				if _, ok := f.Args[a.Name]; !ok {
					errs = append(errs, fmt.Sprintf("Field %q argument %q of type %q is required, but it was not provided.", f.Name, a.Name, a.Type))
				}
			}
		}
		named := gqlNamedType(def.Type)
		if gqlScalars[named] || named == "__TypeKind" {
			if len(f.Selection) > 0 {
				errs = append(errs, fmt.Sprintf("Field %q must not have a selection since type %q has no subfields.", f.Name, def.Type))
			}
			continue
		}
		if len(f.Selection) == 0 {
			errs = append(errs, fmt.Sprintf("Field %q of type %q must have a selection of subfields. Did you mean %q?", f.Name, def.Type, f.Name+" { ... }"))
			continue
		}
		errs = append(errs, gqlValidateSelection(named, f.Selection, frags, strict, depth+1)...)
	}
	return errs
}

func gqlEditDistance(a, b string) int {
	da := make([][]int, len(a)+1)
	for i := range da {
		da[i] = make([]int, len(b)+1)
		da[i][0] = i
	}
	for j := range da[0] {
		da[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			da[i][j] = min3(da[i-1][j]+1, da[i][j-1]+1, da[i-1][j-1]+cost)
		}
	}
	return da[len(a)][len(b)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// ---- seeded data (twin accounts only) ----

func gqlUser(id string) map[string]any {
	switch id {
	case "1":
		return map[string]any{"__type": "User", "id": "1", "name": "Twin A", "email": "twin-a@twin.lab", "role": "user"}
	case "2":
		return map[string]any{"__type": "User", "id": "2", "name": "Twin B", "email": "twin-b@twin.lab", "role": "user"}
	}
	return nil
}

func gqlDeal(id string) map[string]any {
	switch id {
	case "123":
		return map[string]any{"__type": "Deal", "id": "123", "title": "Seeded deal 123", "amount": 5000, "ownerID": "1"}
	case "124":
		return map[string]any{"__type": "Deal", "id": "124", "title": "Seeded deal 124", "amount": 7000, "ownerID": "1"}
	case "456":
		return map[string]any{"__type": "Deal", "id": "456", "title": "Seeded deal 456", "amount": 9000, "ownerID": "2"}
	}
	return nil
}

// ---- parser ----

type gqlToken struct {
	kind string // name, string, number, punct, spread
	val  string
}

func gqlTokenize(src string) ([]gqlToken, error) {
	var out []gqlToken
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "..."):
			out = append(out, gqlToken{"spread", "..."})
			i += 3
		case strings.ContainsRune("{}()[]:$@!=|&", rune(c)):
			out = append(out, gqlToken{"punct", string(c)})
			i++
		case c == '"':
			if strings.HasPrefix(src[i:], `"""`) {
				end := strings.Index(src[i+3:], `"""`)
				if end < 0 {
					return nil, fmt.Errorf("Syntax Error: Unterminated string.")
				}
				out = append(out, gqlToken{"string", src[i+3 : i+3+end]})
				i += 3 + end + 3
			} else {
				j := i + 1
				var sb strings.Builder
				for j < len(src) && src[j] != '"' {
					if src[j] == '\\' && j+1 < len(src) {
						j++
						switch src[j] {
						case 'n':
							sb.WriteByte('\n')
						case 't':
							sb.WriteByte('\t')
						case 'r':
							sb.WriteByte('\r')
						default:
							sb.WriteByte(src[j])
						}
					} else {
						sb.WriteByte(src[j])
					}
					j++
				}
				if j >= len(src) {
					return nil, fmt.Errorf("Syntax Error: Unterminated string.")
				}
				out = append(out, gqlToken{"string", sb.String()})
				i = j + 1
			}
		case c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			out = append(out, gqlToken{"name", src[i:j]})
			i = j
		case c == '-' || (c >= '0' && c <= '9'):
			j := i
			for j < len(src) && strings.ContainsRune("0123456789.eE+-", rune(src[j])) {
				j++
			}
			out = append(out, gqlToken{"number", src[i:j]})
			i = j
		default:
			return nil, fmt.Errorf("Syntax Error: Unexpected character %q.", string(c))
		}
	}
	return out, nil
}

type gqlDirective struct {
	Name string
	Args map[string]any
}

type gqlField struct {
	Alias      string
	Name       string
	Args       map[string]any
	Directives []gqlDirective
	Selection  []gqlField
	Spread     string // fragment name, or "" ; inline uses TypeCond
	TypeCond   string
}

type gqlOperation struct {
	Kind       string // query, mutation, subscription
	Name       string
	Directives []gqlDirective
	Selection  []gqlField
	VarDefs    map[string]any // defaults
}

type gqlParser struct {
	toks []gqlToken
	pos  int
}

func (p *gqlParser) peek() (gqlToken, bool) {
	if p.pos < len(p.toks) {
		return p.toks[p.pos], true
	}
	return gqlToken{}, false
}

func (p *gqlParser) next() (gqlToken, bool) {
	t, ok := p.peek()
	if ok {
		p.pos++
	}
	return t, ok
}

func (p *gqlParser) expectPunct(v string) error {
	t, ok := p.next()
	if !ok || t.kind != "punct" || t.val != v {
		return fmt.Errorf("Syntax Error: Expected %q, found %q.", v, t.val)
	}
	return nil
}

func (p *gqlParser) parseValue() (any, error) {
	t, ok := p.next()
	if !ok {
		return nil, fmt.Errorf("Syntax Error: Unexpected end of document.")
	}
	switch t.kind {
	case "string":
		return t.val, nil
	case "number":
		if n, err := strconv.Atoi(t.val); err == nil {
			return n, nil
		}
		f, _ := strconv.ParseFloat(t.val, 64)
		return f, nil
	case "name":
		switch t.val {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		}
		return t.val, nil // enum
	case "punct":
		switch t.val {
		case "$":
			name, ok := p.next()
			if !ok || name.kind != "name" {
				return nil, fmt.Errorf("Syntax Error: Expected variable name.")
			}
			return gqlVarRef{name.val}, nil
		case "[":
			var list []any
			for {
				if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "]" {
					p.next()
					return list, nil
				}
				v, err := p.parseValue()
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
		case "{":
			obj := map[string]any{}
			for {
				if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "}" {
					p.next()
					return obj, nil
				}
				key, ok := p.next()
				if !ok || key.kind != "name" {
					return nil, fmt.Errorf("Syntax Error: Expected object key.")
				}
				if err := p.expectPunct(":"); err != nil {
					return nil, err
				}
				v, err := p.parseValue()
				if err != nil {
					return nil, err
				}
				obj[key.val] = v
			}
		}
	}
	return nil, fmt.Errorf("Syntax Error: Unexpected %q.", t.val)
}

type gqlVarRef struct{ Name string }

func (p *gqlParser) parseArgs() (map[string]any, error) {
	args := map[string]any{}
	if err := p.expectPunct("("); err != nil {
		return nil, err
	}
	for {
		if t, ok := p.peek(); ok && t.kind == "punct" && t.val == ")" {
			p.next()
			return args, nil
		}
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, fmt.Errorf("Syntax Error: Expected argument name.")
		}
		if err := p.expectPunct(":"); err != nil {
			return nil, err
		}
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		args[name.val] = v
	}
}

func (p *gqlParser) parseDirectives() ([]gqlDirective, error) {
	var out []gqlDirective
	for {
		t, ok := p.peek()
		if !ok || t.kind != "punct" || t.val != "@" {
			return out, nil
		}
		p.next()
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, fmt.Errorf("Syntax Error: Expected directive name.")
		}
		d := gqlDirective{Name: name.val, Args: map[string]any{}}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.val == "(" {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			d.Args = args
		}
		out = append(out, d)
	}
}

func (p *gqlParser) parseSelectionSet() ([]gqlField, error) {
	if err := p.expectPunct("{"); err != nil {
		return nil, err
	}
	var out []gqlField
	for {
		t, ok := p.peek()
		if !ok {
			return nil, fmt.Errorf("Syntax Error: Unexpected end of document.")
		}
		if t.kind == "punct" && t.val == "}" {
			p.next()
			if len(out) == 0 {
				return nil, fmt.Errorf("Syntax Error: Expected Name, found \"}\".")
			}
			return out, nil
		}
		f, err := p.parseField()
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
}

func (p *gqlParser) parseField() (gqlField, error) {
	t, ok := p.next()
	if !ok {
		return gqlField{}, fmt.Errorf("Syntax Error: Unexpected end of document.")
	}
	if t.kind == "spread" {
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return gqlField{}, fmt.Errorf("Syntax Error: Expected fragment name.")
		}
		if name.val == "on" {
			typeName, ok := p.next()
			if !ok || typeName.kind != "name" {
				return gqlField{}, fmt.Errorf("Syntax Error: Expected type condition.")
			}
			dirs, err := p.parseDirectives()
			if err != nil {
				return gqlField{}, err
			}
			sel, err := p.parseSelectionSet()
			if err != nil {
				return gqlField{}, err
			}
			return gqlField{TypeCond: typeName.val, Directives: dirs, Selection: sel}, nil
		}
		dirs, err := p.parseDirectives()
		if err != nil {
			return gqlField{}, err
		}
		return gqlField{Spread: name.val, Directives: dirs}, nil
	}
	if t.kind != "name" {
		return gqlField{}, fmt.Errorf("Syntax Error: Unexpected %q.", t.val)
	}
	f := gqlField{Name: t.val, Args: map[string]any{}}
	if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == ":" {
		p.next()
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return gqlField{}, fmt.Errorf("Syntax Error: Expected field name after alias.")
		}
		f.Alias = f.Name
		f.Name = name.val
	}
	if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "(" {
		args, err := p.parseArgs()
		if err != nil {
			return gqlField{}, err
		}
		f.Args = args
	}
	dirs, err := p.parseDirectives()
	if err != nil {
		return gqlField{}, err
	}
	f.Directives = dirs
	if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "{" {
		sel, err := p.parseSelectionSet()
		if err != nil {
			return gqlField{}, err
		}
		f.Selection = sel
	}
	return f, nil
}

// parseDocument returns operations + fragments. Directive
// validation errors are Apollo-shaped (graphw00f surface).
func gqlParseDocument(src string) ([]gqlOperation, map[string]gqlField, error) {
	toks, err := gqlTokenize(src)
	if err != nil {
		return nil, nil, err
	}
	if len(toks) == 0 {
		return nil, nil, fmt.Errorf("Syntax Error: Unexpected end of document.")
	}
	p := &gqlParser{toks: toks}
	var ops []gqlOperation
	frags := map[string]gqlField{}
	for p.pos < len(p.toks) {
		t, _ := p.peek()
		if t.kind == "punct" && t.val == "{" {
			sel, err := p.parseSelectionSet()
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, gqlOperation{Kind: "query", Selection: sel, VarDefs: map[string]any{}})
			continue
		}
		if t.kind != "name" {
			return nil, nil, fmt.Errorf("Syntax Error: Unexpected %q.", t.val)
		}
		switch t.val {
		case "query", "mutation", "subscription":
			p.next()
			op := gqlOperation{Kind: t.val, VarDefs: map[string]any{}}
			if nt, ok := p.peek(); ok && nt.kind == "name" {
				op.Name = nt.val
				p.next()
			}
			if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "(" {
				p.next()
				for {
					if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == ")" {
						p.next()
						break
					}
					if err := p.expectPunct("$"); err != nil {
						return nil, nil, err
					}
					varName, ok := p.next()
					if !ok || varName.kind != "name" {
						return nil, nil, fmt.Errorf("Syntax Error: Expected variable name.")
					}
					if err := p.expectPunct(":"); err != nil {
						return nil, nil, err
					}
					if err := p.skipType(); err != nil {
						return nil, nil, err
					}
					if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "=" {
						p.next()
						v, err := p.parseValue()
						if err != nil {
							return nil, nil, err
						}
						op.VarDefs[varName.val] = v
					}
					if _, err := p.parseDirectives(); err != nil {
						return nil, nil, err
					}
				}
			}
			dirs, err := p.parseDirectives()
			if err != nil {
				return nil, nil, err
			}
			op.Directives = dirs
			if err := gqlValidateDirectives(dirs, strings.ToUpper(op.Kind)); err != nil {
				return nil, nil, err
			}
			sel, err := p.parseSelectionSet()
			if err != nil {
				return nil, nil, err
			}
			op.Selection = sel
			ops = append(ops, op)
		case "fragment":
			p.next()
			name, ok := p.next()
			if !ok || name.kind != "name" {
				return nil, nil, fmt.Errorf("Syntax Error: Expected fragment name.")
			}
			on, ok := p.next()
			if !ok || on.val != "on" {
				return nil, nil, fmt.Errorf("Syntax Error: Expected \"on\".")
			}
			typeName, ok := p.next()
			if !ok || typeName.kind != "name" {
				return nil, nil, fmt.Errorf("Syntax Error: Expected type condition.")
			}
			if _, err := p.parseDirectives(); err != nil {
				return nil, nil, err
			}
			sel, err := p.parseSelectionSet()
			if err != nil {
				return nil, nil, err
			}
			frags[name.val] = gqlField{TypeCond: typeName.val, Selection: sel}
		default:
			return nil, nil, fmt.Errorf("Syntax Error: Unexpected Name %q.", t.val)
		}
	}
	return ops, frags, nil
}

func (p *gqlParser) skipType() error {
	t, ok := p.next()
	if !ok {
		return fmt.Errorf("Syntax Error: Expected type.")
	}
	if t.kind == "punct" && t.val == "[" {
		if err := p.skipType(); err != nil {
			return err
		}
		if err := p.expectPunct("]"); err != nil {
			return err
		}
	} else if t.kind != "name" {
		return fmt.Errorf("Syntax Error: Expected type.")
	}
	if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.val == "!" {
		p.next()
	}
	return nil
}

// gqlValidateDirectives mirrors graphql-js messages for the
// directives graphw00f probes, plus unknown directives.
func gqlValidateDirectives(dirs []gqlDirective, location string) error {
	for _, d := range dirs {
		switch d.Name {
		case "skip", "include":
			if _, ok := d.Args["if"]; !ok {
				return fmt.Errorf("Directive \"@%s\" argument \"if\" of type \"Boolean!\" is required, but it was not provided.", d.Name)
			}
		case "deprecated":
			if location == "QUERY" || location == "MUTATION" || location == "SUBSCRIPTION" {
				return fmt.Errorf("Directive \"@deprecated\" may not be used on %s.", location)
			}
		case "specifiedBy":
			// schema directive, accepted silently in lab shape
		default:
			return fmt.Errorf("Unknown directive \"@%s\".", d.Name)
		}
	}
	return nil
}

// ---- execution ----

type gqlExec struct {
	strict bool
	role   string
	vars   map[string]any
	frags  map[string]gqlField
	errors []map[string]any
	fields int
}

func (e *gqlExec) err(code, msg string, path []any) {
	er := map[string]any{
		"message":    msg,
		"extensions": map[string]any{"code": code, "seeded": true},
	}
	if len(path) > 0 {
		er["path"] = path
	}
	e.errors = append(e.errors, er)
}

func (e *gqlExec) resolveValue(v any) any {
	switch x := v.(type) {
	case gqlVarRef:
		return e.vars[x.Name]
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = e.resolveValue(item)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, item := range x {
			out[k] = e.resolveValue(item)
		}
		return out
	}
	return v
}

func gqlArgString(args map[string]any, name string) string {
	switch v := args[name].(type) {
	case string:
		return v
	case float64:
		return strconv.Itoa(int(v))
	case int:
		return strconv.Itoa(v)
	}
	return ""
}

// gqlTypeRef builds an introspection __Type object for a
// type expression like "ID!", "[Deal]", "String".
func gqlTypeRef(expr string) map[string]any {
	expr = strings.TrimSpace(expr)
	if strings.HasSuffix(expr, "!") {
		return map[string]any{"__type": "__Type", "kind": "NON_NULL", "name": nil,
			"ofType": gqlTypeRef(strings.TrimSuffix(expr, "!"))}
	}
	if strings.HasPrefix(expr, "[") && strings.HasSuffix(expr, "]") {
		return map[string]any{"__type": "__Type", "kind": "LIST", "name": nil,
			"ofType": gqlTypeRef(expr[1 : len(expr)-1])}
	}
	kind := "OBJECT"
	if gqlScalars[expr] {
		kind = "SCALAR"
	}
	if expr == "__TypeKind" {
		kind = "ENUM"
	}
	if expr == "Node" {
		kind = "INTERFACE"
	}
	return map[string]any{"__type": "__Type", "kind": kind, "name": expr, "ofType": nil,
		"namedType": expr}
}

func gqlNamedType(expr string) string {
	expr = strings.TrimSpace(expr)
	expr = strings.TrimSuffix(expr, "!")
	expr = strings.TrimPrefix(expr, "[")
	expr = strings.TrimSuffix(expr, "]")
	expr = strings.TrimSuffix(expr, "!")
	return expr
}

func gqlAllTypeNames() []string {
	names := []string{"Query", "Mutation", "User", "Deal", "Node",
		"String", "Int", "Boolean", "ID", "Float",
		"__Schema", "__Type", "__Field", "__InputValue", "__Directive", "__EnumValue", "__TypeKind"}
	sort.Strings(names)
	return names
}

// resolveField returns the raw value for one field on a
// parent object (map with __type). Subselection execution
// happens in execSelection.
func (e *gqlExec) resolveField(parent map[string]any, f gqlField, args map[string]any) any {
	parentType, _ := parent["__type"].(string)
	switch f.Name {
	case "__typename":
		return parentType
	case "__schema":
		return map[string]any{"__type": "__Schema"}
	case "__type":
		name := gqlArgString(args, "name")
		if _, ok := gqlSchema[name]; ok || gqlScalars[name] || name == "__TypeKind" {
			return gqlTypeRef(name)
		}
		return nil
	}
	switch parentType {
	case "Query":
		switch f.Name {
		case "viewer":
			switch e.role {
			case "twin-a":
				return gqlUser("1")
			case "twin-b":
				return gqlUser("2")
			}
			return nil
		case "user":
			return gqlUser(gqlArgString(args, "id"))
		case "node":
			id := gqlArgString(args, "id")
			if kind, rest, ok := strings.Cut(id, ":"); ok {
				switch kind {
				case "Deal":
					return gqlDeal(rest)
				case "User":
					return gqlUser(rest)
				}
			}
			return nil
		case "deal":
			return gqlDeal(gqlArgString(args, "id"))
		case "deals":
			return []any{gqlDeal("123"), gqlDeal("124"), gqlDeal("456")}
		case "search":
			q := strings.ToLower(gqlArgString(args, "q"))
			var out []any
			for _, id := range []string{"123", "124", "456"} {
				d := gqlDeal(id)
				if q == "" || strings.Contains(strings.ToLower(d["title"].(string)), q) {
					out = append(out, d)
				}
			}
			return out
		case "version":
			return "twin-graphql-1.0.0-seeded"
		}
	case "Mutation":
		switch f.Name {
		case "updateProfile":
			u := gqlUser("1")
			if e.role == "twin-b" {
				u = gqlUser("2")
			}
			if name := gqlArgString(args, "name"); name != "" {
				u["name"] = name
			}
			return u // seeded answer, no state persisted
		case "createDeal":
			title := gqlArgString(args, "title")
			if title == "" {
				title = "Seeded created deal"
			}
			return map[string]any{"__type": "Deal", "id": "999", "title": title, "amount": 0, "ownerID": "1"}
		case "deleteDeal":
			return true // seeded answer, nothing deleted
		}
	case "User":
		if f.Name == "deals" {
			var out []any
			for _, id := range []string{"123", "124", "456"} {
				if gqlDeal(id)["ownerID"] == parent["id"] {
					out = append(out, gqlDeal(id))
				}
			}
			return out
		}
		return parent[f.Name]
	case "Deal":
		if f.Name == "owner" {
			ownerID, _ := parent["ownerID"].(string)
			return gqlUser(ownerID)
		}
		return parent[f.Name]
	case "Node":
		return parent[f.Name]
	case "__Schema":
		switch f.Name {
		case "queryType":
			return gqlTypeRef("Query")
		case "mutationType":
			return gqlTypeRef("Mutation")
		case "subscriptionType":
			return nil
		case "types":
			var out []any
			for _, name := range gqlAllTypeNames() {
				out = append(out, gqlTypeRef(name))
			}
			return out
		case "directives":
			return []any{
				map[string]any{"__type": "__Directive", "name": "skip", "locations": []any{"FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}, "isRepeatable": false},
				map[string]any{"__type": "__Directive", "name": "include", "locations": []any{"FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}, "isRepeatable": false},
				map[string]any{"__type": "__Directive", "name": "deprecated", "locations": []any{"FIELD_DEFINITION", "ENUM_VALUE"}, "isRepeatable": false},
			}
		case "description":
			return "SHIKARI twin seeded GraphQL schema"
		}
	case "__Type":
		named, _ := parent["namedType"].(string)
		switch f.Name {
		case "kind", "name", "ofType":
			return parent[f.Name]
		case "description":
			return nil
		case "fields":
			defs, ok := gqlSchema[named]
			if !ok {
				return nil
			}
			var out []any
			for _, d := range defs {
				out = append(out, map[string]any{"__type": "__Field", "name": d.Name,
					"fieldDef": d, "isDeprecated": false, "deprecationReason": nil, "description": nil})
			}
			return out
		case "interfaces":
			if named == "User" || named == "Deal" {
				return []any{gqlTypeRef("Node")}
			}
			return []any{}
		case "possibleTypes":
			if named == "Node" {
				return []any{gqlTypeRef("User"), gqlTypeRef("Deal")}
			}
			return nil
		case "enumValues":
			if named == "__TypeKind" {
				var out []any
				for _, v := range []string{"SCALAR", "OBJECT", "INTERFACE", "UNION", "ENUM", "INPUT_OBJECT", "LIST", "NON_NULL"} {
					out = append(out, map[string]any{"__type": "__EnumValue", "name": v, "isDeprecated": false})
				}
				return out
			}
			return nil
		case "inputFields", "specifiedByURL":
			return nil
		}
	case "__Field":
		def, _ := parent["fieldDef"].(gqlFieldDef)
		switch f.Name {
		case "name":
			return def.Name
		case "type":
			return gqlTypeRef(def.Type)
		case "args":
			var out []any
			for _, a := range def.Args {
				out = append(out, map[string]any{"__type": "__InputValue", "name": a.Name,
					"argDef": a, "defaultValue": nil, "description": nil})
			}
			return out
		default:
			return parent[f.Name]
		}
	case "__InputValue":
		arg, _ := parent["argDef"].(gqlArg)
		switch f.Name {
		case "name":
			return arg.Name
		case "type":
			return gqlTypeRef(arg.Type)
		default:
			return parent[f.Name]
		}
	case "__Directive":
		if f.Name == "args" {
			name, _ := parent["name"].(string)
			if name == "skip" || name == "include" {
				return []any{map[string]any{"__type": "__InputValue", "name": "if",
					"argDef": gqlArg{"if", "Boolean!"}, "defaultValue": nil}}
			}
			return []any{}
		}
		if f.Name == "description" {
			return nil
		}
		return parent[f.Name]
	case "__EnumValue":
		if f.Name == "description" || f.Name == "deprecationReason" {
			return nil
		}
		return parent[f.Name]
	}
	return nil
}

func (e *gqlExec) execSelection(parent map[string]any, sel []gqlField, path []any, depth int) map[string]any {
	out := map[string]any{}
	parentType, _ := parent["__type"].(string)
	if depth > 32 {
		e.err("GRAPHQL_VALIDATION_FAILED", "Query depth limit exceeded.", path)
		return out
	}
	for _, f := range sel {
		if f.Spread != "" || f.TypeCond != "" {
			frag := f
			if f.Spread != "" {
				var ok bool
				frag, ok = e.frags[f.Spread]
				if !ok {
					e.err("GRAPHQL_VALIDATION_FAILED", fmt.Sprintf("Unknown fragment %q.", f.Spread), path)
					continue
				}
			}
			if frag.TypeCond != "" && frag.TypeCond != parentType && frag.TypeCond != "Node" {
				continue
			}
			if err := gqlValidateDirectives(f.Directives, "FRAGMENT_SPREAD"); err != nil {
				e.err("GRAPHQL_VALIDATION_FAILED", err.Error(), path)
				continue
			}
			for k, v := range e.execSelection(parent, frag.Selection, path, depth+1) {
				out[k] = v
			}
			continue
		}
		e.fields++
		if e.fields > 2000 {
			e.err("GRAPHQL_VALIDATION_FAILED", "Query field limit exceeded.", path)
			return out
		}
		key := f.Name
		if f.Alias != "" {
			key = f.Alias
		}
		if err := gqlValidateDirectives(f.Directives, "FIELD"); err != nil {
			e.err("GRAPHQL_VALIDATION_FAILED", err.Error(), append(path, key))
			continue
		}
		if gqlSkipField(f, e) {
			continue
		}
		// Introspection gate (strict negative control).
		if e.strict && (f.Name == "__schema" || f.Name == "__type") {
			e.err("GRAPHQL_VALIDATION_FAILED", "GraphQL introspection is disabled.", append(path, key))
			out[key] = nil
			continue
		}
		def, known := gqlFieldOf(parentType, f.Name)
		if f.Name == "__typename" {
			known = true
			def = gqlFieldDef{Name: "__typename", Type: "String"}
		}
		if f.Name == "__schema" && parentType == "Query" {
			known = true
			def = gqlFieldDef{Name: "__schema", Type: "__Schema"}
		}
		if f.Name == "__type" && parentType == "Query" {
			known = true
			def = gqlFieldDef{Name: "__type", Type: "__Type", Args: []gqlArg{{"name", "String!"}}}
		}
		if !known {
			msg := fmt.Sprintf("Cannot query field %q on type %q.", f.Name, parentType)
			if !e.strict {
				if s := gqlSuggestion(parentType, f.Name); s != "" {
					msg += fmt.Sprintf(" Did you mean %q?", s)
				}
			}
			e.err("GRAPHQL_VALIDATION_FAILED", msg, append(path, key))
			continue
		}
		args := map[string]any{}
		for k, v := range f.Args {
			args[k] = e.resolveValue(v)
		}
		missing := ""
		for _, a := range def.Args {
			if strings.HasSuffix(a.Type, "!") {
				if _, ok := args[a.Name]; !ok {
					missing = fmt.Sprintf("Field %q argument %q of type %q is required, but it was not provided.", f.Name, a.Name, a.Type)
				}
			}
		}
		// Schema validation (graphql-js ScalarLeafs):
		// object field bina subselection / scalar field
		// subselection ke saath -- value nil ho tab bhi,
		// missing-arg error ke saath collect hota hai.
		// Clairvoyance typeref probe isi shape par hai.
		named := gqlNamedType(def.Type)
		leafErr := ""
		if gqlScalars[named] || named == "__TypeKind" {
			if len(f.Selection) > 0 {
				leafErr = fmt.Sprintf("Field %q must not have a selection since type %q has no subfields.", f.Name, def.Type)
			}
		} else if len(f.Selection) == 0 {
			leafErr = fmt.Sprintf("Field %q of type %q must have a selection of subfields. Did you mean %q?", f.Name, def.Type, f.Name+" { ... }")
		}
		if missing != "" || leafErr != "" {
			if missing != "" {
				e.err("GRAPHQL_VALIDATION_FAILED", missing, append(path, key))
			}
			if leafErr != "" {
				e.err("GRAPHQL_VALIDATION_FAILED", leafErr, append(path, key))
			}
			out[key] = nil
			continue
		}
		raw := e.resolveField(parent, f, args)
		out[key] = e.completeValue(raw, def.Type, f, append(path, key), depth)
	}
	return out
}

func gqlSkipField(f gqlField, e *gqlExec) bool {
	for _, d := range f.Directives {
		ifVal, _ := e.resolveValue(d.Args["if"]).(bool)
		if d.Name == "skip" && ifVal {
			return true
		}
		if d.Name == "include" && !ifVal {
			return true
		}
	}
	return false
}

func (e *gqlExec) completeValue(raw any, typeExpr string, f gqlField, path []any, depth int) any {
	if raw == nil {
		return nil
	}
	named := gqlNamedType(typeExpr)
	if list, ok := raw.([]any); ok {
		out := make([]any, len(list))
		for i, item := range list {
			out[i] = e.completeValue(item, named, f, append(path, i), depth)
		}
		return out
	}
	if obj, ok := raw.(map[string]any); ok {
		if len(f.Selection) == 0 {
			e.err("GRAPHQL_VALIDATION_FAILED",
				fmt.Sprintf("Field %q of type %q must have a selection of subfields.", f.Name, typeExpr), path)
			return nil
		}
		return e.execSelection(obj, f.Selection, path, depth+1)
	}
	return raw
}

func gqlCountAliases(sel []gqlField, frags map[string]gqlField) int {
	n := 0
	for _, f := range sel {
		if f.Alias != "" {
			n++
		}
		n += gqlCountAliases(f.Selection, frags)
		if f.Spread != "" {
			if frag, ok := frags[f.Spread]; ok {
				n += gqlCountAliases(frag.Selection, frags)
			}
		}
	}
	return n
}

// gqlExecute runs one operation document and returns the
// response object (data/errors/extensions seeded label).
func (s *Server) gqlExecute(query string, vars map[string]any, opName string, strict bool, r *http.Request) map[string]any {
	ops, frags, err := gqlParseDocument(query)
	if err != nil {
		return map[string]any{"errors": []any{map[string]any{
			"message":    err.Error(),
			"extensions": map[string]any{"code": "GRAPHQL_PARSE_FAILED", "seeded": true}}}}
	}
	var op *gqlOperation
	for i := range ops {
		if opName == "" || ops[i].Name == opName {
			op = &ops[i]
			break
		}
	}
	if op == nil {
		return map[string]any{"errors": []any{map[string]any{
			"message":    fmt.Sprintf("Unknown operation named %q.", opName),
			"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED", "seeded": true}}}}
	}
	if strict && gqlCountAliases(op.Selection, frags) > 10 {
		return map[string]any{"errors": []any{map[string]any{
			"message":    "Too many aliases in query.",
			"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED", "seeded": true}}}}
	}
	merged := map[string]any{}
	for k, v := range op.VarDefs {
		merged[k] = v
	}
	for k, v := range vars {
		merged[k] = v
	}
	rootType := "Query"
	if op.Kind == "mutation" {
		rootType = "Mutation"
	}
	if op.Kind == "subscription" {
		return map[string]any{"errors": []any{map[string]any{
			"message":    "Subscriptions are not supported.",
			"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED", "seeded": true}}}}
	}
	if verrs := gqlValidateSelection(rootType, op.Selection, frags, strict, 0); len(verrs) > 0 {
		errs := make([]any, len(verrs))
		for i, msg := range verrs {
			errs[i] = map[string]any{
				"message":    msg,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED", "seeded": true}}
		}
		return map[string]any{"data": nil, "errors": errs,
			"extensions": map[string]any{"seeded": true}}
	}
	e := &gqlExec{strict: strict, role: role(r), vars: merged, frags: frags}
	data := e.execSelection(map[string]any{"__type": rootType}, op.Selection, nil, 0)
	resp := map[string]any{"data": data, "extensions": map[string]any{"seeded": true}}
	if len(e.errors) > 0 {
		errs := make([]any, len(e.errors))
		for i, er := range e.errors {
			errs[i] = er
		}
		resp["errors"] = errs
		if len(data) == 0 {
			resp["data"] = nil
		}
	}
	return resp
}

type gqlRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	s.serveGraphQL(w, r, false)
}

func (s *Server) handleGraphQLStrict(w http.ResponseWriter, r *http.Request) {
	s.serveGraphQL(w, r, true)
}

func (s *Server) serveGraphQL(w http.ResponseWriter, r *http.Request, strict bool) {
	write := func(status int, v any) {
		secureHeaders(w)
		notCacheable(w)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		data, _ := json.Marshal(v)
		_, _ = w.Write(data)
	}
	errResp := func(status int, msg string) {
		write(status, map[string]any{"errors": []any{map[string]any{
			"message":    msg,
			"extensions": map[string]any{"code": "BAD_REQUEST", "seeded": true}}}})
	}
	switch r.Method {
	case http.MethodGet:
		if strict {
			errResp(http.StatusMethodNotAllowed, "GraphQL queries over GET are not allowed.")
			return
		}
		query := r.URL.Query().Get("query")
		if query == "" {
			errResp(http.StatusBadRequest, "Must provide query string.")
			return
		}
		var vars map[string]any
		if raw := r.URL.Query().Get("variables"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &vars)
		}
		write(http.StatusOK, s.gqlExecute(query, vars, r.URL.Query().Get("operationName"), strict, r))
	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			errResp(http.StatusBadRequest, "Could not read request body.")
			return
		}
		trim := strings.TrimSpace(string(body))
		if strings.Contains(r.Header.Get("Content-Type"), "application/graphql") {
			write(http.StatusOK, s.gqlExecute(trim, nil, "", strict, r))
			return
		}
		if strings.HasPrefix(trim, "[") {
			if strict {
				errResp(http.StatusBadRequest, "Batching is not supported.")
				return
			}
			var batch []gqlRequest
			if err := json.Unmarshal(body, &batch); err != nil || len(batch) == 0 || len(batch) > 20 {
				errResp(http.StatusBadRequest, "Invalid batch request.")
				return
			}
			out := make([]any, len(batch))
			for i, req := range batch {
				out[i] = s.gqlExecute(req.Query, req.Variables, req.OperationName, strict, r)
			}
			write(http.StatusOK, out)
			return
		}
		var req gqlRequest
		if err := json.Unmarshal(body, &req); err != nil || req.Query == "" {
			errResp(http.StatusBadRequest, "Must provide query string.")
			return
		}
		write(http.StatusOK, s.gqlExecute(req.Query, req.Variables, req.OperationName, strict, r))
	default:
		errResp(http.StatusMethodNotAllowed, "Method not allowed.")
	}
}
