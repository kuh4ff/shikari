package discovery

import (
	"regexp"
	"strings"
)

var (
	formRe   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRe = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']*)["']`)
	methodRe = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']([^"']*)["']`)
	inputRe  = regexp.MustCompile(`(?i)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	// inputTagRe finds every field tag, named or not, so a field
	// without a name can still be identified by its type.
	inputTagRe = regexp.MustCompile(`(?i)<(?:input|select|textarea)\b[^>]*>`)
	typeRe     = regexp.MustCompile(`(?i)\btype\s*=\s*["']([^"']+)["']`)
)

// fieldTypes worth recording when a field has no name: the type IS
// the field's semantics in a React form (type=email + placeholder
// you@company.com is the email field). Button/submit/checkbox/radio
// are controls, not parameters — recording them as injectable
// points would be noise.
var namelessFieldTypes = map[string]bool{
	"email": true, "password": true, "text": true, "search": true,
	"tel": true, "url": true, "number": true, "date": true,
	"hidden": true,
}

// fieldName returns the recorded name for one field tag: the name
// attribute when present, else the type when it is a parameter-like
// type (plan/50 — the Escrower login form's inputs have no name
// attributes at all, so the old name-only pass recorded forms
// with zero inputs and zero injectable points). Empty when the
// tag carries no usable identity.
func fieldName(tag string) string {
	if m := inputRe.FindStringSubmatch(tag); m != nil {
		return strings.TrimSpace(m[1])
	}
	t := ""
	if m := typeRe.FindStringSubmatch(tag); m != nil {
		t = strings.ToLower(strings.TrimSpace(m[1]))
	}
	if namelessFieldTypes[t] {
		return t
	}
	return ""
}

// ExtractForms parses HTML for <form> elements and returns each form
// with its action, method (default GET), and named inputs in document
// order. It is a pure regex pass over the page body, like hrefRe in
// endpoints.go — no HTML parser exists in the stdlib. Forms with no
// named inputs are still returned (the action itself is surface).
func ExtractForms(html string) []Form {
	var out []Form
	for _, m := range formRe.FindAllStringSubmatch(html, -1) {
		attrs, body := m[1], m[2]
		f := Form{Method: "GET"}
		if a := actionRe.FindStringSubmatch(attrs); a != nil {
			f.Action = strings.TrimSpace(a[1])
		}
		if meth := methodRe.FindStringSubmatch(attrs); meth != nil {
			f.Method = strings.ToUpper(strings.TrimSpace(meth[1]))
		}
		seen := map[string]bool{}
		for _, tag := range inputTagRe.FindAllString(body, -1) {
			name := fieldName(tag)
			if name != "" && !seen[name] {
				seen[name] = true
				f.Inputs = append(f.Inputs, name)
			}
		}
		out = append(out, f)
	}
	return out
}

// MergeParams returns dst plus any names from src that are not already
// present, preserving first-seen order.
func MergeParams(dst, src []string) []string {
	seen := map[string]bool{}
	for _, p := range dst {
		seen[p] = true
	}
	for _, p := range src {
		if !seen[p] {
			seen[p] = true
			dst = append(dst, p)
		}
	}
	return dst
}

// InjectablePoints counts the GET injectable points on an endpoint:
// query params plus inputs of GET forms. POST forms are recorded but
// never probed, so they do not count here.
func InjectablePoints(ep Endpoint) int {
	n := len(ep.Params)
	for _, f := range ep.Forms {
		if f.Method == "GET" {
			n += len(f.Inputs)
		}
	}
	return n
}
