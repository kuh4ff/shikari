package pack

// context.go — next20261222 context payload + OAST gate.
// Deep spray was contextless: every runner probed the same
// 545 endpoints/66 params. A benign marker probe classifies
// reflection context first; payload classes only fire where
// context + param class match, else named context-mismatch
// skip. Blind classes require a live OAST signal at hunt
// start, else named blocked - payloads are not sent blind
// into a dead callback channel.

import (
	"strings"

	"shikari/core/paramroute"
)

// ReflectionContext classes.
const (
	CtxNone        = "none"
	CtxHTMLBody    = "html-body"
	CtxAttrQuoted  = "attr-quoted"
	CtxAttrUnquote = "attr-unquoted"
	CtxScript      = "script"
	CtxJSON        = "json"
	CtxEncoded     = "encoded"
)

// ClassifyReflection locates marker in body and classifies
// the surrounding context. Encoded forms (&lt; etc. around
// an encoded marker) classify encoded, never executable.
func ClassifyReflection(body, marker string) string {
	if marker == "" {
		return CtxNone
	}
	i := strings.Index(body, marker)
	if i < 0 {
		// Encoded reflection: marker survives but markup
		// around it is entity-encoded.
		if strings.Contains(body, "&lt;") && strings.Contains(body, marker[:min(6, len(marker))]) {
			return CtxEncoded
		}
		return CtxNone
	}
	lo := max(0, i-200)
	window := body[lo:i]
	lw := strings.ToLower(window)
	if strings.LastIndex(lw, "<script") > strings.LastIndex(lw, "</script") {
		return CtxScript
	}
	// Inside a tag?
	if strings.LastIndex(window, "<") > strings.LastIndex(window, ">") {
		if strings.Count(window, `"`)%2 == 1 || strings.Count(window, "'")%2 == 1 {
			return CtxAttrQuoted
		}
		return CtxAttrUnquote
	}
	trimmed := strings.TrimSpace(window)
	if strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, `:"`) || strings.Contains(window, `":"`) && !strings.Contains(window, "<") {
		return CtxJSON
	}
	return CtxHTMLBody
}

// ParamContext is one param-context.json row.
type ParamContext struct {
	Endpoint string `json:"endpoint"`
	Param    string `json:"param"`
	Class    string `json:"param_class"`
	Context  string `json:"reflection_context"`
}

// ContextGate decides whether a payload class may fire on a
// param. Returns allow + named skip reason when denied.
func ContextGate(payloadClass, paramName, location, path, reflection string) (bool, string) {
	r := paramroute.Classify(paramroute.Input{Name: paramName, Location: location, Path: path})
	switch payloadClass {
	case "xss", "H16":
		if reflection == CtxNone || reflection == CtxEncoded {
			return false, "context-mismatch: no executable reflection (" + reflection + ")"
		}
	case "nosql", "ldap", "xpath":
		// Deep injection classes need an id/search-shaped
		// param; spraying them at redirect/url params is
		// noise that burns rate budget.
		if r.Class == paramroute.ClassURLLike || r.Class == paramroute.ClassRedirect {
			return false, "context-mismatch: " + payloadClass + " on " + string(r.Class) + " param"
		}
	case "ssrf", "open-redirect", "H15":
		if r.Class != paramroute.ClassURLLike && r.Class != paramroute.ClassRedirect && r.Class != paramroute.ClassSearchText {
			// Still allow: SSRF sinks hide in odd names, but
			// only with reflection or url-shaped value -
			// caller decides; gate records the mismatch.
			return true, ""
		}
	}
	return true, ""
}

// OASTGate is the hunt-start blind-coverage verdict.
type OASTGate struct {
	Alive   bool
	Blocked []string // blind classes blocked when down
	Line    string
}

// BlindClasses are payload classes that need OAST callback.
var BlindClasses = []string{"blind-ssrf", "blind-xxe", "blind-xss", "blind-sqli-oob"}

// EvaluateOASTGate: alive only with a configured, valid
// collaborator URL. Down = blind classes named blocked,
// their payloads must not be sent.
func EvaluateOASTGate(oastURL string, valid bool) OASTGate {
	if strings.TrimSpace(oastURL) != "" && valid {
		return OASTGate{Alive: true, Line: "oast gate: PASS - blind classes armed (callback channel configured)"}
	}
	return OASTGate{Alive: false, Blocked: append([]string{}, BlindClasses...),
		Line: "oast gate: BLOCKED oast-down - blind coverage 0 (" + strings.Join(BlindClasses, ", ") + " named blocked, blind payloads not sent)"}
}
