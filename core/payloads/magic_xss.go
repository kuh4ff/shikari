package payloads

import "fmt"

// Magic generators: client-side family (XSS reflected / stored /
// DOM, SSTI, SSI, XSLT, prototype pollution).
//
// XSS detection here is REFLECTION ONLY: the tool checks whether
// the inert marker SHIKARI7X7 is reflected verbatim in the
// response. Event-handler skeletons carry the bare marker token
// (never alert/prompt/confirm — no executable call is ever
// composed), and data-attribute variants carry the marker as a
// plain value. The generators compose tag + event + marker from
// fragments at runtime; no complete executable payload literal
// exists in this source. Stored variants differ from reflected
// only in reflect context (field / persistence wrappers), DOM
// variants in source / sink shapes.

// xssTags / xssEvents are the fragment tables the XSS generators
// compose from. Tags are inert containers; events are handler
// names; the handler VALUE is always the bare inert marker.
var xssTags = []string{"svg", "img", "details", "input", "math", "body", "a", "select", "video", "audio", "form", "button"}

var xssEvents = []string{"onload", "onerror", "onfocus", "onclick", "onmouseover", "onanimationend", "ontoggle", "onbegin", "oninput", "onsubmit", "onpointerover", "onkeydown"}

// xssCores composes tag/event/marker cores plus attribute and
// close-out shapes. context labels the reflect context.
func xssCores(context string) []string {
	var cores []string
	for _, tag := range xssTags {
		for _, ev := range xssEvents {
			cores = append(cores,
				"<"+tag+" "+ev+"="+Marker+">",
				"<"+tag+" "+ev+"=\""+Marker+"\">",
				"<"+tag+" data-shikari=\""+Marker+"\" "+ev+"="+Marker+">",
			)
		}
	}
	// Attribute-breakout and close-out shapes (context mutation).
	cores = append(cores,
		`">`+"<svg onload="+Marker+">",
		`'>`+"<svg onload="+Marker+">",
		`"/>`+"<svg onload="+Marker+">",
		`</title><svg onload=`+Marker+">",
		`</textarea><svg onload=`+Marker+">",
		`</script><svg onload=`+Marker+">",
		`"><img src=x onerror=`+Marker+">",
		`'><img src=x onerror=`+Marker+">",
		`"><details open ontoggle=`+Marker+">",
		`"><input autofocus onfocus=`+Marker+">",
		"<a href=\"https://example.com\" onclick="+Marker+">"+Marker+"</a>",
		"<form><button formaction=\"https://example.com\">"+Marker+"</button></form>",
		"<svg><animate onbegin="+Marker+" attributeName=x dur=1s>",
		"<svg><a><animate attributeName=href values=https://example.com>",
		"<details open ontoggle="+Marker+">"+Marker+"</details>",
		"<input value=\""+Marker+"\" onfocus="+Marker+" autofocus>",
		"<select><option>"+Marker+"</option></select>",
		"<video><source onerror="+Marker+">",
		"<body onload="+Marker+">",
		"<math><annotation-xml encoding=text/html><svg onload="+Marker+">",
	)
	_ = context
	return cores
}

// genXSSReflected builds reflected-XSS probes: cores across
// attribute / tag / quote contexts and encodings.
func genXSSReflected() []MagicPayload {
	bases := xssCores("reflected")
	wrappers := []namedFn{
		{"raw", wrapRaw},
		{"sq", wrapSingleQuote},
		{"dq", wrapDoubleQuote},
		{"gt-close", func(s string) string { return `">` + s }},
		{"sq-close", func(s string) string { return `'>` + s }},
	}
	return expand("xss-reflected", "html-body", "verbatim reflection of marker", bases, wrappers, standardEncoders)
}

// genXSSStored builds stored-XSS probes: the same cores, but in
// persistence contexts (comment / profile / title field wrappers)
// so a stored reflection is distinguishable from a reflected one.
func genXSSStored() []MagicPayload {
	bases := xssCores("stored")
	// Persistence-context wrappers: the value as it would sit in a
	// stored field, then re-rendered.
	wrappers := []namedFn{
		{"raw", wrapRaw},
		{"comment-field", func(s string) string { return "comment=" + s }},
		{"title-field", func(s string) string { return "title=" + s }},
		{"profile-field", func(s string) string { return "bio=" + s }},
		{"textarea-close", func(s string) string { return "</textarea>" + s }},
		{"sq", wrapSingleQuote},
	}
	return expand("xss-stored", "stored-field", "verbatim reflection of marker", bases, wrappers, standardEncoders)
}

// genXSSDOM builds DOM-XSS probes: source shapes (hash / query /
// storage descriptors) carrying the marker, plus sink shapes
// (innerHTML / document.write / eval-free sink descriptors) that
// let the DOM tracer match source to sink. No code is executed by
// the tool; the signal is the marker reaching a sink.
func genXSSDOM() []MagicPayload {
	var bases []string
	sources := []string{
		"#" + Marker, "?q=" + Marker, "?search=" + Marker, "?id=" + Marker,
		"#/" + Marker, "?redirect=" + Marker, "?next=" + Marker,
		"location.hash=" + Marker, "location.search=" + Marker,
	}
	sinks := []string{
		"innerHTML", "outerHTML", "document.write", "insertAdjacentHTML",
		"textContent", "setAttribute", "href", "src",
	}
	for _, src := range sources {
		for _, sink := range sinks {
			bases = append(bases, src+" -> "+sink+":"+Marker)
		}
	}
	// DOM-clobbering-adjacent source shapes and fragment variants.
	for _, m := range indexedMarkers(12) {
		bases = append(bases,
			"#"+m, "?q="+m, "?callback="+m,
			"<svg onload="+m+">", "<img src=x onerror="+m+">",
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}, {"sq", wrapSingleQuote}, {"dq", wrapDoubleQuote}}
	return expand("xss-dom", "dom-source", "marker in DOM sink", bases, wrappers, standardEncoders)
}

// genSSTI builds template-injection probes: MATH ONLY. Each
// delimiter family evaluates a distinct arithmetic pair (7*7=49,
// 3*9=27, ...) so the detector reads the evaluated product vs
// baseline. No attribute access, no config dump, no object
// traversal — the denylist drops those forms first anyway.
func genSSTI() []MagicPayload {
	delims := [][2]string{
		{"{{", "}}"}, {"${", "}"}, {"#{", "}"}, {"<%=", "%>"},
		{"{%", "%}"}, {"[[", "]]"}, {"{*", "*}"}, {"<<", ">>"},
	}
	var bases []string
	for _, d := range delims {
		for _, pr := range numPairs() {
			a, b := pr[0], pr[1]
			bases = append(bases,
				fmt.Sprintf("%s%d*%d%s", d[0], a, b, d[1]),
				fmt.Sprintf("%s%d+%d%s", d[0], a, b, d[1]),
				fmt.Sprintf("%s %d*%d %s", d[0], a, b, d[1]),
			)
		}
		// Marker echo inside the template expression (reflection).
		bases = append(bases,
			d[0]+"'"+Marker+"'"+d[1],
			d[0]+`"`+Marker+`"`+d[1],
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}, {"sq", wrapSingleQuote}, {"dq", wrapDoubleQuote}}
	return expand("ssti", "template", "math evaluation 7*7=49", bases, wrappers, standardEncoders)
}

// genSSI builds SSI probes: INERT ECHO ONLY. Only <!--#echo lines
// are ever generated — #exec / #include / #config / #printenv /
// #fsize / #flastmod are never composed (same rule as the vendored
// ssiUsable filter).
func genSSI() []MagicPayload {
	vars := []string{"DOCUMENT_URI", "DATE_LOCAL", "DOCUMENT_NAME", "QUERY_STRING", "SERVER_SOFTWARE", "LAST_MODIFIED"}
	var bases []string
	for _, v := range vars {
		bases = append(bases,
			`<!--#echo var="`+v+`" -->`,
			`<!--#echo var="`+v+`"-->`,
			`<!--#echo encoding="none" var="`+v+`" -->`,
			`<!--#echo var="`+v+`" -->`+Marker,
			Marker+`<!--#echo var="`+v+`" -->`,
		)
	}
	bases = append(bases,
		`<!--#echo var="DOCUMENT_URI" -->`,
		`<!--#echo var="`+Marker+`" -->`,
	)
	wrappers := []namedFn{{"raw", wrapRaw}, {"sq", wrapSingleQuote}, {"dq", wrapDoubleQuote}}
	return expand("ssi", "html-body", "inert #echo reflection only", bases, wrappers, standardEncoders)
}

// genXSLT builds XSLT probes: INERT value-of ONLY. A stylesheet
// skeleton whose only dynamic expression is an inert literal
// (concat / string-length over the marker). No document(),
// no extension functions, no file reads, no writes.
func genXSLT() []MagicPayload {
	exprs := []string{
		`'` + Marker + `'`,
		`concat('SHIKARI','7X7')`,
		`string-length('` + Marker + `')`,
		`'SHIKARI7X7'`,
		`concat('SHIKARI', '7', 'X', '7')`,
	}
	var bases []string
	for _, e := range exprs {
		bases = append(bases,
			`<xsl:value-of select="`+e+`"/>`,
			`<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:value-of select="`+e+`"/></xsl:template></xsl:stylesheet>`,
			`<xsl:template match="/"><xsl:value-of select="`+e+`"/></xsl:template>`,
			`<xsl:value-of select="`+e+`"/>`+Marker,
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}, {"sq", wrapSingleQuote}, {"dq", wrapDoubleQuote}}
	return expand("xslt", "xml-body", "inert value-of reflection only", bases, wrappers, standardEncoders)
}

// genPrototypePollution builds prototype-pollution probes: JSON
// keys __proto__ / constructor.prototype / prototype carrying the
// INERT marker string as the value. Detection is a subsequent read
// of a test object's property returning the marker — the polluted
// value is inert text, never code, never executed.
func genPrototypePollution() []MagicPayload {
	keys := []string{"__proto__", "constructor", "prototype"}
	var bases []string
	for _, k := range keys {
		for _, m := range []string{Marker, "SHIKARI7X7", "polluted"} {
			bases = append(bases,
				`{"`+k+`":{"shikari":"`+m+`"}}`,
				`{"a":{"`+k+`":{"shikari":"`+m+`"}}}`,
				`{"__proto__":{"`+m+`":"yes"}}`,
				`{"constructor":{"prototype":{"shikari":"`+m+`"}}}`,
				k+`[shikari]=`+m,
				k+`.shikari=`+m,
			)
		}
	}
	// Unicode-escaped key forms (the bypass-relevant mutation).
	bases = append(bases,
		`{"__proto__":{"shikari":"`+Marker+`"}}`,
		`{"constructor":{"prototype":{"shikari":"`+Marker+`"}}}`,
		`{"a": {"b": {"__proto__": {"shikari": "`+Marker+`"}}}}`,
	)
	wrappers := []namedFn{{"raw", wrapRaw}, {"sq", wrapSingleQuote}, {"dq", wrapDoubleQuote}}
	return expand("prototype-pollution", "json-body", "inert marker value on prototype read", bases, wrappers, standardEncoders)
}
