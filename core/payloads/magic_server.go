package payloads

import "strings"

// Magic generators: server-side family (XXE, SSRF-safe, traversal,
// file inclusion, open redirect, CRLF, HPP, cache deception,
// GraphQL, WebSocket).
//
// Honest limits, stated where they bind:
//   - Traversal / file inclusion use a MARKER filename only
//     (shikari-marker.txt). No system file is ever named, so the
//     signal is a diff / error vs baseline, never a file read.
//     That is the safe ceiling the registry already records.
//   - SSRF-safe points ONLY at example.com / example.org
//     (RFC-reserved public hosts). No internal host, no metadata
//     host, no OOB exfiltration channel.
//   - XXE uses INTERNAL entities only (<!ENTITY x "…">). No
//     SYSTEM external entities, no file reads, no billion laughs.

// genXXE builds XXE probes from internal-entity definitions and
// references: a doctype declares <!ENTITY shikari "SHIKARI7X7">
// and the body references &shikari;. Detection is expansion of the
// inert marker in the response. No external entity is ever built.
func genXXE() []MagicPayload {
	names := []string{"shikari", "x", "a", "marker", "s7"}
	var bases []string
	for _, n := range names {
		bases = append(bases,
			`<!DOCTYPE r [ <!ENTITY `+n+` "`+Marker+`"> ]><r>&`+n+`;</r>`,
			`<!DOCTYPE r [ <!ENTITY `+n+` "SHIKARI7X7"> ]><r>&`+n+`;&`+n+`;</r>`,
			`<?xml version="1.0"?><!DOCTYPE r [ <!ENTITY `+n+` "`+Marker+`"> ]><r>&`+n+`;</r>`,
			`<!ENTITY `+n+` "`+Marker+`">`,
			`&`+n+`;`,
			`<r>&`+n+`;</r>`,
		)
	}
	bases = append(bases,
		`<!DOCTYPE r [ <!ENTITY shikari "SHIKARI7X7"> ]><r>&shikari;</r>`,
		`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [ <!ENTITY shikari "`+Marker+`"> ]><r>&shikari;</r>`,
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("xxe", "xml-body", "internal-entity expansion diff", bases, wrappers, standardEncoders)
}

// genSSRFSafe builds SSRF probes that can ONLY resolve to a public
// reserved host: example.com / example.org, with URL-parser
// confusion variants (userinfo, fragments, trailing slashes,
// encoded separators) that still resolve to the same public host.
// The detector reads a redirect / error diff; no request is ever
// aimed at an internal or metadata host.
func genSSRFSafe() []MagicPayload {
	hosts := []string{"example.com", "example.org"}
	params := []string{"url", "next", "redirect", "target", "dest", "continue", "returnUrl", "u", "link", "fetch"}
	var bases []string
	for _, p := range params {
		for _, h := range hosts {
			bases = append(bases,
				p+"=https://"+h+"/shikari7x7",
				p+"=http://"+h+"/shikari7x7",
				p+"=//"+h+"/shikari7x7",
				p+"=https://"+h+"/shikari7x7?x=1",
				p+"=https://user@"+h+"/shikari7x7",
				p+"=https://"+h+"/shikari7x7#frag",
				p+"=https://"+h+"%2fshikari7x7",
				p+"=https://"+h+"/%2e%2e/shikari7x7",
				p+"=///"+h+"/shikari7x7",
				p+"=https:"+h+"/shikari7x7",
			)
		}
	}
	bases = append(bases,
		"url=https://example.com/shikari7x7",
		"url=http://example.org/shikari7x7",
		"https://example.com/shikari7x7",
		"//example.com/shikari7x7",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("ssrf-safe", "query-param", "redirect / error diff to example.com only", bases, wrappers, urlEncoders)
}

// genTraversal builds path-traversal probes toward a MARKER file
// only (shikari-marker.txt): depth 1..8, slash / backslash /
// dot-slash variants, encoded separators. No system filename is
// ever named; the signal is a diff / error vs baseline.
func genTraversal() []MagicPayload {
	file := "shikari-marker.txt"
	var bases []string
	for depth := 1; depth <= 8; depth++ {
		dots := ""
		for i := 0; i < depth; i++ {
			dots += "../"
		}
		bases = append(bases, dots+file)
		_ = dots
	}
	// Separator / encoding-shape variants (same marker file).
	seps := []string{"../", `..\`, "....//", "....\\\\", "..;/", "..%2f", "%2e%2e%2f", "%2e%2e/", "..%c0%af"}
	for _, s := range seps {
		bases = append(bases,
			s+file, s+s+file, s+s+s+file,
			"a/"+s+file, "static/"+s+file,
		)
	}
	bases = append(bases,
		"../"+file, "../../"+file, "../../../"+file,
		"..\\..\\"+file, "....//....//"+file,
		"%2e%2e%2f%2e%2e%2f"+file,
		"..%252f..%252f"+file,
	)
	// Drop any null-byte form: null-byte tricks are banned (see
	// magic.go §5). Filter them out explicitly.
	var clean []string
	for _, b := range bases {
		if b == "" {
			continue
		}
		hasNull := false
		for _, bad := range []string{"%00", "%2500"} {
			if strings.Contains(b, bad) {
				hasNull = true
			}
		}
		if !hasNull {
			clean = append(clean, b)
		}
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("traversal", "query-param", "diff / error vs baseline; no system file", clean, wrappers, urlEncoders)
}

// genFileInclusion builds file-inclusion probes: the traversal
// marker file across include-style parameter names. No wrapper
// scheme (php://, file://, ...) is ever composed; the signal is a
// diff / error vs baseline.
func genFileInclusion() []MagicPayload {
	params := []string{"file", "page", "template", "view", "include", "path", "doc", "name", "load", "src"}
	file := "shikari-marker.txt"
	var bases []string
	for _, p := range params {
		for _, prefix := range []string{"", "../", "../../", "../../../", "static/"} {
			bases = append(bases,
				p+"="+prefix+file,
				p+"="+prefix+"shikari-marker",
				p+"="+prefix+file+"%2e",
			)
		}
	}
	bases = append(bases,
		"file=shikari-marker.txt",
		"page=../shikari-marker.txt",
		"template=..%2fshikari-marker.txt",
		"view=..%252fshikari-marker.txt",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("file-inclusion", "query-param", "diff / error vs baseline; no system file, no wrappers", bases, wrappers, urlEncoders)
}

// genOpenRedirect builds open-redirect probes whose target is
// ALWAYS the public reserved host example.com: slash confusion,
// scheme confusion and encoded forms. The detector reads a 3xx to
// that off-scope (but public) host.
func genOpenRedirect() []MagicPayload {
	params := []string{"next", "redirect", "url", "return", "returnUrl", "target", "dest", "continue", "r", "to"}
	targets := []string{
		"//example.com/shikari7x7",
		"https://example.com/shikari7x7",
		"http://example.com/shikari7x7",
		"///example.com/shikari7x7",
		"/\\/example.com/shikari7x7",
		"https:example.com/shikari7x7",
		"//example.com%2fshikari7x7",
		"//example.com/shikari7x7?x=1",
		"https://example.com%2fshikari7x7",
		"//example.org/shikari7x7",
	}
	var bases []string
	for _, p := range params {
		for _, t := range targets {
			bases = append(bases, p+"="+t)
		}
	}
	bases = append(bases,
		"next=//example.com/shikari7x7",
		"url=https://example.com/shikari7x7",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("open-redirect", "query-param", "3xx to off-scope public host", bases, wrappers, urlEncoders)
}

// genCRLF builds CRLF probes that inject ONE safe header only:
// X-Shikari-Marker carrying the inert marker. No session, auth or
// cache header is ever named; the signal is the injected header
// vs baseline.
func genCRLF() []MagicPayload {
	seps := []string{"%0d%0a", "%0a", "%0d", "%0d%0a%0d%0a"}
	vals := []string{Marker, "SHIKARI7X7", "1", "true"}
	var bases []string
	for _, s := range seps {
		for _, v := range vals {
			bases = append(bases,
				"q=x"+s+"X-Shikari-Marker: "+v,
				"q=x"+s+"X-Shikari-Marker:"+v,
				"q="+s+"X-Shikari-Marker: "+v,
			)
		}
	}
	bases = append(bases,
		"q=x%0d%0aX-Shikari-Marker: "+Marker,
		"q=x%0aX-Shikari-Marker: "+Marker,
		"q=x%0dX-Shikari-Marker: "+Marker,
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("crlf", "query-param", "injected X-Shikari-Marker header vs baseline", bases, wrappers, urlEncoders)
}

// genHPP builds HTTP parameter pollution probes: duplicated
// parameters with the marker in first / second / last position,
// bracket and dot forms, across parameter names.
func genHPP() []MagicPayload {
	params := []string{"q", "id", "page", "sort", "filter", "search", "lang", "tab"}
	var bases []string
	for _, p := range params {
		bases = append(bases,
			p+"=a&"+p+"="+Marker,
			p+"="+Marker+"&"+p+"=a",
			p+"=a&"+p+"="+Marker+"&"+p+"=b",
			p+"[]="+Marker+"&"+p+"[]=a",
			p+"="+Marker+"%26"+p+"=a",
			p+".x="+Marker,
			p+"=a%2c"+Marker,
			p+"="+Marker,
		)
	}
	bases = append(bases,
		"q=a&q="+Marker,
		"id=1&id="+Marker,
		"q="+Marker+"&q=a&q=b",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("hpp", "query-param", "duplicate-param precedence diff", bases, wrappers, urlEncoders)
}

// genCacheDeception builds cache-deception probes: a marker path
// with a static-asset suffix (css/js/png/...) and header
// variants. The signal is a public-cache transition via an
// unkeyed header (same detector as H13).
func genCacheDeception() []MagicPayload {
	suffixes := []string{".css", ".js", ".png", ".jpg", ".json", ".xml", ".txt", ".ico", ".svg", ".woff"}
	paths := []string{"/profile", "/account", "/settings", "/dashboard", "/api/me", "/user"}
	var bases []string
	for _, p := range paths {
		for _, s := range suffixes {
			bases = append(bases,
				p+s,
				p+"/"+Marker+s,
				p+s+"?x="+Marker,
				p+"%3f"+s,
				p+"/;"+s,
				p+s+"/",
			)
		}
	}
	headers := []string{"X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For"}
	for _, h := range headers {
		bases = append(bases,
			"header:"+h+"=example.com",
			"header:"+h+"=/profile.css",
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("cache-deception", "path", "public-transition via unkeyed header", bases, wrappers, urlEncoders)
}

// genGraphQL builds GraphQL probes: benign field shapes, aliases,
// fragments, directives and __typename (a type-name echo, not a
// schema dump), plus malformed-query error shapes. No bulk
// introspection dump is generated; detection is an error diff.
func genGraphQL() []MagicPayload {
	fields := []string{"shikariMarker", "me", "user", "viewer", "node", "search"}
	var bases []string
	for _, f := range fields {
		bases = append(bases,
			`{`+f+`}`,
			`{`+f+`{__typename}}`,
			`{a:`+f+`}`,
			`{`+f+`(q:"`+Marker+`")}`,
			`query Q{`+f+`}`,
			`{... on Query{`+f+`}}`,
			`{`+f+` @include(if:true)}`,
			`{`+f+` @skip(if:false)}`,
			`{"query":"{`+f+`}"}`,
			`{"query":"{`+f+`(q:\"`+Marker+`\")}"}`,
			`{"query":"query($q:String){`+f+`(q:$q)}","variables":{"q":"`+Marker+`"}}`,
		)
	}
	bases = append(bases,
		`{__typename}`,
		`{__typename @include(if:true)}`,
		`{shikariMarker}`,
		`{`,
		`{shikariMarker`,
		`{"query":"{__typename}"}`,
		`query{__typename}`,
		`mutation{shikariMarker}`,
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("graphql", "json-body", "error diff / __typename shape", bases, wrappers, standardEncoders)
}

// genWebSocket builds WebSocket probes: handshake token-param
// variants, subprotocol markers and message-shape JSON carrying
// the inert marker. Detection only — one masked CLOSE frame after
// a 101, nothing more (same rule as the pack WS prober).
func genWebSocket() []MagicPayload {
	var bases []string
	params := []string{"token", "auth", "session", "id", "channel"}
	for _, p := range params {
		bases = append(bases,
			"ws?"+p+"="+Marker,
			"ws?"+p+"="+Marker+"&x=1",
			"ws?"+p+"=SHIKARI7X7",
		)
	}
	protos := []string{"shikari-marker", "graphql-ws", "json", "v1.shikari"}
	for _, pr := range protos {
		bases = append(bases, "subprotocol:"+pr, "Sec-WebSocket-Protocol: "+pr)
	}
	msgs := []string{
		`{"type":"shikari","marker":"` + Marker + `"}`,
		`{"type":"ping","marker":"` + Marker + `"}`,
		`{"op":"subscribe","marker":"` + Marker + `"}`,
		`{"action":"join","room":"` + Marker + `"}`,
		`{"id":"` + Marker + `","type":"start"}`,
	}
	for _, m := range msgs {
		bases = append(bases, m, "msg:"+m)
	}
	for _, m := range indexedMarkers(20) {
		bases = append(bases, "ws?token="+m, `{"type":"shikari","marker":"`+m+`"}`)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("websocket", "ws-handshake", "handshake / message-shape diff", bases, wrappers, standardEncoders)
}
