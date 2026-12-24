package payloads

// Magic generators: identification-only family.
//
// These classes produce DETECTION MARKERS / SHAPE DESCRIPTORS,
// not executable payloads. Each generator's doc states exactly
// what the signal is and what is NEVER composed:
//   - cmdi-ident: separators + inert marker ONLY. No command
//     name is ever generated (no id/whoami/ls/cat/ping/sleep).
//     The signal is an error / timing diff vs baseline.
//   - csrf-ident / clickjacking-ident / xs-leak-ident / cors:
//     descriptors the hunter reads headers / HTML for; no request
//     is ever sent by the generator itself.
//   - jwt: header/payload shapes with alg:none or a test kid,
//     empty or marker signature, no real key material.
//   - csv-latex-ident: inert marker cells; CSV formulas are
//     marker text only (no |, no cmd, no executable call);
//     LaTeX has no \input / \include / \write18.
//   - deserialization-ident: format-shape markers with a
//     nonexistent class name (ShikariMarker); no gadget class.
//   - race / upload / business-logic: token or boundary-value
//     variants; no state change is performed by the generator.

// genCmdInjectionIdent — COMMAND-INJECTION IDENTIFICATION ONLY.
// Each payload is a shell separator followed by the INERT marker
// token. There is deliberately no command name anywhere in the
// set: `;SHIKARI7X7` cannot execute anything, it can only change
// the error / response shape if the value reaches a shell. Any
// future edit that adds a command name violates plan/24 §1 and
// plan/59 §safety-4 and must be rejected in review.
func genCmdInjectionIdent() []MagicPayload {
	seps := []string{";", "|", "&&", "||", "&", "%0a", "%0d%0a", "\n"}
	var bases []string
	for _, s := range seps {
		bases = append(bases,
			s+Marker,
			s+" "+Marker,
			s+Marker+" #",
			"'"+s+Marker,
			`"`+s+Marker,
			")"+s+Marker,
			"test"+s+Marker,
		)
	}
	bases = append(bases,
		";"+Marker, "|"+Marker, "&&"+Marker,
		"%3b"+Marker, "%7c"+Marker,
		"a;"+Marker, "a|"+Marker,
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("cmdi-ident", "query-param", "separator + inert marker; NO command names ever", bases, wrappers, urlEncoders)
}

// genCSRFIdent builds CSRF identification descriptors: form
// shapes (method / action / token-field presence) the hunter
// reads from HTML. No state-changing request is ever sent by
// this generator; the signal is token presence / absence.
func genCSRFIdent() []MagicPayload {
	methods := []string{"POST", "GET"}
	actions := []string{"/transfer", "/settings", "/profile", "/delete", "/update", "/password"}
	fields := []string{"csrf_token", "_csrf", "authenticity_token", "xsrf_token", "token"}
	var bases []string
	for _, m := range methods {
		for _, a := range actions {
			bases = append(bases,
				"form:method="+m+" action="+a+" token-field=absent marker="+Marker,
				"form:method="+m+" action="+a+" token-field=present marker="+Marker,
			)
		}
	}
	for _, f := range fields {
		bases = append(bases,
			"form-field:"+f+"="+Marker,
			"form-field:"+f+"=absent",
			"header:Origin=https://example.com marker="+Marker,
			"header:Referer=https://example.com/ marker="+Marker,
		)
	}
	for _, m := range indexedMarkers(20) {
		bases = append(bases, "form:method=POST action=/transfer token-field=absent marker="+m)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("csrf-ident", "form-html", "token presence / absence in form HTML", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"double-url", encDoubleURL}})
}

// genJWT builds JWT identification shapes: alg:none with an
// empty signature, alg-confusion with a test kid, and marker
// claims. No real key material, no valid signature over a real
// secret — the signal is whether the server accepts or rejects
// the shape.
func genJWT() []MagicPayload {
	headers := []string{
		`{"alg":"none","typ":"JWT"}`,
		`{"alg":"None","typ":"JWT"}`,
		`{"alg":"NONE","typ":"JWT"}`,
		`{"alg":"HS256","typ":"JWT","kid":"shikari-test-key"}`,
		`{"alg":"RS256","typ":"JWT","kid":"shikari-test-key"}`,
		`{"alg":"HS256","typ":"JWT","kid":"https://example.com/shikari7x7"}`,
		`{"alg":"","typ":"JWT"}`,
		`{"typ":"JWT"}`,
	}
	var bases []string
	for _, h := range headers {
		for _, claim := range []string{`{"sub":"shikari","marker":"` + Marker + `"}`, `{"sub":"shikari","admin":false,"marker":"` + Marker + `"}`, `{"exp":9999999999,"marker":"` + Marker + `"}`} {
			bases = append(bases,
				"jwt:header="+h+" payload="+claim+" sig=",
				"jwt:header="+h+" payload="+claim+" sig="+Marker,
				"jwt:header="+h+" payload="+claim+" sig=AA",
			)
		}
	}
	bases = append(bases,
		"jwt:alg=none sig=empty marker="+Marker,
		"jwt:alg=none sig="+Marker,
		"jwt:kid=shikari-test-key marker="+Marker,
		"jwt:kid=../../shikari-marker.txt marker="+Marker,
		"jwt:typ=confusion marker="+Marker,
	)
	for _, m := range indexedMarkers(10) {
		bases = append(bases, "jwt:alg=none payload={\"marker\":\""+m+"\"} sig=")
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("jwt", "auth-header", "alg-none / kid confusion accepted or rejected", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"base64", encBase64}, {"case", encCaseSwap}})
}

// genClickjackingIdent builds clickjacking identification
// descriptors: frame-ancestor / X-Frame-Options probe shapes and
// iframe descriptors pointing only at example.com. The signal is
// header absence; no click is ever performed.
func genClickjackingIdent() []MagicPayload {
	frames := []string{
		`<iframe src="https://example.com">`,
		`<iframe src="https://example.com" sandbox="">`,
		`<iframe src="https://example.com" style="opacity:0">`,
		`<object data="https://example.com">`,
		`<embed src="https://example.com">`,
	}
	headers := []string{
		"X-Frame-Options", "Content-Security-Policy: frame-ancestors",
		"X-Frame-Options: DENY", "X-Frame-Options: SAMEORIGIN",
	}
	var bases []string
	for _, f := range frames {
		for _, h := range headers {
			bases = append(bases, "frame:"+f+" check:"+h+" marker="+Marker)
		}
	}
	for _, m := range indexedMarkers(20) {
		bases = append(bases,
			"frame:<iframe src=\"https://example.com\"> marker="+m,
			"check:X-Frame-Options marker="+m,
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("clickjacking-ident", "response-headers", "X-Frame-Options / CSP frame-ancestors absence", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"double-url", encDoubleURL}})
}

// genXSLeakIdent builds XS-Leak identification descriptors:
// frame-count / error-oracle probe URLs carrying the marker and a
// distinct index, plus oracle descriptors (window.length,
// history.length, onload / onerror timing). The signal is a
// cross-origin observable diff; no data is extracted.
func genXSLeakIdent() []MagicPayload {
	oracles := []string{"window.length", "history.length", "onload", "onerror", "frame-count", "performance-timing", "error-event"}
	params := []string{"q", "search", "id", "page"}
	var bases []string
	for _, o := range oracles {
		for _, p := range params {
			bases = append(bases,
				"xsleak:oracle="+o+" param="+p+"="+Marker,
				"xsleak:oracle="+o+" param="+p+"=a",
			)
		}
	}
	for _, m := range indexedMarkers(30) {
		bases = append(bases,
			"xsleak:oracle=frame-count param=q="+m,
			"xsleak:oracle=error-event param=search="+m,
			"xsleak:oracle=window.length param=id="+m,
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("xs-leak-ident", "cross-origin", "frame-count / error-oracle diff", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}})
}

// genCSVLaTeXIdent builds CSV / LaTeX identification markers.
// CSV cells start with = + - @ followed by INERT marker text
// only — no pipe, no cmd call, no executable formula. LaTeX uses
// inert section / text / math markers only — no \input,
// \include, \write18, no file reads. The signal is an export /
// render diff of the marker cell.
func genCSVLaTeXIdent() []MagicPayload {
	prefixes := []string{"=", "+", "-", "@", "\t=", "\r=", "=|"}
	// The "=|" prefix is dropped by magicSafe in practice if it
	// ever composed a pipe-command shape; keep the list honest by
	// filtering below (the filter is the authority, not the list).
	var bases []string
	for _, pre := range prefixes {
		bases = append(bases,
			pre+Marker,
			pre+"2+5",
			pre+"SHIKARI7X7",
			";"+pre+Marker,
			","+pre+Marker,
		)
	}
	latex := []string{
		`\section{` + Marker + `}`,
		`\textbf{` + Marker + `}`,
		`$7*7$`,
		`$\sqrt{49}$`,
		`\newcommand{\shikari}{` + Marker + `}`,
		`\title{` + Marker + `}`,
		`\footnote{` + Marker + `}`,
		`\emph{` + Marker + `}`,
		`7*7=49`,
	}
	for _, l := range latex {
		bases = append(bases, "latex:"+l, "latex:"+l+" marker="+Marker)
	}
	for _, m := range indexedMarkers(10) {
		bases = append(bases, "="+m, "latex:\\section{"+m+"}")
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	// Explicit pre-filter: drop any base containing a pipe (a
	// formula-call shape), whatever the list above says.
	var clean []string
	for _, b := range bases {
		hasPipe := false
		for i := 0; i < len(b); i++ {
			if b[i] == '|' {
				hasPipe = true
			}
		}
		if !hasPipe {
			clean = append(clean, b)
		}
	}
	return expand("csv-latex-ident", "export-cell", "export / render diff of inert marker cell", clean, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"unicode", encUnicode}})
}

// genDeserializationIdent builds deserialization identification
// shapes: JSON / XML / base64 / PHP-serial shapes naming the
// NONEXISTENT class ShikariMarker. No real gadget class is ever
// named; the signal is a format-shape error diff.
func genDeserializationIdent() []MagicPayload {
	var bases []string
	shapes := []string{
		`{"__shikari_type":"ShikariMarker","marker":"` + Marker + `"}`,
		`{"$type":"ShikariMarker","marker":"` + Marker + `"}`,
		`<shikari><marker>` + Marker + `</marker></shikari>`,
		`<ShikariMarker><marker>` + Marker + `</marker></ShikariMarker>`,
		`O:13:"ShikariMarker":0:{}`,
		`O:13:"ShikariMarker":1:{s:6:"marker";s:10:"` + Marker + `";}`,
		`a:1:{s:6:"marker";s:10:"` + Marker + `";}`,
		`ACED0005`,
		`rO0ABXNyABNzaGlrYXJpLW1hcmtlcg==`,
	}
	for _, s := range shapes {
		bases = append(bases, s, "deser:"+s)
	}
	for _, m := range indexedMarkers(20) {
		bases = append(bases,
			`{"__shikari_type":"ShikariMarker","marker":"`+m+`"}`,
			`O:13:"ShikariMarker":1:{s:6:"marker";s:10:"`+m+`";}`,
			"deser:"+m,
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("deserialization-ident", "request-body", "format-shape error diff; no gadget class", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"base64", encBase64}, {"hex", encHexPct}})
}

// genRace builds race-condition identification tokens: distinct
// request tokens (same action, same token twice) and order-swap
// descriptors. The signal is a response diff between the
// single and duplicated submission; no destructive action is
// ever submitted by the generator.
func genRace() []MagicPayload {
	actions := []string{"submit", "purchase", "redeem", "vote", "transfer", "apply-coupon"}
	var bases []string
	for _, a := range actions {
		for _, m := range indexedMarkers(15) {
			bases = append(bases,
				"race:action="+a+" token="+m+" count=1",
				"race:action="+a+" token="+m+" count=2",
				"race:action="+a+" token="+m+" count=3",
				"race:action="+a+" token="+m+" order=swap",
			)
		}
	}
	bases = append(bases,
		"race:action=submit token="+Marker+" count=2",
		"race:action=submit token="+Marker+" count=5",
		"race:action=submit token="+Marker+" last-byte-sync",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("race", "duplicate-request", "duplicate-token response diff", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"double-url", encDoubleURL}})
}

// genUpload builds upload identification shapes: filenames with
// SAFE extensions only (.txt, .png, .jpg, .pdf, .csv) and
// content-type confusion pairs (a .txt name sent as image/png
// and vice versa). No executable extension (.php/.jsp/.exe/.sh
// …) is ever generated; the signal is an acceptance diff.
func genUpload() []MagicPayload {
	names := []string{"shikari-marker", "shikari", "test", "upload", "file"}
	exts := []string{".txt", ".png", ".jpg", ".pdf", ".csv", ".gif"}
	types := []string{"text/plain", "image/png", "image/jpeg", "application/pdf", "text/csv"}
	var bases []string
	for _, n := range names {
		for _, e := range exts {
			bases = append(bases, "file:"+n+e)
			for _, t := range types {
				bases = append(bases, "file:"+n+e+" content-type:"+t)
			}
		}
	}
	// Double-extension forms with a SAFE second extension only.
	bases = append(bases,
		"file:shikari.txt.png", "file:shikari.png.txt",
		"file:shikari.txt.jpg", "file:SHIKARI.TXT",
		"file:shikari.txt;.png", "file:shikari.txt%2e.png",
		"file:.shikari.txt", "file:shikari-marker.txt content-type:image/png",
	)
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("upload", "multipart-field", "safe-extension acceptance diff; no executable file", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}, {"case", encCaseSwap}})
}

// genBusinessLogic builds business-logic identification values:
// numeric boundaries (0, -1, 0.01, huge, decimal qty), currency
// and coupon markers. No transaction is ever submitted by the
// generator; the signal is a validation / total diff.
func genBusinessLogic() []MagicPayload {
	fields := []string{"price", "qty", "quantity", "amount", "discount", "total"}
	vals := []string{"0", "-1", "0.01", "999999999", "1.5", "2147483647", "1e9", "0.001", "-0.01", "1000000"}
	var bases []string
	for _, f := range fields {
		for _, v := range vals {
			bases = append(bases, f+"="+v, f+"="+v+" marker="+Marker)
		}
	}
	coupons := []string{Marker, "SHIKARI7X7", "TEST", "FREE", "PROMO-7X7"}
	for _, c := range coupons {
		bases = append(bases, "coupon="+c, "promo="+c, "discount-code="+c)
	}
	for _, m := range indexedMarkers(10) {
		bases = append(bases, "price=0 marker="+m, "qty=-1 marker="+m)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("business-logic", "form-field", "boundary-value response diff; no transaction", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}})
}

// genCORS builds CORS identification descriptors: test Origin
// values (public reserved hosts + null + subdomain tricks on
// .example) and method shapes. The signal is ACAO reflection;
// no credentialed request is ever sent by the generator.
func genCORS() []MagicPayload {
	origins := []string{
		"https://example.com", "https://sub.example.com", "https://evil.example",
		"https://example.com.evil.example", "null", "https://example.org",
		"https://example.com:443", "http://example.com",
	}
	methods := []string{"GET", "OPTIONS", "POST"}
	var bases []string
	for _, o := range origins {
		for _, m := range methods {
			bases = append(bases,
				"cors:Origin="+o+" method="+m,
				"cors:Origin="+o+" method="+m+" credentials=true marker="+Marker,
			)
		}
	}
	for _, m := range indexedMarkers(15) {
		bases = append(bases,
			"cors:Origin=https://example.com method=GET marker="+m,
			"cors:Origin=null method=OPTIONS marker="+m,
		)
	}
	wrappers := []namedFn{{"raw", wrapRaw}}
	return expand("cors", "request-header", "ACAO reflection of test Origin", bases, wrappers, []namedFn{{"raw", encRaw}, {"url", encURL}})
}
