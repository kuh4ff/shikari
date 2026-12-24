package spec

import (
	"net/url"
	"strings"

	"shikari/discovery"
)

// Batch14 shared helpers (P165-P176). BC03/PSW14/BC39 all probed
// the FIRST inventory row whose path looked like a login page and
// always sent JSON {"username","password"}: a GET login page in
// front of the real POST API, an email-field form, or a form-encoded
// endpoint made the probe inconclusive or false, and relevant rows
// past the first were starved. LoginPoints scans the WHOLE
// inventory, derives the real user/password field names and the
// encoding (form vs JSON) from inventory evidence, and ranks
// POST/API points ahead of GET pages.

// LoginPoint is one credential-probe point.
type LoginPoint struct {
	URL       string
	UserField string
	PassField string
	Form      bool // form-encoded body; false = JSON body
	Preferred bool // POST/API/form evidence, not a bare GET page
}

var userFieldNames = []string{"username", "user_name", "email", "user", "login", "login_id", "userid", "user_id", "account", "identifier"}
var passFieldNames = []string{"password", "pass", "passwd", "pwd", "pass_word"}

func pickField(fields, wants []string) string {
	for _, want := range wants {
		for _, f := range fields {
			if strings.EqualFold(strings.TrimSpace(f), want) {
				return f
			}
		}
	}
	return ""
}

// LoginPoints returns up to limit credential points, preferred
// first (inventory order inside each tier), plus the eligible
// total so truncation is named, never silent. A point needs a
// login-shaped path or a password field in a form/JSON body; field
// names come from inventory, defaulting to username/password only
// for a POST login endpoint with no field evidence.
func LoginPoints(inv discovery.Inventory, limit int) ([]LoginPoint, int) {
	var pref, rest []LoginPoint
	seen := map[string]bool{}
	eligible := 0
	add := func(pt LoginPoint) {
		key := strings.ToLower(pt.URL) + "|" + strings.ToLower(pt.UserField) + "|" + strings.ToLower(pt.PassField)
		if pt.Form {
			key += "|form"
		}
		if seen[key] {
			return
		}
		seen[key] = true
		eligible++
		if pt.Preferred {
			pref = append(pref, pt)
		} else {
			rest = append(rest, pt)
		}
	}
	for _, ep := range inv.Endpoints {
		if ep.URL == "" || ep.Kind == "static" {
			continue
		}
		loginPath := LoginEndpoint(ep.Path)
		// Form points: a POST form carrying a password field is a
		// credential point whatever its action path says.
		for _, f := range ep.Forms {
			if !strings.EqualFold(strings.TrimSpace(f.Method), "POST") {
				continue
			}
			pass := pickField(f.Inputs, passFieldNames)
			if pass == "" {
				continue
			}
			user := pickField(f.Inputs, userFieldNames)
			if user == "" {
				user = "username"
			}
			action := resolveFormAction(ep.URL, f.Action)
			add(LoginPoint{URL: action, UserField: user, PassField: pass, Form: true, Preferred: true})
		}
		// JSON points: JSONFields with a password field, or a POST
		// login endpoint (field names from JSONFields/Params).
		jsonPass := pickField(ep.JSONFields, passFieldNames)
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		if jsonPass != "" && (loginPath || method == "POST") {
			user := pickField(ep.JSONFields, userFieldNames)
			if user == "" {
				user = "username"
			}
			add(LoginPoint{URL: stripQueryFrag(ep.URL), UserField: user, PassField: jsonPass, Preferred: true})
			continue
		}
		if loginPath && method == "POST" {
			fields := append(append([]string{}, ep.JSONFields...), ep.Params...)
			user := pickField(fields, userFieldNames)
			if user == "" {
				user = "username"
			}
			pass := pickField(fields, passFieldNames)
			if pass == "" {
				pass = "password"
			}
			add(LoginPoint{URL: stripQueryFrag(ep.URL), UserField: user, PassField: pass, Preferred: true})
			continue
		}
		if loginPath {
			// Bare GET login page: last resort only. Probing it
			// with a POST is usually inconclusive, so it must
			// never shadow a real API/form point behind it.
			add(LoginPoint{URL: stripQueryFrag(ep.URL), UserField: "username", PassField: "password"})
		}
	}
	all := append(pref, rest...)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, eligible
}

func resolveFormAction(pageURL, action string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return stripQueryFrag(pageURL)
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return stripQueryFrag(action)
	}
	ref, err := url.Parse(action)
	if err != nil {
		return stripQueryFrag(pageURL)
	}
	return stripQueryFrag(base.ResolveReference(ref).String())
}

// StripQueryFrag removes query+fragment: candidate/proof URLs must
// never carry a token/OTP/code value the inventory URL happened to
// contain.
func StripQueryFrag(rawURL string) string { return stripQueryFrag(rawURL) }

func stripQueryFrag(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// FieldsProof encodes the probe shape (no secret) so Reconfirm
// replays the SAME fields/encoding Run used, instead of assuming
// JSON username/password.
func FieldsProof(pt LoginPoint) string {
	enc := "json"
	if pt.Form {
		enc = "form"
	}
	return "fields user=" + pt.UserField + " pass=" + pt.PassField + " enc=" + enc
}

// ParseFieldsProof recovers a LoginPoint shape from candidate
// proof; legacy candidates without it default to JSON
// username/password at the candidate URL.
func ParseFieldsProof(proof, candURL string) LoginPoint {
	pt := LoginPoint{URL: stripQueryFrag(candURL), UserField: "username", PassField: "password", Preferred: true}
	i := strings.Index(proof, "fields user=")
	if i < 0 {
		return pt
	}
	rest := proof[i+len("fields user="):]
	fields := strings.Fields(rest)
	if len(fields) > 0 {
		pt.UserField = fields[0]
	}
	for _, f := range fields {
		f = strings.Trim(f, ";,")
		if strings.HasPrefix(f, "pass=") {
			pt.PassField = strings.TrimPrefix(f, "pass=")
		}
		if f == "enc=form" {
			pt.Form = true
		}
	}
	return pt
}

// ParseSetCookie splits a Set-Cookie header into name + attribute
// map (lowercase keys; flag attributes map to ""). Substring
// checks on the whole header are wrong: a cookie VALUE containing
// "secure" or "samesite=" is not the attribute.
func ParseSetCookie(sc string) (string, map[string]string) {
	parts := strings.Split(sc, ";")
	name := ""
	if len(parts) > 0 {
		name = strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
	}
	attrs := map[string]string{}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if k, v, ok := strings.Cut(p, "="); ok {
			attrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		} else {
			attrs[strings.ToLower(p)] = ""
		}
	}
	return name, attrs
}

// SessionCookieName reports whether a cookie name is session-shaped
// by name SEGMENT (session/auth/token/sid/...), not substring:
// "author_prefs" and "inside" are not session cookies, and an
// anti-CSRF cookie (csrf/xsrf) is not the session itself.
func SessionCookieName(name string) bool {
	segs := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for _, s := range segs {
		if s == "csrf" || s == "xsrf" {
			return false // anti-CSRF cookie is not the session
		}
	}
	for _, s := range segs {
		switch s {
		case "session", "sess", "sid", "auth", "token", "jwt", "login", "sso", "remember":
			return true
		}
	}
	lower := strings.ToLower(name)
	switch lower {
	case "phpsessid", "jsessionid", "aspsessionid", "connect.sid", "sessionid", "session_id":
		return true
	}
	return false
}
