package pack

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

// Batch14 pack helpers (P165 H07, P166 H26, P173 H09).

// --- H26 Extension Hunter ---
//
// The old check treated ANY /manifest.json with a "permissions"
// array as a browser-extension surface. A PWA web-app manifest
// (name/icons/start_url) is not an extension manifest, and a
// benign permission ("notifications") is not a broad one. An
// extension manifest is identified by manifest_version /
// host_permissions / optional_permissions / content_scripts, and
// only broad permissions or broad host patterns are noted.

var broadPermissions = map[string]bool{
	"tabs": true, "cookies": true, "webrequest": true,
	"webrequestblocking": true, "history": true, "bookmarks": true,
	"management": true, "debugger": true, "proxy": true,
	"nativemessaging": true, "browsingdata": true, "privacy": true,
	"downloads": true, "clipboardread": true, "geolocation": true,
	"<all_urls>": true,
}

func broadHostPattern(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	return p == "<all_urls>" || p == "*://*/*" || p == "http://*/*" ||
		p == "https://*/*" || p == "*://*.com/*" || strings.HasPrefix(p, "*://*/")
}

// extensionManifestFindings parses a manifest body. It returns the
// broad permissions/host patterns found (sorted, allowlisted
// strings only - arbitrary manifest text never reaches a title),
// whether the document is an extension manifest at all, and
// whether it is a PWA manifest instead.
func extensionManifestFindings(body string) (broad []string, isExtension, isPWA bool) {
	var m struct {
		ManifestVersion     *int     `json:"manifest_version"`
		Permissions         []string `json:"permissions"`
		HostPermissions     []string `json:"host_permissions"`
		OptionalPermissions []string `json:"optional_permissions"`
		ContentScripts      []struct {
			Matches []string `json:"matches"`
		} `json:"content_scripts"`
		Name      string `json:"name"`
		ShortName string `json:"short_name"`
		StartURL  string `json:"start_url"`
		Display   string `json:"display"`
		Icons     []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if json.Unmarshal([]byte(body), &m) != nil {
		return nil, false, false
	}
	isExtension = m.ManifestVersion != nil || len(m.HostPermissions) > 0 ||
		len(m.OptionalPermissions) > 0 || len(m.ContentScripts) > 0
	if !isExtension {
		// Broad extension-only permissions (tabs/cookies/...) are
		// not web-app-manifest keys; their presence is extension
		// evidence even without manifest_version.
		for _, perm := range m.Permissions {
			if broadPermissions[strings.ToLower(strings.TrimSpace(perm))] {
				isExtension = true
				break
			}
		}
	}
	isPWA = !isExtension && (m.StartURL != "" || m.Display != "" || len(m.Icons) > 0) &&
		(m.Name != "" || m.ShortName != "")
	if !isExtension {
		return nil, false, isPWA
	}
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			broad = append(broad, s)
		}
	}
	for _, p := range append(append([]string{}, m.Permissions...), m.OptionalPermissions...) {
		if broadPermissions[strings.ToLower(strings.TrimSpace(p))] {
			add(strings.ToLower(strings.TrimSpace(p)))
		}
	}
	for _, p := range append(append([]string{}, m.Permissions...), m.HostPermissions...) {
		if broadHostPattern(p) {
			add("host:" + strings.ToLower(strings.TrimSpace(p)))
		}
	}
	for _, cs := range m.ContentScripts {
		for _, match := range cs.Matches {
			if broadHostPattern(match) {
				add("content_scripts:" + strings.ToLower(strings.TrimSpace(match)))
			}
		}
	}
	sort.Strings(broad)
	if len(broad) > 8 {
		broad = broad[:8]
	}
	return broad, true, false
}

// --- H09 JWT / Session Lab ---

// parseSetCookieAttrs splits a Set-Cookie header into name,
// value, and attribute map. Substring checks on the whole header
// are wrong: a cookie VALUE containing "secure" is not the Secure
// attribute.
func parseSetCookieAttrs(sc string) (name, value string, attrs map[string]string) {
	parts := strings.Split(sc, ";")
	if len(parts) > 0 {
		if k, v, ok := strings.Cut(strings.TrimSpace(parts[0]), "="); ok {
			name, value = strings.TrimSpace(k), strings.TrimSpace(v)
		} else {
			name = strings.TrimSpace(parts[0])
		}
	}
	attrs = map[string]string{}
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
	return name, value, attrs
}

// sessionCookieNamePack mirrors spec.SessionCookieName (pack does
// not import the bugclasses spec): segment match, anti-CSRF and
// analytics names excluded.
func sessionCookieNamePack(name string) bool {
	segs := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	for _, s := range segs {
		if s == "csrf" || s == "xsrf" {
			return false
		}
	}
	for _, s := range segs {
		switch s {
		case "session", "sess", "sid", "auth", "token", "jwt", "login", "sso", "remember":
			return true
		}
	}
	switch strings.ToLower(name) {
	case "phpsessid", "jsessionid", "aspsessionid", "connect.sid", "sessionid", "session_id":
		return true
	}
	return false
}

// jwtHeaderNote decodes a JWT-shaped value's header (never the
// payload, never the signature) and returns an identification
// note: alg plus kid/jku/x5u PRESENCE. Presence is surface, not
// proof the server accepts alg=none or a confused kid - that
// stays a manual own-token check. "" when not JWT-shaped.
func jwtHeaderNote(value string) string {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(parts[0]) < 8 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		// Tolerate padded base64url.
		padded := parts[0]
		for len(padded)%4 != 0 {
			padded += "="
		}
		raw, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return ""
		}
	}
	var hdr map[string]any
	if json.Unmarshal(raw, &hdr) != nil {
		return ""
	}
	alg, _ := hdr["alg"].(string)
	if alg == "" {
		return ""
	}
	note := "JWT header alg=" + alg
	for _, k := range []string{"kid", "jku", "x5u", "x5c"} {
		if _, ok := hdr[k]; ok {
			note += " " + k + "=present(value withheld)"
		}
	}
	if strings.EqualFold(alg, "none") {
		note += " (alg none on an ISSUED token - acceptance unproven, manual own-token check only)"
	}
	return note
}
