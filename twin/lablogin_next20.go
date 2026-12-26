package twin

// NEXT20: twin lab login. Pehle twin par login page hi nahi tha
// (/api/login deliberately unseeded), isliye `shikari auth
// capture` ka poora chain - Chrome khule, user login kare, CDP
// HttpOnly cookie + storage token padhe, session store ho,
// hunt/IDOR use kare - lab me kabhi end-to-end prove hi nahi
// ho sakta tha. /lab-login wohi gap band karta hai: seeded
// lab-only accounts, HttpOnly session cookie + localStorage
// access token, bilkul real app jaisa shape. Route jaan-boojh
// kar /lab-login hai, /api/login nahi, taaki BC03/PSW14
// brute-force seeds trigger na hon (plan/39 §3). Root page se
// linked nahi hai - discovery inventory me nahi aata.

import (
	"fmt"
	"net/http"
	"strings"
)

// LabLoginPath is the twin's browser-login page.
const LabLoginPath = "/lab-login"

// LabAccounts are the seeded lab-only logins: username ->
// twin role. Password is the username itself (lab only, printed
// on the page - seeded data, koi real credential nahi).
var LabAccounts = map[string]string{
	"twin-a": "twin-a",
	"twin-b": "twin-b",
	"twin-c": "twin-c",
	"twin-d": "twin-d",
}

func (s *Server) handleLabLogin(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	// Lab page inline script (localStorage token seed) needs
	// unsafe-inline; twin CSP default-src 'self' blocked it and
	// capture saw cookies but no token (NEXT20 E2E caught it).
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'")
	notCacheable(w)
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, `{"error":"bad form","seeded":true}`)
			return
		}
		user := strings.TrimSpace(r.FormValue("username"))
		pass := r.FormValue("password")
		role, ok := LabAccounts[user]
		if !ok || pass != user {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(labLoginPage("login failed - seeded lab accounts only (twin-a/twin-b, password = username)")))
			return
		}
		// HttpOnly session cookie - document.cookie ise nahi
		// padh sakta, CDP Network.getCookies padhta hai. Yehi
		// auth-capture ka asal proof hai.
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookie,
			Value:    role,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   3600,
		})
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		// localStorage access token (SPA shape) + refresh decoy:
		// capture ko access_token chunna hai, refresh nahi.
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>twin lab</title></head><body>
<p id="who">logged in as %s (seeded lab account)</p>
<script>
localStorage.setItem("access_token", "lab-access-%s");
localStorage.setItem("refresh_token", "lab-refresh-%s");
</script></body></html>`, role, role, role)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(labLoginPage("")))
}

func labLoginPage(msg string) string {
	errHTML := ""
	if msg != "" {
		errHTML = `<p id="err">` + msg + `</p>`
	}
	return `<!doctype html><html><head><title>twin lab login</title></head><body>
<h1>SHIKARI Twin lab login (seeded data only)</h1>
<p>Lab accounts: twin-a / twin-b (password = username). No real data.</p>` + errHTML + `
<form method="POST" action="/lab-login">
<label>Username <input name="username" autocomplete="username"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Log in</button>
</form></body></html>`
}
