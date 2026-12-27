package twin

import (
	"net/http"
	"strings"
)

// NEXT30 share-link scope-creep seeds (dedicated hunter proof).
// NEXT27 seeded one creeping share token + one clean token; the
// dedicated hunter needs every angle seeded WITH its clean
// control, or a "confirmed" would have no control to pass:
//
//   - seeded-share-token: extra files/connectors in the share
//     response, an editable surface at /share/<tok>/edit, and
//     X-Share-Token replay grants the chat list, the OTHER chat
//     (102), the owner's file download and connectors.
//   - clean-token: shared title only, edit 403, token replay
//     grants nothing (the benign control for every angle).
//   - expired-share-token / revoked-share-token: still serve the
//     shared content (flag in body, HTTP 200) — the leak.
//   - clean-expired-token / clean-revoked-token: HTTP 410, no
//     content — the control.
//
// Seeded data only, loopback only. The write arm (POST edit)
// exists so the hunter's approve-gated write probe has a lab
// target; it mutates nothing (stateless echo of the seeded row).
const (
	shareSeededToken  = "seeded-share-token"
	shareCleanToken   = "clean-token"
	shareExpiredToken = "expired-share-token"
	shareRevokedToken = "revoked-share-token"
)

// shareTokenGrants reports whether the request carries the
// SEEDED creeping share token in any presentation the hunter
// replays (NEXT32: X-Share-Token header, share_token cookie,
// share_token query). The clean/expired/revoked tokens grant
// nothing beyond their own share URL in any presentation —
// that asymmetry is the hunter's control.
func shareTokenGrants(r *http.Request) bool {
	if r.Header.Get("X-Share-Token") == shareSeededToken {
		return true
	}
	if c, err := r.Cookie("share_token"); err == nil && c.Value == shareSeededToken {
		return true
	}
	return r.URL.Query().Get("share_token") == shareSeededToken
}

// handleShareEdit is the read-link -> write/edit surface:
// GET returns the editable row for the seeded token on the
// edit and settings suffixes (NEXT32: /edit se aage; manage/
// permissions stay refused even for the seeded token, so the
// hunter must discriminate suffixes, not assume), POST is
// the approve-gated write probe target (stateless). Clean
// and unknown tokens are refused on every suffix/method.
func (s *Server) handleShareEdit(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/share/")
	parts := strings.Split(rest, "/")
	token, suffix := parts[0], ""
	if len(parts) > 1 {
		suffix = parts[1]
	}
	if token != shareSeededToken || (suffix != "edit" && suffix != "settings") {
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, `{"chat":101,"title":"seeded chat","editable":true,"can_edit":true,"seeded":true}`)
	case http.MethodPost:
		writeJSON(w, http.StatusOK, `{"chat":101,"updated":true,"seeded":true}`)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, `{"error":"method not allowed","seeded":true}`)
	}
}

// handleFileDownload is the owner's file: session twin-a or the
// seeded share token (scope creep) reads it; guest, twin-b and
// clean-token replay are refused.
func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	if role(r) == "twin-a" || shareTokenGrants(r) {
		writeJSON(w, http.StatusOK, `{"id":201,"name":"seeded.txt","owner":"twin-a","seeded":true}`)
		return
	}
	if role(r) == "" {
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
}
