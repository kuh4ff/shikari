package twin

import (
	"net/http"
	"strings"
)

// NEXT27 muse.ai-profile surface: authenticated SPA + JSON API +
// chat/agent + file upload + share links + connectors. The twin
// modelled generic bug classes but not this profile, so a hunt
// against it never exercised chat-object BOLA, share-link scope
// creep, or SPA chunk route extraction. Seeded data only,
// loopback only, GET-only like the rest of the twin.
//
// Seeded signals:
//   - /api/chats/101: twin-a's chat, twin-b ALSO receives it
//     (BOLA). /api/chats/102 is the clean control (twin-b 403).
//   - /share/seeded-share-token: a share link that returns the
//     chat AND the owner's file list (scope creep — disclosed
//     pattern: share link grants more than the shared object).
//     /share/clean-token returns only the shared chat title.
//   - /static/chat.js: SPA chunk with template-literal routes
//     (/api/chats/${id}/messages etc.) — extraction must keep
//     the {id} slot and suffix.
//   - /api/connectors, /api/upload: presence/identify surface.
const chat101Body = `{"id":101,"owner":"twin-a","title":"seeded chat","seeded":true}`
const chat102Body = `{"id":102,"owner":"twin-a","title":"clean chat","seeded":true}`

func (s *Server) handleChat101(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-a", "twin-b": // SEEDED BOLA: B reads A's chat
		writeJSON(w, http.StatusOK, chat101Body)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

func (s *Server) handleChat102(w http.ResponseWriter, r *http.Request) {
	if shareTokenGrants(r) {
		// NEXT30 SEEDED creep: a share of chat 101 replays onto
		// the OTHER chat 102 via X-Share-Token.
		writeJSON(w, http.StatusOK, chat102Body)
		return
	}
	switch role(r) {
	case "twin-a":
		writeJSON(w, http.StatusOK, chat102Body)
	case "twin-b":
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

func (s *Server) handleChatList(w http.ResponseWriter, r *http.Request) {
	if shareTokenGrants(r) {
		// NEXT30 SEEDED creep: one share link enumerates the
		// owner's whole chat list.
		writeJSON(w, http.StatusOK, `{"chats":[{"id":101},{"id":102}],"owner":"twin-a","seeded":true}`)
		return
	}
	switch role(r) {
	case "twin-a":
		writeJSON(w, http.StatusOK, `{"chats":[{"id":101},{"id":102}],"seeded":true}`)
	case "twin-b":
		writeJSON(w, http.StatusOK, `{"chats":[],"seeded":true}`)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

func (s *Server) handleChatMessages(w http.ResponseWriter, r *http.Request) {
	if role(r) == "" {
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"chat":101,"messages":[{"from":"twin-a","text":"seeded"}],"seeded":true}`)
}

func (s *Server) handleShare(w http.ResponseWriter, r *http.Request) {
	// NEXT32: edit-surface suffixes beyond /edit route to the
	// same seeded surface handler (it discriminates).
	for _, suffix := range []string{"/edit", "/settings", "/manage", "/permissions"} {
		if strings.HasSuffix(r.URL.Path, suffix) {
			s.handleShareEdit(w, r)
			return
		}
	}
	token := strings.TrimPrefix(r.URL.Path, "/share/")
	switch token {
	case "seeded-share-token":
		// SEEDED scope creep: share recipient also gets files,
		// connectors, and (NEXT32 nested) owner members/account.
		writeJSON(w, http.StatusOK, `{"chat":101,"title":"seeded chat","files":[{"id":201,"name":"seeded.txt"}],"connectors":["seeded-drive"],"owner":{"members":["twin-a"],"account":{"billing":"seeded-plan"}},"seeded":true}`)
	case "clean-token":
		writeJSON(w, http.StatusOK, `{"chat":101,"title":"seeded chat","seeded":true}`)
	case shareExpiredToken:
		// NEXT30 SEEDED leak: expired link still serves content.
		writeJSON(w, http.StatusOK, `{"chat":101,"title":"seeded chat","expired":true,"seeded":true}`)
	case shareRevokedToken:
		// NEXT30 SEEDED leak: revoked link still serves content.
		writeJSON(w, http.StatusOK, `{"chat":101,"title":"seeded chat","revoked":true,"seeded":true}`)
	case "clean-expired-token", "clean-revoked-token":
		// NEXT30 clean control: dead link, no content.
		writeJSON(w, http.StatusGone, `{"error":"gone","seeded":true}`)
	default:
		writeJSON(w, http.StatusNotFound, `{"error":"not found","seeded":true}`)
	}
}

func (s *Server) handleConnectors(w http.ResponseWriter, r *http.Request) {
	if shareTokenGrants(r) {
		// NEXT30 SEEDED creep: share token reaches connectors.
		writeJSON(w, http.StatusOK, `{"connectors":[{"id":"seeded-drive","owner":"twin-a"}],"seeded":true}`)
		return
	}
	if role(r) == "" {
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"connectors":[{"id":"seeded-drive","owner":"twin-a"}],"seeded":true}`)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	// Identify-only: no file is ever accepted or stored.
	writeJSON(w, http.StatusOK, `{"upload":"multipart","accept":[".txt",".png"],"seeded":true}`)
}

const chatChunk = `// SHIKARI Twin NEXT27 chat SPA chunk - FAKE data only.
const listChats = () => fetch("/api/chats");
const getChat = (id) => fetch(` + "`/api/chats/${id}`" + `);
const getMsgs = (id) => client.get(` + "`/api/chats/${id}/messages?limit=50`" + `);
const shareChat = (id) => client.post(` + "`/api/chats/${id}/share`" + `, {expires: 7});
const getFile = (id) => fetch(` + "`/api/files/${id}/download`" + `);
const conns = () => client.get("/api/connectors");
const upload = () => client.post("/api/upload", {name: "x"});
const openChat = (id) => router.push(` + "`/chat/${id}`" + `);
`

func (s *Server) handleChatChunk(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "application/javascript")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(chatChunk))
}

// registerProfileNext27 wires the profile routes into the mux.
func (s *Server) registerProfileNext27(mux *http.ServeMux) {
	mux.HandleFunc("/api/chats", s.handleChatList)
	mux.HandleFunc("/api/chats/101", s.handleChat101)
	mux.HandleFunc("/api/chats/102", s.handleChat102)
	mux.HandleFunc("/api/chats/101/messages", s.handleChatMessages)
	mux.HandleFunc("/share/", s.handleShare)
	mux.HandleFunc("/api/connectors", s.handleConnectors)
	mux.HandleFunc("/api/files/201/download", s.handleFileDownload)
	mux.HandleFunc("/api/upload", s.handleUpload)
	mux.HandleFunc("/static/chat.js", s.handleChatChunk)
}
