package tools

// NEXT150 Auth5 lab-login shapes (30 Dec 2026 IST).
// Shape = session sahi jagah jaane ka argv/config roop,
// value ki jagah hash-placeholder — asal cookie/token argv-
// echo/journal/report me kabhi nahi. jwt_tool token argv
// exposure named hai (file/stdin raasta tool me nahi mila,
// -rc/-rh argv hi hai). cewl authenticated crawl se shabd,
// credential brute-force kabhi nahi. zaproxy lab-local bind
// hi. Lab shape live/auth daava nahi, distinct +0.

import "strings"

// Auth5Tools is the lab-login five, hisaab 5 = proven +
// named-baki.
var Auth5Tools = []string{"kiterunner", "cewl", "zaproxy", "arjun", "jwt_tool"}

// Auth5LabShape returns the authenticated argv shape with a
// hash placeholder where the session would ride, plus the
// named exposure note. ok=false for non-Auth5 tools.
func Auth5LabShape(tool, base string) (argv []string, note string, ok bool) {
	base = strings.TrimSuffix(base, "/")
	switch tool {
	case "kiterunner":
		return []string{"kr", "scan", base, "-H", "Cookie: session=<hash-only>"}, "header flag shape; binary absent = named-baki", true
	case "cewl":
		return []string{"cewl", "-d", "1", "-m", "3", "-H", "Cookie:session=<hash-only>", base}, "authenticated crawl wordlist only; credential brute-force 0", true
	case "zaproxy":
		return []string{"zaproxy", "-daemon", "-host", "127.0.0.1", "-port", "0", "-config", "api.key=<hash-only>"}, "daemon lab-local bind hi, bahar bind 0; binary absent = named-baki", true
	case "arjun":
		return []string{"arjun", "-u", base, "--headers", "Cookie: session=<hash-only>"}, "fb3-authenticated-flow shape, scan cap 5 req/s; binary absent = named-baki", true
	case "jwt_tool":
		return []string{"jwt_tool", "-t", base, "-rc", "session=<hash-only>", "<jwt-hash-only>"}, "token argv me jata hai — process-list exposure named, file/stdin raasta tool me nahi", true
	}
	return nil, "", false
}

// Auth5JournalRow is one guest/session arm row, hash-only.
type Auth5JournalRow struct {
	Tool   string `json:"tool"`
	Arm    string `json:"arm"` // guest | session
	Status int    `json:"status"`
	Owner  bool   `json:"owner_shape"`
	Leak   bool   `json:"leak"`
}

// Auth5LeakScan reports whether secret appears in any
// surface text. Value itself is never returned/printed.
func Auth5LeakScan(secret string, surfaces ...string) bool {
	if secret == "" {
		return false
	}
	for _, s := range surfaces {
		if strings.Contains(s, secret) {
			return true
		}
	}
	return false
}
