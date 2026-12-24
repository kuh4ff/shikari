package intercept

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// recordOne is the recorder-test helper: Record one request and
// return the record. raw may be nil (replay-from-disk shape).
func recordOne(t *testing.T, rec *Recorder, req *http.Request, rawBody []byte, resp *ResponseSummary) *RecordedRequest {
	t.Helper()
	raw := &RawRequest{
		Method:      req.Method,
		URL:         req.URL.String(),
		Headers:     req.Header.Clone(),
		Cookies:     req.Cookies(),
		Body:        append([]byte(nil), rawBody...),
		ContentType: req.Header.Get("Content-Type"),
	}
	return rec.Record(req, rawBody, raw, resp, nil)
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("unmarshal JSONL line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestRecorderAllMethods(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close()

	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
	for _, m := range methods {
		req := httptest.NewRequest(m, "http://127.0.0.1:8080/api/item?id=42", nil)
		recordOne(t, rec, req, nil, &ResponseSummary{Status: 200, LengthBytes: 12})
	}
	if got := rec.Count(); got != len(methods) {
		t.Fatalf("Count() = %d, want %d", got, len(methods))
	}
	for i, e := range rec.Entries() {
		if e.Request.Method != methods[i] {
			t.Errorf("entry %d method = %q, want %q", i, e.Request.Method, methods[i])
		}
		if got := e.Request.ParamClasses["id"]; got != "id-like" {
			t.Errorf("entry %d: ParamClasses[id] = %q, want id-like (?id=42)", i, got)
		}
	}
}

func TestRecorderJSONBodyRedaction(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	body := `{"user_id": 123, "password": "hunter2-live", "note": "hello world"}`
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r := recordOne(t, rec, req, []byte(body), &ResponseSummary{Status: 200})

	if r.Body.Kind != "json" {
		t.Fatalf("Body.Kind = %q, want json", r.Body.Kind)
	}
	if got := r.Body.JSON["password"]; got != "[REDACTED:password]" {
		t.Errorf("JSON password = %v, want [REDACTED:password]", got)
	}
	if got := r.Body.JSON["user_id"]; got != float64(123) {
		t.Errorf("JSON user_id = %v, want 123 (non-secret values are kept)", got)
	}
	if got := r.Body.JSON["note"]; got != "hello world" {
		t.Errorf("JSON note = %v, want hello world", got)
	}
	if r.ParamClasses["user_id"] != "id-like" {
		t.Errorf("ParamClasses[user_id] = %q, want id-like", r.ParamClasses["user_id"])
	}
	if !r.StateChanging {
		t.Error("POST must be StateChanging")
	}
	_ = rec.Close()
	lines := readJSONL(t, filepath.Join(dir, "requests.jsonl"))
	if len(lines) != 1 {
		t.Fatalf("requests.jsonl lines = %d, want 1", len(lines))
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if strings.Contains(string(raw), "hunter2-live") {
		t.Error("requests.jsonl contains the live password value")
	}
}

func TestRecorderFormBodyRedaction(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	body := "username=alice&api_key=sk-live-123456&comment=hello+world"
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/form", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r := recordOne(t, rec, req, []byte(body), &ResponseSummary{Status: 200})
	if r.Body.Kind != "form" {
		t.Fatalf("Body.Kind = %q, want form", r.Body.Kind)
	}
	if got := r.Body.Form["api_key"]; len(got) != 1 || got[0] != "[REDACTED:api-key]" {
		t.Errorf("Form api_key = %v, want [REDACTED:api-key]", got)
	}
	if got := r.Body.Form["username"]; len(got) != 1 || got[0] != "alice" {
		t.Errorf("Form username = %v, want alice", got)
	}
	if strings.Contains(r.BodyRaw, "sk-live-123456") {
		t.Error("BodyRaw contains the live api key")
	}
	_ = rec.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if strings.Contains(string(raw), "sk-live-123456") {
		t.Error("requests.jsonl contains the live api key")
	}
}

func TestRecorderMultipartFileContentNeverStored(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("upload", "report.pdf")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write([]byte("SECRET-FILE-CONTENT-12345")); err != nil {
		t.Fatalf("write file part: %v", err)
	}
	if err := mw.WriteField("title", "quarterly report"); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	r := recordOne(t, rec, req, buf.Bytes(), &ResponseSummary{Status: 200})
	if r.Body.Kind != "multipart" {
		t.Fatalf("Body.Kind = %q, want multipart", r.Body.Kind)
	}
	if len(r.Body.Parts) != 2 {
		t.Fatalf("Parts = %d, want 2 (file + text field)", len(r.Body.Parts))
	}
	var filePart *MultipartPart
	for i := range r.Body.Parts {
		if r.Body.Parts[i].Filename == "report.pdf" {
			filePart = &r.Body.Parts[i]
		}
	}
	if filePart == nil {
		t.Fatal("no part with filename report.pdf")
	}
	if filePart.Size != int64(len("SECRET-FILE-CONTENT-12345")) {
		t.Errorf("file part Size = %d, want %d", filePart.Size, len("SECRET-FILE-CONTENT-12345"))
	}
	if r.ParamClasses["upload"] != "file" {
		t.Errorf("ParamClasses[upload] = %q, want file", r.ParamClasses["upload"])
	}
	_ = rec.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if strings.Contains(string(raw), "SECRET-FILE-CONTENT-12345") {
		t.Error("requests.jsonl contains multipart file CONTENT (only metadata may be stored)")
	}
}

func TestRecorderEmptyBodyAndAuthTypes(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	// Plain GET, no auth.
	req := httptest.NewRequest("GET", "http://127.0.0.1:8080/search?q=hi", nil)
	r := recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if r.Body.Kind != "empty" {
		t.Errorf("GET Body.Kind = %q, want empty", r.Body.Kind)
	}
	if r.AuthType != "none" {
		t.Errorf("AuthType = %q, want none", r.AuthType)
	}
	if r.StateChanging {
		t.Error("plain GET must not be StateChanging")
	}
	if r.AuthRequired {
		t.Error("plain GET with 200 must not be AuthRequired")
	}
	// GET to a delete-hinted path IS state-changing (hint list).
	req = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/delete?id=7", nil)
	r = recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if !r.StateChanging {
		t.Error("GET /api/delete must be StateChanging (path hint)")
	}
	// Bearer auth.
	req = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/me", nil)
	req.Header.Set("Authorization", "Bearer tok_live_456")
	r = recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if r.AuthType != "bearer" {
		t.Errorf("AuthType = %q, want bearer", r.AuthType)
	}
	if !r.AuthRequired {
		t.Error("bearer request must be AuthRequired")
	}
	if got := r.Headers["Authorization"]; got != "[REDACTED:auth]" {
		t.Errorf("Headers[Authorization] = %q, want [REDACTED:auth]", got)
	}
	// Cookie auth.
	req = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/me", nil)
	req.Header.Set("Cookie", "session=abc123live; theme=dark")
	r = recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if r.AuthType != "cookie" {
		t.Errorf("AuthType = %q, want cookie", r.AuthType)
	}
	if got := r.Cookies["session"]; got != "[REDACTED:session]" {
		t.Errorf("Cookies[session] = %q, want [REDACTED:session]", got)
	}
	if got := r.Cookies["theme"]; got != "[REDACTED:cookie]" {
		t.Errorf("Cookies[theme] = %q, want [REDACTED:cookie]", got)
	}
	// A 401 response upgrades AuthRequired even without auth.
	req = httptest.NewRequest("GET", "http://127.0.0.1:8080/api/me", nil)
	r = recordOne(t, rec, req, nil, &ResponseSummary{Status: 401})
	if !r.AuthRequired {
		t.Error("401 response must set AuthRequired")
	}
	_ = rec.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	for _, live := range []string{"tok_live_456", "abc123live"} {
		if strings.Contains(string(raw), live) {
			t.Errorf("requests.jsonl contains live value %q", live)
		}
	}
}

func TestRecorderQueryRedactionAndID(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	req := httptest.NewRequest("GET", "http://127.0.0.1:8080/search?q=hi&token=live-token-999", nil)
	r := recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if got := r.Query["token"]; len(got) != 1 || got[0] != "[REDACTED:token]" {
		t.Errorf("Query[token] = %v, want [REDACTED:token]", got)
	}
	if strings.Contains(r.URL, "live-token-999") {
		t.Errorf("rebuilt URL leaks the live token: %s", r.URL)
	}
	if r.ID != "req-20261201-000000-abcd-000001" {
		t.Errorf("ID = %q, want req-20261201-000000-abcd-000001", r.ID)
	}
	if r.SessionID != "20261201-000000-abcd" {
		t.Errorf("SessionID = %q", r.SessionID)
	}
	_ = rec.Close()
}

func TestRecorderEnumClassification(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	colors := []string{"red", "green", "blue"}
	var last *RecordedRequest
	for _, c := range colors {
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/items?color="+c, nil)
		last = recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	}
	if got := last.ParamClasses["color"]; got != "enum" {
		t.Errorf("3 distinct colors: ParamClasses[color] = %q, want enum", got)
	}
	// 6 more distinct values (9 total) — past the enum
	// threshold of 8, so the class must drop.
	for _, c := range []string{"yellow", "purple", "orange", "pink", "black", "white"} {
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/items?color="+c, nil)
		last = recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	}
	if got := last.ParamClasses["color"]; got == "enum" {
		t.Errorf("9 distinct colors: ParamClasses[color] still enum, want non-enum")
	}
	if got := rec.ParamValueCounts()["color"]; got != 9 {
		t.Errorf("ParamValueCounts[color] = %d, want 9 (capped)", got)
	}
	_ = rec.Close()
}

func TestRecorderSessionFile(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd:acct1")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	req := httptest.NewRequest("GET", "http://example.com/api/me", nil)
	req.Header.Set("Cookie", "session=live-session-value-1")
	req.Header.Set("Authorization", "Bearer live-bearer-value-1")
	recordOne(t, rec, req, nil, &ResponseSummary{Status: 200})
	if err := rec.WriteSessionFile("acct1"); err != nil {
		t.Fatalf("WriteSessionFile: %v", err)
	}
	path := filepath.Join(dir, "sessions", "acct1.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("session file missing: %v", err)
	}
	// The 0600 check runs only off Windows: on Windows,
	// os.WriteFile(path, data, 0600) does not enforce Unix
	// permission bits and Go reports mode 0666, so the
	// assertion is Windows-invalid (production still requests
	// 0600 at write time in recorder.go). The session-file
	// content checks below still run on every OS.
	if runtime.GOOS != "windows" {
		if info.Mode().Perm() != 0o600 {
			t.Errorf("session file mode = %o, want 0600", info.Mode().Perm())
		}
	}
	data, _ := os.ReadFile(path)
	var sf SessionFile
	if err := json.Unmarshal(data, &sf); err != nil {
		t.Fatalf("unmarshal session file: %v", err)
	}
	if sf.Account != "acct1" {
		t.Errorf("SessionFile.Account = %q, want acct1", sf.Account)
	}
	host, ok := sf.Hosts["example.com"]
	if !ok {
		t.Fatal("session file has no example.com host")
	}
	if got := host.Cookies["session"]; got != "live-session-value-1" {
		t.Errorf("session cookie = %q, want the LIVE value (this is the one place live values are stored)", got)
	}
	if got := host.Headers["Authorization"]; got != "Bearer live-bearer-value-1" {
		t.Errorf("session Authorization = %q, want the live value", got)
	}
	// And the JSONL still must not hold those live values.
	_ = rec.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	for _, live := range []string{"live-session-value-1", "live-bearer-value-1"} {
		if strings.Contains(string(raw), live) {
			t.Errorf("requests.jsonl contains live value %q", live)
		}
	}
}
