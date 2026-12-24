package discovery

// Pure parsers for external recon tools (Wave 1).
// Every parser is a pure function over bytes, so it is tested with
// fixtures and needs no network and no installed tool.
// Formats (documented from the tools' own -json output):
//   naabu -json      : JSON lines {"host","ip","port","scheme"}
//   nmap -oG         : "Host: <ip> ()\tPorts: 80/open/tcp//http///, ..."
//   subfinder -json  : JSON lines {"host","ip","source"}
//   dnsx -json       : JSON lines {"host","a":[...],"aaaa":[...],"cname":[...]}
//   httpx -json      : JSON lines {"url","host","status_code","title","tech"}
//   katana -jsonl    : JSON lines {"request":{"method","url"},"response":{...}}
import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ParseNaabuJSON parses naabu -json output (one object per line, or a
// single JSON array).
func ParseNaabuJSON(data []byte) ([]PortResult, error) {
	var out []PortResult
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return out, nil
	}
	if trimmed[0] == '[' {
		var arr []struct {
			Host     string `json:"host"`
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Scheme   string `json:"scheme"`
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, err
		}
		for _, r := range arr {
			host := strings.ToLower(strings.TrimSpace(r.Host))
			if host == "" {
				host = strings.ToLower(strings.TrimSpace(r.IP))
			}
			// batch07: live naabu JSON is {ip,port,protocol,tls}
			// -- no host/scheme; validate port, dedupe below.
			svc := r.Scheme
			if svc == "" {
				svc = r.Protocol
			}
			if host != "" && r.Port >= 1 && r.Port <= 65535 {
				out = append(out, PortResult{Host: host, Port: r.Port, Service: svc})
			}
		}
		return dedupePortResults(out), nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Host     string `json:"host"`
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Scheme   string `json:"scheme"`
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("naabu line %q: %w", line, err)
		}
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			host = strings.ToLower(strings.TrimSpace(r.IP))
		}
		svc := r.Scheme
		if svc == "" {
			svc = r.Protocol
		}
		if host != "" && r.Port >= 1 && r.Port <= 65535 {
			out = append(out, PortResult{Host: host, Port: r.Port, Service: svc})
		}
	}
	return dedupePortResults(out), sc.Err()
}

func dedupePortResults(in []PortResult) []PortResult {
	seen := map[string]bool{}
	var out []PortResult
	for _, r := range in {
		k := r.Host + ":" + strconv.Itoa(r.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

var nmapPortsRe = regexp.MustCompile(`Ports:\s*(.*)$`)

// ParseNmapGrepable parses `nmap -oG` output.
func ParseNmapGrepable(data []byte) ([]PortResult, error) {
	var out []PortResult
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Host:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		host := fields[1]
		m := nmapPortsRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, spec := range strings.Split(m[1], ",") {
			parts := strings.Split(strings.TrimSpace(spec), "/")
			if len(parts) < 5 || parts[1] != "open" {
				continue
			}
			port, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil {
				continue
			}
			out = append(out, PortResult{Host: host, Port: port, Service: parts[4]})
		}
	}
	return out, sc.Err()
}

// ParseSubfinderJSONL parses subfinder -json output.
func ParseSubfinderJSONL(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("subfinder line %q: %w", line, err)
		}
		// batch06: subfinder hosts may be wildcard names
		// ("*.api.example.com") or mixed-case. The literal
		// "*." name must never reach dnsx/httpx; the
		// wildcard parent is the probe target.
		host := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.Host, ".")))
		host = strings.TrimPrefix(host, "*.")
		if host != "" && host != "*" && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out, sc.Err()
}

// DNSRecord is one dnsx -json record.
type DNSRecord struct {
	Host  string   `json:"host"`
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	CNAME []string `json:"cname"`
}

// ParseDNSXJSON parses dnsx -json output.
func ParseDNSXJSON(data []byte) ([]DNSRecord, error) {
	var out []DNSRecord
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r DNSRecord
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("dnsx line %q: %w", line, err)
		}
		r.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if r.Host != "" && !seen[r.Host] {
			seen[r.Host] = true
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

// HttpxRecord is one httpx -json record.
type HttpxRecord struct {
	URL        string   `json:"url"`
	Host       string   `json:"host"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Tech       []string `json:"tech"`
	// phase374: fields httpx already emits with -cl/-location/-ws
	// were dropped, so soft-404 calibration and redirect targets
	// were invisible downstream.
	ContentLength int    `json:"content_length,omitempty"`
	Location      string `json:"location,omitempty"`
	WebServer     string `json:"webserver,omitempty"`
	Failed        bool   `json:"failed,omitempty"`
}

// ParseHttpxJSONL parses httpx -json output.
func ParseHttpxJSONL(data []byte) ([]HttpxRecord, error) {
	var out []HttpxRecord
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r HttpxRecord
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("httpx line %q: %w", line, err)
		}
		r.Host = strings.ToLower(strings.TrimSpace(r.Host))
		if r.URL != "" && !seen[r.URL] {
			seen[r.URL] = true
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

// ParseKatanaJSONL parses katana -jsonl output, returning crawled URLs.
func ParseKatanaJSONL(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Request struct {
				Method   string `json:"method"`
				URL      string `json:"url"`
				Endpoint string `json:"endpoint"`
			} `json:"request"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("katana line %q: %w", line, err)
		}
		// batch08 live lab: katana v1.8 JSONL nests the URL as
		// request.endpoint, not request.url -- the old parser
		// returned 0 URLs from every real crawl.
		u := r.Request.URL
		if u == "" {
			u = r.Request.Endpoint
		}
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, sc.Err()
}

// KatanaRecord is one katana JSONL record with method preserved
// (wave9: method was dropped, every endpoint became GET).
type KatanaRecord struct {
	Method string
	URL    string
}

func ParseKatanaRecords(data []byte) ([]KatanaRecord, error) {
	var out []KatanaRecord
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Request struct {
				Method   string `json:"method"`
				URL      string `json:"url"`
				Endpoint string `json:"endpoint"`
			} `json:"request"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("katana line %q: %w", line, err)
		}
		m := strings.ToUpper(strings.TrimSpace(r.Request.Method))
		if m == "" {
			m = "GET"
		}
		u := r.Request.URL
		if u == "" {
			u = r.Request.Endpoint // batch08: katana v1.8 field
		}
		k := m + " " + u
		if u != "" && !seen[k] {
			seen[k] = true
			out = append(out, KatanaRecord{Method: m, URL: u})
		}
	}
	return out, sc.Err()
}
