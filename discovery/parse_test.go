package discovery

import "testing"

func TestParseNaabuJSON(t *testing.T) {
	data := []byte(`{"host":"kuashal.tech","ip":"76.76.21.21","port":443,"scheme":"https"}` + "\n" +
		`{"host":"kuashal.tech","ip":"76.76.21.21","port":80,"scheme":"http"}` + "\n")
	got, err := ParseNaabuJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Port != 443 || got[0].Service != "https" {
		t.Fatalf("unexpected: %+v", got)
	}
	if _, err := ParseNaabuJSON([]byte(``)); err != nil {
		t.Fatalf("empty input must not error: %v", err)
	}
}

func TestParseNmapGrepable(t *testing.T) {
	data := []byte("Host: 76.76.21.21 ()\tPorts: 80/open/tcp//http///, 443/open/tcp//https///, 22/filtered/tcp//ssh///\n")
	got, err := ParseNmapGrepable(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 open ports, got %+v", got)
	}
	if got[1].Port != 443 || got[1].Service != "https" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestParseSubfinderJSONL(t *testing.T) {
	data := []byte(`{"host":"api.kuashal.tech","ip":"76.76.21.21","source":"crtsh"}` + "\n" +
		`{"host":"api.kuashal.tech","ip":"76.76.21.21","source":"certspotter"}` + "\n" +
		`{"host":"www.kuashal.tech","ip":"76.76.21.21","source":"crtsh"}` + "\n")
	got, err := ParseSubfinderJSONL(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 unique hosts, got %v", got)
	}
}

func TestParseDNSXJSON(t *testing.T) {
	data := []byte(`{"host":"api.kuashal.tech","a":["76.76.21.21"],"status_code":200}` + "\n")
	got, err := ParseDNSXJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].A) != 1 || got[0].A[0] != "76.76.21.21" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestParseHttpxJSONL(t *testing.T) {
	data := []byte(`{"url":"https://kuashal.tech","host":"kuashal.tech","status_code":200,"title":"Escrower","tech":["Next.js"]}` + "\n")
	got, err := ParseHttpxJSONL(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].StatusCode != 200 || got[0].Title != "Escrower" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestParseKatanaJSONL(t *testing.T) {
	data := []byte(`{"timestamp":"2026-11-22T00:00:00Z","request":{"method":"GET","url":"https://kuashal.tech/api/deals"},"response":{"status_code":200}}` + "\n" +
		`{"timestamp":"2026-11-22T00:00:01Z","request":{"method":"GET","url":"https://kuashal.tech/api/deals"},"response":{"status_code":200}}` + "\n")
	got, err := ParseKatanaJSONL(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "https://kuashal.tech/api/deals" {
		t.Fatalf("want 1 unique URL, got %v", got)
	}
}

func TestParsersRejectBadJSON(t *testing.T) {
	if _, err := ParseNaabuJSON([]byte("{not json")); err == nil {
		t.Fatal("naabu parser must reject bad JSON")
	}
	if _, err := ParseSubfinderJSONL([]byte("{not json")); err == nil {
		t.Fatal("subfinder parser must reject bad JSON")
	}
}
