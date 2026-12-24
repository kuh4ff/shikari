package discovery

import (
	"strings"
	"testing"
)

// plan/29 §3: ports.json must say explicitly whether a real scan
// happened. The old file listed web_ports_forwarded with no
// qualifier, which read as if the ports had been verified open.
func TestPortsDocNotScanned(t *testing.T) {
	doc := portsDoc("kuashal.tech", nil, []ToolStatus{
		{Tool: "naabu", Found: false, Ran: false, Note: "binary not on PATH"},
		{Tool: "nmap", Found: false, Ran: false, Note: "binary not on PATH"},
	})
	if doc["scanned"] != false {
		t.Fatalf("want scanned=false with no scanner tools, got %v", doc["scanned"])
	}
	note, _ := doc["note"].(string)
	if !strings.Contains(note, "ASSUMED, not scanned") {
		t.Fatalf("want note to label forwarded ports ASSUMED, got %q", note)
	}
}

func TestPortsDocScanned(t *testing.T) {
	doc := portsDoc("kuashal.tech",
		[]PortResult{{Host: "kuashal.tech", Port: 443, Service: "https"}},
		[]ToolStatus{{Tool: "naabu", Found: true, Ran: true, Note: "ran OK"}})
	if doc["scanned"] != true {
		t.Fatalf("want scanned=true when a scanner ran, got %v", doc["scanned"])
	}
	if note, _ := doc["note"].(string); note != "" {
		t.Fatalf("want empty note when scanned, got %q", note)
	}
}
