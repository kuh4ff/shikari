package discovery

import "testing"

// Exploit choke har raasta: every exploit-class tool gated
// payloads/auto/empty needs exact per-run exploit approval;
// its own proper approve class governs instead.
func TestAuditBackendExploitChoke(t *testing.T) {
	payloads := map[string]bool{"payloads": true}
	for _, tool := range []string{
		"sqlmap", "ghauri", "commix", "metasploit", "msfconsole",
		"xsser", "hydra", "hashcat", "john", "zaproxy", "swaks",
	} {
		for _, gate := range []string{"approve:payloads", "auto", ""} {
			if !exploitChokeBlocks(tool, gate, payloads, true) {
				t.Errorf("%s gate=%q payloads-only must block", tool, gate)
			}
		}
		if exploitChokeBlocks(tool, "approve:payloads",
			map[string]bool{"payloads": true, "exploit": true}, true) {
			t.Errorf("%s exact exploit+confirmed must pass choke", tool)
		}
		if !exploitChokeBlocks(tool, "approve:payloads",
			map[string]bool{"exploit": true}, false) {
			t.Errorf("%s exploit token without per-run confirm must block", tool)
		}
	}
	// Proper classes govern: bruteforce/offline-crack/mail-send
	// flows are decided by their exact class check, not exploit.
	for _, tc := range []struct{ tool, gate string }{
		{"hydra", "approve:bruteforce"},
		{"hashcat", "approve:offline-crack"},
		{"swaks", "approve:mail-send"},
		{"xsser", "approve:exploit"},
	} {
		if exploitChokeBlocks(tc.tool, tc.gate, payloads, true) {
			t.Errorf("%s gate=%q proper class must not be exploit-choked", tc.tool, tc.gate)
		}
	}
	if exploitChokeBlocks("nuclei", "approve:payloads", payloads, true) {
		t.Error("non-exploit tool must not be choked")
	}
}
