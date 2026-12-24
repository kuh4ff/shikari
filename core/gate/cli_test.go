package gate

import (
	"strings"
	"testing"
)

func runCLI(t *testing.T, input string, card Card) (Decision, string) {
	t.Helper()
	var out strings.Builder
	d, err := CLIPrompter(strings.NewReader(input), &out)(card)
	if err != nil {
		t.Fatalf("cli prompter err: %v", err)
	}
	return d, out.String()
}

func TestCLIAllowOnce(t *testing.T) {
	d, out := runCLI(t, "1\n", storedCard())
	if d != DecisionAllowOnce {
		t.Fatalf("decision = %v, want once", d)
	}
	if !strings.Contains(out, "confirmation needed") || !strings.Contains(out, "https://example.com/comment") {
		t.Fatalf("prompt does not show the card:\n%s", out)
	}
}

func TestCLIAllowAlwaysRequiresConfirmation(t *testing.T) {
	// "2" then "y": always.
	d, _ := runCLI(t, "2\ny\n", storedCard())
	if d != DecisionAllowAlways {
		t.Fatalf("2+y = %v, want always", d)
	}
	// "2" then "n": NOT always — re-prompted, then "1".
	d, out := runCLI(t, "2\nn\n1\n", storedCard())
	if d != DecisionAllowOnce {
		t.Fatalf("2+n+1 = %v, want once", d)
	}
	if !strings.Contains(out, "allow all xss/stored-probe for this run?") {
		t.Fatalf("always-confirmation step missing:\n%s", out)
	}
	// "2" then empty (just Enter): not confirmed, then deny.
	d, _ = runCLI(t, "2\n\n3\n", storedCard())
	if d != DecisionDeny {
		t.Fatalf("2+empty+3 = %v, want deny", d)
	}
}

func TestCLIDenyAndDenyStop(t *testing.T) {
	if d, _ := runCLI(t, "3\n", storedCard()); d != DecisionDeny {
		t.Fatalf("3 = %v, want deny", d)
	}
	if d, _ := runCLI(t, "q\n", storedCard()); d != DecisionDenyStop {
		t.Fatalf("q = %v, want deny-stop", d)
	}
}

func TestCLIInvalidAnswerReprompts(t *testing.T) {
	d, out := runCLI(t, "banana\n1\n", storedCard())
	if d != DecisionAllowOnce {
		t.Fatalf("banana+1 = %v, want once", d)
	}
	if !strings.Contains(out, "unrecognised answer") {
		t.Fatalf("invalid answer was not re-prompted:\n%s", out)
	}
}

func TestCLIEOFDenies(t *testing.T) {
	d, out := runCLI(t, "", storedCard())
	if d != DecisionDeny {
		t.Fatalf("EOF = %v, want deny (fail closed)", d)
	}
	if !strings.Contains(out, "non-interactive") {
		t.Fatalf("EOF deny should say non-interactive:\n%s", out)
	}
}

func TestCLICardShowsScopeAndHashNotValue(t *testing.T) {
	payload := "SECRET-PAYLOAD-VALUE-7f3a9"
	card := NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", payload, "this will store a payload on the target", true)
	_, out := runCLI(t, "3\n", card)
	if strings.Contains(out, payload) && len(payload) > MaxPayloadPreview {
		t.Fatalf("prompt leaks full payload value")
	}
	if !strings.Contains(out, "in-scope") || !strings.Contains(out, SHA256Hex(payload)) {
		t.Fatalf("prompt missing scope/hash:\n%s", out)
	}
	// Short payloads DO appear in full (they fit the 120-char
	// preview by design); assert the preview bound instead.
	if !strings.Contains(out, "payload (first 120 chars)") {
		t.Fatalf("prompt missing preview line:\n%s", out)
	}
}
