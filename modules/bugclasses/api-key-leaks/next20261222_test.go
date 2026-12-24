package apikeyleaks

import "testing"

// next20261222: 0.147 confirmed len 19-20 openai-sk fragments.
// Short, embedded-in-identifier, and low-entropy sk- shapes must
// never confirm; a full-length high-entropy key still must.
func TestNextAPIKeyLengthContextGate(t *testing.T) {
	// Short fragment: no hit at all (regex floor) or unknown.
	for _, h := range scanKeys(`const k = "sk-AbCdEfGhIjKlMnOpQr";`) {
		if h.Class == "privileged" {
			t.Fatalf("short sk- fragment privileged: %+v", h)
		}
	}
	// Embedded in a longer identifier (task-...): not a key.
	long := "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv2Wx3Yz4"
	if hits := scanKeys(`const task-` + long + ` = 1;`); len(hits) != 0 {
		t.Fatalf("identifier-embedded sk- must not hit: %+v", hits)
	}
	// Classifier length gate directly.
	if class, _ := classifySecret("openai-sk", "sk-AbCdEfGhIjKlMnOp", ""); class == "privileged" {
		t.Fatal("short sk- classified privileged")
	}
	// Full-length legacy + proj shapes stay privileged.
	if class, _ := classifySecret("openai-sk", "sk-"+long, "openai api key"); class != "privileged" {
		t.Fatalf("full sk- class %q, want privileged", class)
	}
	hits := scanKeys(`const k = "sk-proj-` + long + long + `";`)
	if len(hits) != 1 || hits[0].Class != "privileged" {
		t.Fatalf("sk-proj- full key: %+v", hits)
	}
	if !secretControlOK() {
		t.Fatal("controls must stay non-privileged")
	}
}
