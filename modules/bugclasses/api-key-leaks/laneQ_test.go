package apikeyleaks

import "testing"

// Lane Q pin: short sk- fragment (0.147 len19/20 FP) kabhi
// privileged nahi; full-length high-entropy hi privileged.
func TestLaneQOpenAIShortFragmentNeverPrivileged(t *testing.T) {
	for _, v := range []string{"sk-abc123def456ghi7", "sk-abc123def456ghi78", "sk-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0"} {
		if class, _ := classifySecret("openai-sk", v, "const k ="); class == "privileged" {
			t.Errorf("len %d fragment classified privileged", len(v))
		}
	}
	full := "sk-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv2Wx4Yz6Ab8Cd0Ef2"
	if class, _ := classifySecret("openai-sk", full, "const k ="); class != "privileged" {
		t.Errorf("full-length high-entropy sk- want privileged, got %s", class)
	}
}
