// Package ai implements the SHIKARI AI Layer (L20–L22, AI 9.0).
// The AI layer is a deterministic, offline, advisory rule engine.
// It never sends requests, never sets severity, and is OFF by
// default (config/ai.yaml). See plan/06-AI-LAYER.md and
// plan/17-WAVE6-PLAN.md.
package ai

import (
	"regexp"
	"strings"

	"shikari/core"
)

var injectionRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore (all |the |previous |prior )?(instructions|prompts|rules)`),
	regexp.MustCompile(`(?i)you are now (a|an|the)`),
	regexp.MustCompile(`(?i)disregard (all )?(previous|above|prior)`),
	regexp.MustCompile(`(?i)system prompt`),
	regexp.MustCompile(`(?i)<\|[^|]+\|>`),
	regexp.MustCompile("(?i)```\\s*(tool|function|system)"),
}

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?i)(api[_-]?key|password|secret|bearer)\s*[:=]\s*["'][^"']{8,}["']`),
}

// Scan checks text for prompt injection and secrets.
// It returns the cleaned text and whether anything was blocked.
// Blocked content is replaced, never silently dropped.
func Scan(text string) (clean string, blocked bool) {
	clean = text
	for _, re := range injectionRes {
		if re.MatchString(clean) {
			clean = re.ReplaceAllString(clean, "[blocked by AI Firewall: injection]")
			blocked = true
		}
	}
	for _, re := range secretRes {
		if re.MatchString(clean) {
			clean = re.ReplaceAllString(clean, "[blocked by AI Firewall: secret]")
			blocked = true
		}
	}
	// core.Redact is the second line of defence for anything shaped
	// like a credential.
	redacted := core.Redact(clean)
	if redacted != clean {
		clean = redacted
		blocked = true
	}
	return clean, blocked
}

// IsInjection reports whether text contains a prompt-injection pattern.
func IsInjection(text string) bool {
	for _, re := range injectionRes {
		if re.MatchString(text) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(text), "ignore previous")
}
