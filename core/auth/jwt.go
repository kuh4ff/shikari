// Package auth implements L5 Auth Universe helpers.
// JWT inspection here is READ-ONLY: it decodes what a token claims
// (header, payload, expiry, role claim, alg). It never verifies a
// signature as valid without a key and never forges a token.
// See plan/03-AUTH-PROTOCOL.md and plan/14-WAVE3-PLAN.md.
package auth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Token is a decoded JWT (signature never stored, never logged).
type Token struct {
	Algorithm    string         `json:"alg"`
	ExpiresAt    int64          `json:"exp"`
	Expired      bool           `json:"expired"`
	HasRoleClaim bool           `json:"has_role_claim"`
	Claims       map[string]any `json:"claims"`
}

// Decode parses a JWT string into its claims. It reports what the
// token claims; it does not verify the signature.
func Decode(raw string) (*Token, error) {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("jwt: want 3 parts, got %d", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("jwt header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("jwt header json: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwt payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("jwt payload json: %w", err)
	}
	t := &Token{Claims: claims}
	if alg, ok := header["alg"].(string); ok {
		t.Algorithm = alg
	}
	if exp, ok := claims["exp"].(float64); ok {
		t.ExpiresAt = int64(exp)
		t.Expired = time.Now().Unix() > t.ExpiresAt
	}
	for _, k := range []string{"role", "roles", "scope", "permissions"} {
		if _, ok := claims[k]; ok {
			t.HasRoleClaim = true
		}
	}
	return t, nil
}
