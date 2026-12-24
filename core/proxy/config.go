// Package proxy is Resilience Phase A (DESIGN.md §6.1 A5):
// proxy configuration + rotation for the HTTP client.
//
// Phase A wires the config and the pool, but changes NO hunting
// behaviour: when no proxies.yaml exists, or its list is empty,
// or it is disabled, the client connects directly — exactly as
// today (same rate, same headers). A proxy is transport only: it
// never bypasses the scope guard (the guard runs before any
// proxy selection, in core/http.go doLimit) and never raises the
// 5/sec rate cap.
//
// Credentials are never written in the file in plaintext: a
// proxy URL or auth value may reference an env var as
// ${VAR_NAME}. A reference that does not resolve skips that
// proxy (it never fails the run, and the value is never logged).
// Proxy URLs are never logged in full — only the host.
package proxy

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// DefaultConfigPath is the proxy config location, relative to
// the shikari root (scope.yaml's config/ sibling).
const DefaultConfigPath = "config/proxies.yaml"

// Default values (DESIGN.md §2.2).
const (
	DefaultRotateEvery        = 20
	DefaultHealthCheckTimeout = 10 // seconds
	DefaultCooldownSec        = 600
)

// ClassRotation is one target class's rotation override (§1.5).
// Zero values mean "no override" (the global value applies):
// RotateEvery 0 = global rotate_every, CooldownMultiplier 0 =
// multiplier 1. Only rotate_every and cooldown_multiplier exist
// — any other key under a class is a config error.
type ClassRotation struct {
	RotateEvery        int
	CooldownMultiplier int
}

// ValidTargetClasses is the closed set of Plan v2 target-class
// names (core/targettype/targettype.go) a rotation_by_class
// block may use. Anything else is a config error.
var ValidTargetClasses = []string{
	"e-commerce", "saas-app", "search", "social", "content-blog",
	"api-only", "static", "auth-gated", "unknown",
}

// IsValidTargetClass reports whether class is one of the 9 Plan
// v2 target classes.
func IsValidTargetClass(class string) bool {
	for _, c := range ValidTargetClasses {
		if c == class {
			return true
		}
	}
	return false
}

// Config is the parsed form of config/proxies.yaml.
type Config struct {
	Enabled               bool
	RotateEvery           int
	HealthCheckURL        string
	HealthCheckTimeoutSec int
	CooldownSec           int
	// Proxies are resolved URLs (env references expanded,
	// unresolvable entries skipped). Credentials stay in the
	// URL's userinfo in memory only — never logged.
	Proxies []string
	// Auth maps a proxy host ("proxy1.example.com") to a
	// "user:pass" value resolved from an env reference.
	// Unresolvable entries are skipped with the proxy.
	Auth map[string]string
	// Skipped records entries dropped at load (unresolvable
	// env reference): host-or-URL -> reason. Kept for the
	// startup log, so a skip is never silent.
	Skipped map[string]string
	// RotationByClass maps a target class to its rotation
	// overrides (§1.5). Absent (empty) = every class uses the
	// global values — old configs without the block load
	// unchanged.
	RotationByClass map[string]ClassRotation
}

// Defaults returns a Config with the documented defaults and
// no proxies (direct connection).
func Defaults() *Config {
	return &Config{
		Enabled:               true,
		RotateEvery:           DefaultRotateEvery,
		HealthCheckTimeoutSec: DefaultHealthCheckTimeout,
		CooldownSec:           DefaultCooldownSec,
		Auth:                  map[string]string{},
		Skipped:               map[string]string{},
		RotationByClass:       map[string]ClassRotation{},
	}
}

// Load reads path (LoadScope's small fixed YAML subset: `key:
// value` lines, `key:` followed by `- item` lines, one nested
// `auth:` map of `host: value` lines, and one nested
// `rotation_by_class:` map of `class:` lines each holding
// `rotate_every:` / `cooldown_multiplier:` lines), resolves env
// references, and validates. A missing file means "no proxies
// configured" — it returns Defaults(), nil, never an error. A
// present but malformed file, or a bad proxy URL, is a startup
// error (never a half-run).
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Defaults(), nil
		}
		return nil, fmt.Errorf("open proxy config: %w", err)
	}
	defer f.Close()
	cfg, err := parse(f, path)
	if err != nil {
		return nil, err
	}
	cfg.Resolve()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parse(f *os.File, path string) (*Config, error) {
	cfg := Defaults()
	// section tracks which block an indented line belongs to:
	// "" (top level), "proxies" (`- item` lines), "auth"
	// (`host: value` lines) or "rotation_by_class" (a class
	// name line, then `rotate_every:` / `cooldown_multiplier:`
	// lines under it). subClass is the class the current
	// rotation_by_class override lines belong to.
	section := ""
	subClass := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indented := len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
		if strings.HasPrefix(trim, "- ") {
			if section == "proxies" {
				cfg.Proxies = append(cfg.Proxies, strings.Trim(strings.TrimPrefix(trim, "- "), `"'`))
			}
			continue
		}
		parts := strings.SplitN(trim, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("proxy config %s line %d: malformed line %q (want `key: value`)", path, lineNo, trim)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		val = strings.Trim(val, `"'`)
		// An indented `host: value` line under `auth:` is an
		// auth entry, not a top-level key.
		if indented && section == "auth" {
			cfg.Auth[key] = val
			continue
		}
		// rotation_by_class (§1.5): an indented line with no
		// value is a class name; an indented `key: value`
		// line under a class is one of the two override keys.
		// A non-indented line ends the block (falls through
		// to the top-level switch below).
		if section == "rotation_by_class" {
			if !indented {
				section = ""
				subClass = ""
			} else if val == "" {
				if !IsValidTargetClass(key) {
					return nil, fmt.Errorf("proxy config %s line %d: unknown target class %q in rotation_by_class (want one of %s)", path, lineNo, key, strings.Join(ValidTargetClasses, ", "))
				}
				subClass = key
				if _, ok := cfg.RotationByClass[subClass]; !ok {
					cfg.RotationByClass[subClass] = ClassRotation{}
				}
				continue
			} else if subClass != "" {
				ov := cfg.RotationByClass[subClass]
				switch key {
				case "rotate_every":
					n, err := strconv.Atoi(val)
					if err != nil {
						return nil, fmt.Errorf("proxy config %s line %d: rotate_every %q is not an integer", path, lineNo, val)
					}
					if n < 0 {
						return nil, fmt.Errorf("proxy config %s line %d: rotate_every %d must be >= 0", path, lineNo, n)
					}
					ov.RotateEvery = n
				case "cooldown_multiplier":
					n, err := strconv.Atoi(val)
					if err != nil {
						return nil, fmt.Errorf("proxy config %s line %d: cooldown_multiplier %q is not an integer", path, lineNo, val)
					}
					if n < 1 || n > 4 {
						return nil, fmt.Errorf("proxy config %s line %d: cooldown_multiplier %d must be 1..4", path, lineNo, n)
					}
					ov.CooldownMultiplier = n
				default:
					return nil, fmt.Errorf("proxy config %s line %d: unknown rotation_by_class key %q (want rotate_every / cooldown_multiplier)", path, lineNo, key)
				}
				cfg.RotationByClass[subClass] = ov
				continue
			} else {
				return nil, fmt.Errorf("proxy config %s line %d: rotation_by_class entry %q is not under a target class", path, lineNo, key)
			}
		}
		section = ""
		switch key {
		case "enabled":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return nil, fmt.Errorf("proxy config %s line %d: enabled %q is not a boolean", path, lineNo, val)
			}
			cfg.Enabled = b
		case "rotate_every":
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("proxy config %s line %d: rotate_every %q is not an integer", path, lineNo, val)
			}
			cfg.RotateEvery = n
		case "health_check_url":
			cfg.HealthCheckURL = val
		case "health_check_timeout_sec":
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("proxy config %s line %d: health_check_timeout_sec %q is not an integer", path, lineNo, val)
			}
			cfg.HealthCheckTimeoutSec = n
		case "cooldown_sec":
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("proxy config %s line %d: cooldown_sec %q is not an integer", path, lineNo, val)
			}
			cfg.CooldownSec = n
		case "proxies":
			if val != "" {
				return nil, fmt.Errorf("proxy config %s line %d: `proxies:` takes `- item` lines, not a value", path, lineNo)
			}
			section = "proxies"
		case "auth":
			if val != "" {
				return nil, fmt.Errorf("proxy config %s line %d: `auth:` takes `host: value` lines, not a value", path, lineNo)
			}
			section = "auth"
		case "rotation_by_class":
			if val != "" {
				return nil, fmt.Errorf("proxy config %s line %d: `rotation_by_class:` takes `class:` lines, not a value", path, lineNo)
			}
			section = "rotation_by_class"
			subClass = ""
		default:
			return nil, fmt.Errorf("proxy config %s line %d: unknown key %q", path, lineNo, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks the parsed config for semantic errors. A
// bad proxy URL is a startup error (never a half-run); an
// unresolvable env reference is NOT an error — Resolve skips
// that proxy instead.
func (c *Config) Validate() error {
	if c.RotateEvery < 0 {
		return fmt.Errorf("proxy config: rotate_every %d must be >= 0", c.RotateEvery)
	}
	if c.HealthCheckTimeoutSec < 0 {
		return fmt.Errorf("proxy config: health_check_timeout_sec %d must be >= 0", c.HealthCheckTimeoutSec)
	}
	if c.CooldownSec < 0 {
		return fmt.Errorf("proxy config: cooldown_sec %d must be >= 0", c.CooldownSec)
	}
	for class, ov := range c.RotationByClass {
		if !IsValidTargetClass(class) {
			return fmt.Errorf("proxy config: unknown target class %q in rotation_by_class", class)
		}
		if ov.RotateEvery < 0 {
			return fmt.Errorf("proxy config: rotation_by_class %s rotate_every %d must be >= 0", class, ov.RotateEvery)
		}
		if ov.CooldownMultiplier != 0 && (ov.CooldownMultiplier < 1 || ov.CooldownMultiplier > 4) {
			return fmt.Errorf("proxy config: rotation_by_class %s cooldown_multiplier %d must be 1..4", class, ov.CooldownMultiplier)
		}
	}
	for _, raw := range c.Proxies {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("proxy config: proxy %q is not a URL: %v", RedactURL(raw), err)
		}
		if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" {
			return fmt.Errorf("proxy config: proxy %q has unsupported scheme %q (want http/https/socks5)", RedactURL(raw), u.Scheme)
		}
		if u.Host == "" {
			return fmt.Errorf("proxy config: proxy %q has no host", RedactURL(raw))
		}
	}
	if c.HealthCheckURL != "" {
		if _, err := url.ParseRequestURI(c.HealthCheckURL); err != nil {
			return fmt.Errorf("proxy config: health_check_url %q is not a URL: %v", c.HealthCheckURL, err)
		}
	}
	return nil
}

// Resolve expands ${VAR} references in the proxy URLs and auth
// values. An entry whose reference does not resolve is skipped
// (recorded in Skipped) — the run continues with the remaining
// proxies, never with a half-resolved credential.
func (c *Config) Resolve() {
	kept := c.Proxies[:0]
	for _, raw := range c.Proxies {
		resolved, ok := expandEnv(raw)
		if !ok {
			c.Skipped[raw] = "env var reference did not resolve"
			continue
		}
		kept = append(kept, resolved)
	}
	c.Proxies = kept
	for host, v := range c.Auth {
		resolved, ok := expandEnv(v)
		if !ok {
			c.Skipped[host] = "env var reference did not resolve"
			delete(c.Auth, host)
			continue
		}
		c.Auth[host] = resolved
	}
}

// expandEnv expands a single ${VAR} reference (or returns the
// value unchanged when it has none). ok=false when a reference
// does not resolve to a non-empty value.
func expandEnv(v string) (string, bool) {
	if !strings.Contains(v, "${") {
		return v, true
	}
	start := strings.Index(v, "${")
	end := strings.Index(v[start:], "}")
	if end < 0 {
		return v, false
	}
	name := v[start+2 : start+end]
	val := os.Getenv(name)
	if val == "" {
		return v, false
	}
	return v[:start] + val + v[start+end+1:], true
}

// RedactURL renders a proxy URL safe for logs: scheme + host
// only, never userinfo (credentials) or path.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable proxy url)"
	}
	u.User = nil
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
