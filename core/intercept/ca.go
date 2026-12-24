package intercept

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"shikari/core/fileacl"
)

// Local CA for the MITM proxy (DESIGN.md §3.3 ca.go). Go stdlib
// only (crypto/tls + crypto/x509); no new dependencies.
//
// The CA is generated on first run into the config dir
// (config/shikari-ca.pem + config/shikari-ca-key.pem, both
// 0600) and reused afterwards. The user installs the CA cert in
// the browser once; per-host MITM leaf certs are signed by it
// and live in memory only (see certcache.go) — they are never
// written to disk.
//
// The CA private key is the trust root for the user's browser:
// it must never leave the config dir, never be logged, and never
// be committed. The CLI prints the cert fingerprint (first 16
// hex chars of the SHA-256 — enough to confirm the right CA,
// not enough to reconstruct it) and the install path, never the
// key.
const (
	caCertFile = "shikari-ca.pem"
	caKeyFile  = "shikari-ca-key.pem"
)

// CA is a local certificate authority for MITM interception.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	cache   *CertCache
}

// CertPEM returns the PEM-encoded CA certificate the user
// installs in the browser. The private key is never exposed.
func (c *CA) CertPEM() []byte { return c.certPEM }

// Fingerprint returns the first 16 hex chars of the SHA-256 of
// the CA certificate DER — the operator-visible identity of the
// CA, printed at proxy startup.
func (c *CA) Fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])[:16]
}

// LoadOrCreateCA loads the local CA from dir, generating it
// (0600 files) when absent. A present-but-unreadable CA is an
// error, never a silent regeneration — regenerating would
// invalidate the cert the user already installed. With regen
// set (explicit --regen-ca only), the existing CA files are
// kept as shikari-ca.pem.bak / shikari-ca-key.pem.bak (0600)
// and a fresh CA is generated.
func LoadOrCreateCA(dir string, regen bool) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("intercept CA dir: %w", err)
	}
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)
	if regen {
		if _, err := os.Stat(certPath); err == nil {
			if err := os.Rename(certPath, certPath+".bak"); err != nil {
				return nil, fmt.Errorf("intercept CA: backup %s: %w", caCertFile, err)
			}
			// Key backup is best-effort after the cert moved:
			// a missing key next to a present cert is already
			// an error state (see loadCA), so a rename
			// failure here is fatal too.
			if err := os.Rename(keyPath, keyPath+".bak"); err != nil {
				return nil, fmt.Errorf("intercept CA: backup %s: %w", caKeyFile, err)
			}
			// The .bak key is still a trust root: owner-only too.
			if err := fileacl.ProtectOwnerOnly(keyPath + ".bak"); err != nil {
				return nil, fmt.Errorf("intercept CA: protect backup key: %w", err)
			}
			if err := fileacl.ProtectOwnerOnly(certPath + ".bak"); err != nil {
				return nil, fmt.Errorf("intercept CA: protect backup cert: %w", err)
			}
		}
		return createCA(certPath, keyPath)
	}
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return loadCA(certPath, keyPath)
		}
		return nil, fmt.Errorf("intercept CA: %s exists but %s is missing — delete both files to regenerate", caCertFile, caKeyFile)
	}
	return createCA(certPath, keyPath)
}

func loadCA(certPath, keyPath string) (*CA, error) {
	// Self-heal a pre-fix CA: on Windows the key used to inherit
	// the config dir's broad ACL (Authenticated Users: Modify,
	// Users: Read — wave-2 Worker S). Tighten before use; a
	// failure is fatal rather than running a MITM trust root
	// other local accounts can read or replace.
	if fileacl.IsBroad(keyPath) {
		if err := fileacl.ProtectOwnerOnly(keyPath); err != nil {
			return nil, fmt.Errorf("intercept CA: %s has a broad ACL and tightening failed: %w", caKeyFile, err)
		}
	}
	if fileacl.IsBroad(certPath) {
		if err := fileacl.ProtectOwnerOnly(certPath); err != nil {
			return nil, fmt.Errorf("intercept CA: %s has a broad ACL and tightening failed: %w", caCertFile, err)
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: load %s/%s: %w", caCertFile, caKeyFile, err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: read %s: %w", caCertFile, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("intercept CA: parse %s: %w", caCertFile, err)
	}
	if !leaf.IsCA {
		return nil, fmt.Errorf("intercept CA: %s is not a CA certificate", caCertFile)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("intercept CA: key is not ECDSA")
	}
	return &CA{cert: leaf, key: key, certPEM: certPEM, cache: NewCertCache()}, nil
}

func createCA(certPath, keyPath string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("intercept CA: serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "SHIKARI Intercept CA (local, do not trust outside this machine)",
			Organization: []string{"SHIKARI"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: create certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// Owner-only on both files: 0600 on Unix, protected DACL on
	// Windows (mode bits do not exist there). The key is the
	// trust root; the cert file carries the same treatment so a
	// stray copy is never world-readable by accident.
	if err := fileacl.WriteFileOwnerOnly(certPath, certPEM); err != nil {
		return nil, fmt.Errorf("intercept CA: write %s: %w", caCertFile, err)
	}
	if err := fileacl.WriteFileOwnerOnly(keyPath, keyPEM); err != nil {
		return nil, fmt.Errorf("intercept CA: write %s: %w", caKeyFile, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("intercept CA: parse generated certificate: %w", err)
	}
	return &CA{cert: leaf, key: key, certPEM: certPEM, cache: NewCertCache()}, nil
}

// CertFor returns a TLS certificate for host, signed by this CA.
// Per-host leaf certs are generated on first use, cached in
// memory (bounded LRU, see certcache.go), and never written to
// disk. The host is taken from the CONNECT authority (or the
// absolute-form request host for plain HTTP); it is never a full
// URL. Leaf validity is 24h (DESIGN.md §3.3): a leaf that lives
// a day is enough for a browsing session, and a short-lived leaf
// bounds the damage if one is ever exfiltrated.
func (c *CA) CertFor(host string) (tls.Certificate, error) {
	if cert, ok := c.cache.Get(host); ok {
		return cert, nil
	}
	cert, err := c.issueLeaf(host)
	if err != nil {
		return tls.Certificate{}, err
	}
	c.cache.Put(host, cert)
	return cert, nil
}

// LeafCerts returns how many per-host leaf certs are cached
// (for tests: proves the cache is bounded and in-memory).
func (c *CA) LeafCerts() int { return c.cache.Len() }

func (c *CA) issueLeaf(host string) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("intercept cert: serial: %w", err)
	}
	now := time.Now()
	tmpl, err := leafTemplate(host, serial, now)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("intercept cert: generate key: %w", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("intercept cert: create: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("intercept cert: marshal key: %w", err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("intercept cert: key pair: %w", err)
	}
	return cert, nil
}
