package ca

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
)

const (
	DefaultMaxLeafCache = 1024
	SystemCertBundle    = "/etc/ssl/cert.pem"
	RootCommonName      = "Cagey Local Root CA"
)

type Authority struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	certPEM  []byte

	mu       sync.Mutex
	maxCache int
	lru      *list.List
	items    map[string]*list.Element
}

type cacheEntry struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// Ensure loads an existing Root CA from layout or generates a new ECDSA P-256 Root CA,
// and ensures public/ca-bundle.pem is written.
func Ensure(layout *paths.Layout) (*Authority, error) {
	if err := layout.EnsureDirs(); err != nil {
		return nil, err
	}

	certBytes, certErr := os.ReadFile(layout.CACertPath)
	keyBytes, keyErr := os.ReadFile(layout.CAKeyPath)
	if certErr == nil && keyErr == nil {
		auth, err := ParseAuthority(certBytes, keyBytes)
		if err == nil {
			if err := BuildCABundle(layout, certBytes, SystemCertBundle); err != nil {
				return nil, err
			}
			return auth, nil
		}
	}

	return Generate(layout)
}

// Generate creates a fresh 10-year ECDSA P-256 Root CA and writes rootCA-key.pem (0600),
// rootCA.pem (0644), and ca-bundle.pem (0644).
func Generate(layout *paths.Layout) (*Authority, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate root ECDSA P-256 key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal root public key: %w", err)
	}
	ski := sha256.Sum256(pubDER)

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   RootCommonName,
			Organization: []string{"cagey"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski[:20],
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create root certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated root certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal EC private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := paths.WritePrivateFile(layout.CAKeyPath, keyPEM); err != nil {
		return nil, fmt.Errorf("write rootCA-key.pem: %w", err)
	}
	if err := paths.WritePublicFile(layout.CACertPath, certPEM); err != nil {
		return nil, fmt.Errorf("write rootCA.pem: %w", err)
	}
	if err := BuildCABundle(layout, certPEM, SystemCertBundle); err != nil {
		return nil, err
	}

	return newAuthority(cert, priv, certPEM), nil
}

// ParseAuthority constructs an Authority from PEM-encoded root cert and EC private key.
func ParseAuthority(certPEM, keyPEM []byte) (*Authority, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil || cBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, fmt.Errorf("invalid CA private key PEM")
	}
	var priv *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		priv = k
	} else if pkcs8, err2 := x509.ParsePKCS8PrivateKey(kBlock.Bytes); err2 == nil {
		var ok bool
		priv, ok = pkcs8.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA private key is not ECDSA")
		}
	} else {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}

	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !certPub.Equal(&priv.PublicKey) {
		return nil, fmt.Errorf("CA private key does not match certificate")
	}

	return newAuthority(cert, priv, certPEM), nil
}

func newAuthority(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *Authority {
	return &Authority{
		rootCert: cert,
		rootKey:  key,
		certPEM:  certPEM,
		maxCache: DefaultMaxLeafCache,
		lru:      list.New(),
		items:    make(map[string]*list.Element, 64),
	}
}

func (a *Authority) RootCert() *x509.Certificate { return a.rootCert }
func (a *Authority) RootCertPEM() []byte         { return a.certPEM }

// BuildCABundle writes public/ca-bundle.pem by concatenating systemBundlePath + "\n" + caCertPEM.
func BuildCABundle(layout *paths.Layout, caCertPEM []byte, systemBundlePath string) error {
	var sysBytes []byte
	if systemBundlePath != "" {
		if b, err := os.ReadFile(systemBundlePath); err == nil {
			sysBytes = b
		}
	}
	var combined []byte
	if len(sysBytes) > 0 {
		combined = make([]byte, 0, len(sysBytes)+len(caCertPEM)+2)
		combined = append(combined, sysBytes...)
		if combined[len(combined)-1] != '\n' {
			combined = append(combined, '\n')
		}
		combined = append(combined, caCertPEM...)
	} else {
		combined = append([]byte(nil), caCertPEM...)
	}
	return paths.WritePublicFile(layout.CABundlePath, combined)
}

// GetLeafCertificate mints or returns a cached 24h ECDSA P-256 leaf certificate for host.
func (a *Authority) GetLeafCertificate(rawHost string) (*tls.Certificate, error) {
	host := normalizeHost(rawHost)
	if host == "" {
		host = "localhost"
	}

	now := time.Now().UTC()
	a.mu.Lock()
	if elem, ok := a.items[host]; ok {
		entry := elem.Value.(*cacheEntry)
		if now.Add(30 * time.Minute).Before(entry.expiresAt) {
			a.lru.MoveToFront(elem)
			cert := entry.cert
			a.mu.Unlock()
			return cert, nil
		}
		a.lru.Remove(elem)
		delete(a.items, host)
	}
	a.mu.Unlock()

	cert, expiresAt, err := a.mintLeaf(host, now)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if elem, ok := a.items[host]; ok {
		a.lru.MoveToFront(elem)
		return elem.Value.(*cacheEntry).cert, nil
	}
	entry := &cacheEntry{
		host:      host,
		cert:      cert,
		expiresAt: expiresAt,
	}
	elem := a.lru.PushFront(entry)
	a.items[host] = elem
	for a.lru.Len() > a.maxCache {
		back := a.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*cacheEntry)
		a.lru.Remove(back)
		delete(a.items, evicted.host)
	}
	return cert, nil
}

func (a *Authority) mintLeaf(host string, now time.Time) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf ECDSA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	expiresAt := now.Add(24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              expiresAt,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        a.rootCert.SubjectKeyId,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.rootCert, &leafKey.PublicKey, a.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, a.rootCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	return tlsCert, expiresAt, nil
}

// TrustInLoginKeychain trusts caCertPath in the user's macOS Login Keychain.
// NEVER invoke this in automated tests (use --skip-keychain).
func TrustInLoginKeychain(caCertPath string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home dir for keychain: %w", err)
	}
	keychain := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	cmd := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychain, caCertPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("security add-trusted-cert failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UntrustFromLoginKeychain removes the Root CA from the user's macOS Login Keychain if present.
func UntrustFromLoginKeychain(caCertPath string) error {
	if _, err := os.Stat(caCertPath); err != nil {
		return nil
	}
	cmd := exec.Command("security", "remove-trusted-cert", "-d", caCertPath)
	_ = cmd.Run()
	return nil
}

// UntrustCommonNameFromLoginKeychain removes any certificate matching commonName from Login Keychain.
func UntrustCommonNameFromLoginKeychain(commonName string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	keychain := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	_ = exec.Command("security", "delete-certificate", "-c", commonName, keychain).Run()
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
