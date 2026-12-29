package ca

import (
	"crypto/x509"
	"os"
	"testing"

	"github.com/bgeesaman/cagey/internal/paths"
)

func TestCAEnsureAndLeafMint(t *testing.T) {
	layout, err := paths.NewLayout(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := Ensure(layout)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if auth.RootCert().Subject.CommonName != RootCommonName {
		t.Fatalf("CommonName=%q, want %q", auth.RootCert().Subject.CommonName, RootCommonName)
	}

	fiKey, err := os.Stat(layout.CAKeyPath)
	if err != nil || fiKey.Mode().Perm() != 0o600 {
		t.Fatalf("rootCA-key.pem stat err=%v mode=%v", err, fiKey)
	}

	leaf, err := auth.GetLeafCertificate("api.github.com:443")
	if err != nil {
		t.Fatalf("GetLeafCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(auth.RootCert())
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName: "api.github.com",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("leaf verify failed: %v", err)
	}
}
