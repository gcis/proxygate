package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func newManager(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mtls")
	m, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return m, dir
}

func TestNew_EmptyDirHasNoCA(t *testing.T) {
	m, dir := newManager(t)
	if m.HasCA() || m.Pool() != nil || m.CAInfo() != nil {
		t.Fatal("a fresh manager must have no CA")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("nothing should be written until a CA is needed")
	}
	if _, err := m.Authorize(&x509.Certificate{}); !errors.Is(err, ErrNoCA) {
		t.Errorf("Authorize without CA: %v", err)
	}
}

func TestIssue_CreatesCAAndAuthorizes(t *testing.T) {
	m, dir := newManager(t)
	iss, err := m.Issue("laptop", 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !m.HasCA() {
		t.Fatal("Issue must create the CA")
	}
	if fi, err := os.Stat(filepath.Join(dir, caKeyName)); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("CA key must be 0600: %v %v", fi.Mode().Perm(), err)
	}
	if iss.Cert.Subject.CommonName != "laptop" {
		t.Errorf("CN = %q", iss.Cert.Subject.CommonName)
	}
	if len(iss.Cert.ExtKeyUsage) != 1 || iss.Cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Error("client certificates must be limited to client auth")
	}
	if d := iss.Cert.NotAfter.Sub(time.Now()); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Errorf("validity %v", d)
	}
	// The TLS stack would verify the chain with this pool.
	if _, err := iss.Cert.Verify(x509.VerifyOptions{Roots: m.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("chain does not verify: %v", err)
	}
	c, err := m.Authorize(iss.Cert)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if c.ID != iss.Client.ID || c.Name != "laptop" {
		t.Errorf("identity %+v", c)
	}
}

func TestIssue_Validation(t *testing.T) {
	m, _ := newManager(t)
	for _, tc := range []struct {
		name     string
		validity time.Duration
	}{
		{"", time.Hour},
		{"   ", time.Hour},
		{string(make([]byte, 65)), time.Hour},
		{"ok", MaxClientValidity + time.Hour},
	} {
		if _, err := m.Issue(tc.name, tc.validity); !errors.As(err, new(InvalidError)) {
			t.Errorf("Issue(%q, %v) = %v, want InvalidError", tc.name, tc.validity, err)
		}
	}
	iss, err := m.Issue("default", 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := iss.Cert.NotAfter.Sub(time.Now()); d < DefaultClientValidity-time.Hour {
		t.Errorf("default validity %v", d)
	}
}

func TestRevoke(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("phone", 0)
	c, err := m.Revoke(iss.Client.ID)
	if err != nil || !c.Revoked || c.RevokedAt == nil {
		t.Fatalf("Revoke: %+v %v", c, err)
	}
	if _, err := m.Authorize(iss.Cert); err == nil {
		t.Fatal("revoked certificate accepted")
	}
	if _, err := m.Revoke(iss.Client.ID); err != nil {
		t.Errorf("revoking twice: %v", err)
	}
	if _, err := m.Revoke("client_nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestPersistence(t *testing.T) {
	m, dir := newManager(t)
	a, _ := m.Issue("a", 0)
	b, _ := m.Issue("b", 0)
	if _, err := m.Revoke(b.Client.ID); err != nil {
		t.Fatal(err)
	}

	m2, err := New(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if m2.CAInfo().Fingerprint != m.CAInfo().Fingerprint {
		t.Error("CA changed across reload")
	}
	if _, err := m2.Authorize(a.Cert); err != nil {
		t.Errorf("a after reload: %v", err)
	}
	if _, err := m2.Authorize(b.Cert); err == nil {
		t.Error("revocation lost across reload")
	}
	if got := m2.Clients(); len(got) != 2 || got[0].Name != "b" {
		t.Errorf("Clients() newest first: %+v", got)
	}
}

func TestAuthorize_UnknownSerialFailsClosed(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("a", 0)
	if err := os.Remove(filepath.Join(dir, clientsName)); err != nil {
		t.Fatal(err)
	}
	m2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Authorize(iss.Cert); err == nil {
		t.Fatal("a certificate missing from the registry must be rejected")
	}
}

func TestAuthorize_ForeignCARejected(t *testing.T) {
	m, _ := newManager(t)
	if err := m.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	other, _ := newManager(t)
	foreign, _ := other.Issue("intruder", 0)
	if _, err := m.Authorize(foreign.Cert); err == nil {
		t.Fatal("certificate from another CA accepted")
	}

	// Self-signed certificate reusing a registered serial.
	own, _ := m.Issue("legit", 0)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: own.Cert.SerialNumber, Subject: pkix.Name{CommonName: "legit"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	forged, _ := x509.ParseCertificate(der)
	if _, err := m.Authorize(forged); err == nil {
		t.Fatal("forged certificate with a known serial accepted")
	}
}

func TestAuthorize_Expired(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 24*time.Hour)
	m.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if _, err := m.Authorize(iss.Cert); err == nil {
		t.Fatal("expired certificate accepted")
	}
}

func TestRotateCA_RevokesEverything(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("a", 0)
	before := m.CAInfo().Fingerprint
	if err := m.RotateCA(); err != nil {
		t.Fatal(err)
	}
	if m.CAInfo().Fingerprint == before {
		t.Fatal("CA not replaced")
	}
	if _, err := m.Authorize(iss.Cert); err == nil {
		t.Fatal("certificate from the old CA accepted after rotation")
	}
	for _, c := range m.Clients() {
		if !c.Revoked {
			t.Errorf("%s not revoked", c.ID)
		}
	}
	fresh, _ := m.Issue("b", 0)
	if _, err := m.Authorize(fresh.Cert); err != nil {
		t.Errorf("new certificate: %v", err)
	}
	m2, err := New(dir)
	if err != nil || m2.CAInfo().Fingerprint != m.CAInfo().Fingerprint {
		t.Errorf("rotation not persisted: %v", err)
	}
}

func TestPKCS12_RoundTrip(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0)
	for _, legacy := range []bool{false, true} {
		data, err := m.PKCS12(iss, "s3cret", legacy)
		if err != nil {
			t.Fatalf("legacy=%v: %v", legacy, err)
		}
		key, cert, chain, err := pkcs12.DecodeChain(data, "s3cret")
		if err != nil {
			t.Fatalf("legacy=%v decode: %v", legacy, err)
		}
		if !cert.Equal(iss.Cert) || len(chain) != 1 || chain[0].Subject.CommonName != m.CAInfo().Subject {
			t.Errorf("legacy=%v: wrong contents", legacy)
		}
		if k, ok := key.(*ecdsa.PrivateKey); !ok || !k.Equal(iss.Key) {
			t.Errorf("legacy=%v: wrong key", legacy)
		}
		if _, _, _, err := pkcs12.DecodeChain(data, "wrong"); err == nil {
			t.Errorf("legacy=%v: wrong password accepted", legacy)
		}
	}
}

func TestLoadError_RefusesWrites(t *testing.T) {
	m, dir := newManager(t)
	if err := m.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, caCertName), []byte("garbage"), 0644); err != nil {
		t.Fatal(err)
	}
	m2, err := New(dir)
	if err == nil {
		t.Fatal("corrupt CA must be reported")
	}
	if m2.LoadError() == nil || m2.Pool() != nil {
		t.Error("broken manager must trust nothing")
	}
	if _, err := m2.Issue("x", 0); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Issue on broken state: %v", err)
	}
	if err := m2.RotateCA(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("RotateCA on broken state: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, caCertName)); string(data) != "garbage" {
		t.Error("broken state must not be overwritten")
	}
}

func TestLoad_KeyWithoutCert(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, caKeyName), []byte("x"), 0600) //nolint:errcheck
	if _, err := New(dir); err == nil {
		t.Fatal("orphaned CA key must be reported, not replaced")
	}
}

func TestSerials_Unique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		n, err := randomSerial()
		if err != nil {
			t.Fatal(err)
		}
		if n.Sign() <= 0 || n.Cmp(new(big.Int).Lsh(big.NewInt(1), 127)) >= 0 {
			t.Fatalf("serial out of range: %v", n)
		}
		if seen[n.String()] {
			t.Fatal("duplicate serial")
		}
		seen[n.String()] = true
	}
}
