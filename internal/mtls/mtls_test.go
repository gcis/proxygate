package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/xml"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	iss, err := m.Issue("laptop", 30*24*time.Hour, Access{All: true})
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
	if d := time.Until(iss.Cert.NotAfter); d < 29*24*time.Hour || d > 31*24*time.Hour {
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
		if _, err := m.Issue(tc.name, tc.validity, Access{All: true}); !errors.As(err, new(InvalidError)) {
			t.Errorf("Issue(%q, %v) = %v, want InvalidError", tc.name, tc.validity, err)
		}
	}
	iss, err := m.Issue("default", 0, Access{All: true})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(iss.Cert.NotAfter); d < DefaultClientValidity-time.Hour {
		t.Errorf("default validity %v", d)
	}
}

func TestRevoke(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("phone", 0, Access{All: true})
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
	a, _ := m.Issue("a", 0, Access{All: true})
	b, _ := m.Issue("b", 0, Access{All: true})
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
	iss, _ := m.Issue("a", 0, Access{All: true})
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
	foreign, _ := other.Issue("intruder", 0, Access{All: true})
	if _, err := m.Authorize(foreign.Cert); err == nil {
		t.Fatal("certificate from another CA accepted")
	}

	// Self-signed certificate reusing a registered serial.
	own, _ := m.Issue("legit", 0, Access{All: true})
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
	iss, _ := m.Issue("a", 24*time.Hour, Access{All: true})
	m.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if _, err := m.Authorize(iss.Cert); err == nil {
		t.Fatal("expired certificate accepted")
	}
}

func TestRotateCA_RevokesEverything(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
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
	fresh, _ := m.Issue("b", 0, Access{All: true})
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
	iss, _ := m.Issue("a", 0, Access{All: true})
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
	if _, err := m2.Issue("x", 0, Access{All: true}); !errors.Is(err, ErrUnavailable) {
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

// failRenameTo makes renames onto paths ending in suffix fail.
func failRenameTo(t *testing.T, suffix string) {
	t.Helper()
	orig := renameFile
	renameFile = func(from, to string) error {
		if strings.HasSuffix(to, suffix) {
			return errors.New("injected rename failure")
		}
		return orig(from, to)
	}
	t.Cleanup(func() { renameFile = orig })
}

func TestRotateCA_KeyWriteFailureChangesNothing(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	before := m.CAInfo().Fingerprint

	failRenameTo(t, string(filepath.Separator)+caKeyName)
	if err := m.RotateCA(); err == nil {
		t.Fatal("rotation must report the failure")
	}
	if m.CAInfo().Fingerprint != before {
		t.Error("CA changed despite the failure")
	}
	if _, err := m.Authorize(iss.Cert); err != nil {
		t.Errorf("client revoked by a rotation that did not happen: %v", err)
	}
	m2, err := New(dir)
	if err != nil || m2.CAInfo().Fingerprint != before {
		t.Fatalf("on-disk CA damaged: %v", err)
	}
	if _, err := m2.Authorize(iss.Cert); err != nil {
		t.Errorf("client after reload: %v", err)
	}
	for _, name := range []string{caKeyName + nextSuffix, caCertName + nextSuffix} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("staged %s left behind", name)
		}
	}
}

func TestRotateCA_InterruptedBetweenRenamesIsRecovered(t *testing.T) {
	m, dir := newManager(t)
	old, _ := m.Issue("a", 0, Access{All: true})
	failRenameTo(t, string(filepath.Separator)+caCertName)
	if err := m.RotateCA(); err == nil {
		t.Fatal("rotation must report the failure")
	}
	// Running process now trusts nothing rather than a mismatched pair.
	if m.Pool() != nil {
		t.Error("manager must stop trusting after an interrupted rotation")
	}
	if _, err := m.Authorize(old.Cert); err == nil {
		t.Error("old certificate accepted after an interrupted rotation")
	}
	renameFile = os.Rename

	// Restart: the staged certificate matching the new key is completed.
	m2, err := New(dir)
	if err != nil {
		t.Fatalf("restart did not recover: %v", err)
	}
	if _, err := m2.Authorize(old.Cert); err == nil {
		t.Error("certificate from the old CA accepted after recovery")
	}
	fresh, err := m2.Issue("b", 0, Access{All: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Authorize(fresh.Cert); err != nil {
		t.Errorf("new CA unusable after recovery: %v", err)
	}
}

func TestRecover_DiscardsStagedFilesWhenNothingWasSwapped(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	os.WriteFile(filepath.Join(dir, caKeyName+nextSuffix), []byte("junk"), 0600)  //nolint:errcheck
	os.WriteFile(filepath.Join(dir, caCertName+nextSuffix), []byte("junk"), 0600) //nolint:errcheck
	m2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Authorize(iss.Cert); err != nil {
		t.Errorf("old CA must be intact: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyName+nextSuffix)); err == nil {
		t.Error("staged files not cleaned up")
	}
}

func TestRecover_MismatchedStagedCertIsReported(t *testing.T) {
	m, dir := newManager(t)
	if err := m.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	other, _ := newManager(t)
	other.EnsureCA()                                                             //nolint:errcheck
	os.WriteFile(filepath.Join(dir, caCertName+nextSuffix), other.CAPEM(), 0644) //nolint:errcheck
	if _, err := New(dir); err == nil {
		t.Fatal("a staged certificate for another key must not be installed")
	}
}

func TestIssue_SaveFailureRollsBack(t *testing.T) {
	m, _ := newManager(t)
	m.Issue("a", 0, Access{All: true}) //nolint:errcheck
	failRenameTo(t, clientsName)
	if _, err := m.Issue("b", 0, Access{All: true}); err == nil {
		t.Fatal("issue must fail when the registry cannot be saved")
	}
	if got := m.Clients(); len(got) != 1 {
		t.Errorf("failed issue left %d clients in memory", len(got))
	}
}

func TestRevoke_SaveFailureRollsBack(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	failRenameTo(t, clientsName)
	if _, err := m.Revoke(iss.Client.ID); err == nil {
		t.Fatal("revoke must fail when the registry cannot be saved")
	}
	if _, err := m.Authorize(iss.Cert); err != nil {
		t.Errorf("in-memory state changed despite the failed save: %v", err)
	}
}

func TestRotateCA_RegistryFailureStillRefusesOldCerts(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	failRenameTo(t, clientsName)
	if err := m.RotateCA(); err == nil {
		t.Fatal("the registry failure must be reported")
	}
	if _, err := m.Authorize(iss.Cert); err == nil {
		t.Fatal("old certificate accepted after rotation")
	}
}

func TestOnChange_FiresOnRevokeAndRotate(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	n := 0
	m.OnChange(func() { n++ })
	m.Revoke(iss.Client.ID) //nolint:errcheck
	if n != 1 {
		t.Errorf("after revoke: %d", n)
	}
	m.Revoke(iss.Client.ID) //nolint:errcheck
	if n != 1 {
		t.Errorf("re-revoking must not notify: %d", n)
	}
	m.RotateCA() //nolint:errcheck
	if n != 2 {
		t.Errorf("after rotate: %d", n)
	}
}

func TestIssue_NameRules(t *testing.T) {
	m, _ := newManager(t)
	for _, bad := range []string{"bad\x01name", "line\nbreak", "cr\rlf", "tab\tname", "del\x7f", string([]byte{0xff, 0xfe})} {
		if _, err := m.Issue(bad, 0, Access{All: true}); !errors.As(err, new(InvalidError)) {
			t.Errorf("Issue(%q) = %v, want InvalidError", bad, err)
		}
	}
	// 64 characters is fine even when they take more than 64 bytes.
	if _, err := m.Issue(strings.Repeat("é", 64), 0, Access{All: true}); err != nil {
		t.Errorf("64 two-byte characters: %v", err)
	}
	if _, err := m.Issue(strings.Repeat("é", 65), 0, Access{All: true}); err == nil {
		t.Error("65 characters accepted")
	}
	if _, err := m.Issue("Alice's laptop (2026)", 0, Access{All: true}); err != nil {
		t.Errorf("ordinary name: %v", err)
	}
}

func TestWriteAtomic_IgnoresStaleTempAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "ca.key")
	// A leftover world-readable temp file and a planted symlink at the old
	// fixed temp name must not influence the result.
	os.WriteFile(target+".tmp", []byte("stale"), 0644) //nolint:errcheck
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("untouched"), 0644) //nolint:errcheck
	os.Remove(target + ".tmp")
	os.Symlink(outside, target+".tmp") //nolint:errcheck

	if err := writeAtomic(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(target)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0600 {
		t.Errorf("target mode %v err %v", fi.Mode(), err)
	}
	if data, _ := os.ReadFile(outside); string(data) != "untouched" {
		t.Error("write followed a symlink")
	}
}

func TestEnsureDir_TightensExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mtls")
	os.MkdirAll(dir, 0755) //nolint:errcheck
	m, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0700 {
		t.Errorf("dir mode %v, want 0700", fi.Mode().Perm())
	}
}

func TestLoad_CertificatesFromBeforePerCertificateAccessOpenEverything(t *testing.T) {
	m, dir := newManager(t)
	iss, _ := m.Issue("old", 0, Access{Routes: []string{"r1"}})
	// Rewrite the registry as the previous version stored it (no access fields).
	var raw []map[string]interface{}
	data, _ := os.ReadFile(filepath.Join(dir, clientsName))
	json.Unmarshal(data, &raw) //nolint:errcheck
	for _, c := range raw {
		delete(c, "all_routes")
		delete(c, "routes")
	}
	data, _ = json.Marshal(raw)
	os.WriteFile(filepath.Join(dir, clientsName), data, 0600) //nolint:errcheck

	m2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := m2.Authorize(iss.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AllRoutes || !c.Opens("anything") {
		t.Errorf("a certificate from the previous version must keep opening every protected route: %+v", c)
	}
}

func TestAccess(t *testing.T) {
	m, dir := newManager(t)
	if _, err := m.Issue("none", 0, Access{}); !errors.As(err, new(InvalidError)) {
		t.Errorf("no sites chosen: %v", err)
	}
	iss, err := m.Issue("a", 0, Access{Routes: []string{"r1", "r1", " ", "r2"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := iss.Client.Routes; len(got) != 2 || !iss.Client.Opens("r2") || iss.Client.Opens("r3") || iss.Client.AllRoutes {
		t.Errorf("routes = %v", got)
	}
	n := 0
	m.OnChange(func() { n++ })
	if _, err := m.SetAccess(iss.Client.ID, Access{All: true, Routes: []string{"ignored"}}); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("SetAccess must notify so live connections are re-checked: %d", n)
	}
	if _, err := m.SetAccess(iss.Client.ID, Access{}); !errors.As(err, new(InvalidError)) {
		t.Errorf("empty access: %v", err)
	}
	if _, err := m.SetAccess("client_missing", Access{All: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
	m.SetAccess(iss.Client.ID, Access{Routes: []string{"r1", "r2"}}) //nolint:errcheck
	if err := m.ForgetRoute("r1"); err != nil {
		t.Fatal(err)
	}
	m2, _ := New(dir)
	c, _ := m2.Client(iss.Client.ID)
	if c.AllRoutes || len(c.Routes) != 1 || c.Routes[0] != "r2" {
		t.Errorf("access not persisted correctly: %+v", c)
	}
}

func TestCA_IsRestrictedAndCannotVouchForWebsites(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	if !m.CAInfo().Restricted {
		t.Fatal("new CAs must be restricted")
	}
	// Client certificates still verify for client auth...
	if _, err := iss.Cert.Verify(x509.VerifyOptions{Roots: m.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client certificate: %v", err)
	}
	// ...but a website certificate signed with the CA key is refused, even
	// by a device that trusts the CA, because of the name constraints and
	// the client-only EKU.
	m.mu.RLock()
	caCert, caKey := m.caCert, m.caKey
	m.mu.RUnlock()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tc := range []struct {
		name string
		tmpl x509.Certificate
	}{
		{"dns", x509.Certificate{DNSNames: []string{"bank.example.com"}}},
		{"ip", x509.Certificate{IPAddresses: []net.IP{net.ParseIP("192.168.1.1")}}},
	} {
		tmpl := tc.tmpl
		tmpl.SerialNumber = big.NewInt(42)
		tmpl.Subject = pkix.Name{CommonName: "bank.example.com"}
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		forged, _ := x509.ParseCertificate(der)
		if _, err := forged.Verify(x509.VerifyOptions{Roots: m.Pool(), DNSName: "bank.example.com"}); err == nil {
			t.Errorf("%s: the restricted CA vouched for a website", tc.name)
		}
	}
}

func TestCA_FromEarlierVersionIsNotRestricted(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	old, _ := x509.ParseCertificate(der)
	if isRestricted(old) {
		t.Error("an unconstrained CA must not count as restricted")
	}
}

func TestAppleProfile(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue(`Bob's "phone" <&>`, 0, Access{All: true})
	p12, _ := m.PKCS12(iss, "correct horse battery", false)
	profile, err := m.AppleProfile(iss, p12)
	if err != nil {
		t.Fatal(err)
	}
	// Well-formed XML (plist) with the identity and the restricted CA.
	dec := xml.NewDecoder(strings.NewReader(string(profile)))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("profile is not well-formed XML: %v", err)
			}
			break
		}
	}
	for _, want := range []string{"com.apple.security.pkcs12", "com.apple.security.root", "&lt;&amp;&gt;"} {
		if !strings.Contains(string(profile), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(string(profile), "correct horse battery") {
		t.Error("password must not be in the profile")
	}
}

// The default .p12 must use a real MAC iteration count: the library's legacy
// default of 1 made chosen passwords cheap to brute-force.
func TestPKCS12_CompatibleUsesMACIterations(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	data, err := m.PKCS12(iss, "a-long-chosen-password", false)
	if err != nil {
		t.Fatal(err)
	}
	var pfx struct {
		Version  int
		AuthSafe asn1.RawValue
		MacData  struct {
			Mac        asn1.RawValue
			MacSalt    []byte
			Iterations int `asn1:"optional,default:1"`
		}
	}
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		t.Fatal(err)
	}
	if pfx.MacData.Iterations < 2048 {
		t.Errorf("MAC iterations = %d, want >= 2048", pfx.MacData.Iterations)
	}
}

func TestIsRestricted_RequiresEveryConstraint(t *testing.T) {
	m, _ := newManager(t)
	m.EnsureCA() //nolint:errcheck
	m.mu.RLock()
	good := *m.caCert
	m.mu.RUnlock()
	if !isRestricted(&good) {
		t.Fatal("a CA from generateCA must be restricted")
	}
	noEmail := good
	noEmail.PermittedEmailAddresses = nil
	noURI := good
	noURI.PermittedURIDomains = []string{"example.com"}
	partialIP := good
	partialIP.ExcludedIPRanges = []*net.IPNet{{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	for name, c := range map[string]x509.Certificate{"no email constraint": noEmail, "real URI domain": noURI, "only some IPs excluded": partialIP} {
		c := c
		if isRestricted(&c) {
			t.Errorf("%s: reported as restricted", name)
		}
	}
}

func TestPruneRoutesAndReferencedBy(t *testing.T) {
	m, dir := newManager(t)
	a, _ := m.Issue("a", 0, Access{Routes: []string{"r1", "gone"}})
	m.Issue("b", 0, Access{All: true}) //nolint:errcheck
	if got := m.ReferencedBy("gone"); len(got) != 1 || got[0] != "a" {
		t.Errorf("ReferencedBy = %v", got)
	}
	if err := m.PruneRoutes(map[string]bool{"r1": true}); err != nil {
		t.Fatal(err)
	}
	if got := m.ReferencedBy("gone"); len(got) != 0 {
		t.Errorf("after prune: %v", got)
	}
	m2, _ := New(dir)
	c, _ := m2.Client(a.Client.ID)
	if len(c.Routes) != 1 || c.Routes[0] != "r1" {
		t.Errorf("prune not persisted: %v", c.Routes)
	}
}

func TestAppleProfile_DescribesCAOnlyWhenIncluded(t *testing.T) {
	m, _ := newManager(t)
	iss, _ := m.Issue("a", 0, Access{All: true})
	p12, _ := m.PKCS12(iss, "correct horse battery", false)
	profile, _ := m.AppleProfile(iss, p12)
	if !strings.Contains(string(profile), "name-constrained") {
		t.Error("profile with the CA must say so")
	}
	// Simulate a CA from an earlier version (unrestricted).
	m.mu.Lock()
	old := *m.caCert
	old.PermittedDNSDomains = nil
	m.caCert = &old
	m.mu.Unlock()
	profile, _ = m.AppleProfile(iss, p12)
	if strings.Contains(string(profile), "com.apple.security.root") || strings.Contains(string(profile), "name-constrained") {
		t.Error("an unrestricted CA must be neither included nor described")
	}
}
