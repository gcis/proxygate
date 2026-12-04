// Package mtls runs ProxyGate's built-in client certificate authority for
// mutual TLS: it keeps a CA, issues client certificates, tracks revocation
// and decides whether a certificate presented by a client is acceptable.
//
// State lives in one directory (data/mtls by default):
//
//	ca.crt        the CA certificate (safe to share)
//	ca.key        the CA private key (0600; anyone holding it can mint access)
//	clients.json  every certificate issued, with its revocation state
//
// Client private keys are generated, handed to the caller once and never
// stored. A certificate is only accepted if it was signed by the current CA
// AND its serial is in clients.json and not revoked, so deleting the
// registry fails closed instead of reopening access.
package mtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const (
	caCertName  = "ca.crt"
	caKeyName   = "ca.key"
	clientsName = "clients.json"

	caValidity = 10 * 365 * 24 * time.Hour

	// DefaultClientValidity is used when the caller does not choose one.
	DefaultClientValidity = 365 * 24 * time.Hour
	// MaxClientValidity bounds client certificates to well inside the CA's life.
	MaxClientValidity = 5 * 365 * 24 * time.Hour
)

var (
	// ErrNoCA is returned when an operation needs the CA before one exists.
	ErrNoCA = errors.New("no client CA yet: issue a client certificate or enable mTLS to create one")
	// ErrNotFound is returned for an unknown client ID.
	ErrNotFound = errors.New("client certificate not found")
	// ErrUnavailable is returned for writes while the stored state could not be loaded.
	ErrUnavailable = errors.New("client CA state could not be loaded; fix or remove the files in the mtls directory")
)

// InvalidError reports a request the caller should fix (bad name, validity).
type InvalidError struct{ msg string }

func (e InvalidError) Error() string { return e.msg }

func invalidf(format string, args ...any) error {
	return InvalidError{msg: fmt.Sprintf(format, args...)}
}

// Client is one issued client certificate.
type Client struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Serial      string     `json:"serial"`
	Fingerprint string     `json:"fingerprint"`
	NotBefore   time.Time  `json:"not_before"`
	NotAfter    time.Time  `json:"not_after"`
	CreatedAt   time.Time  `json:"created_at"`
	Revoked     bool       `json:"revoked"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// Expired reports whether the certificate is past its NotAfter.
func (c Client) Expired(now time.Time) bool { return now.After(c.NotAfter) }

// CAInfo describes the CA certificate for display.
type CAInfo struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
}

// Issued is a freshly issued certificate together with its private key.
type Issued struct {
	Client  Client
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// Manager owns the CA and the client registry. It is safe for concurrent use.
type Manager struct {
	mu      sync.RWMutex
	dir     string
	loadErr error

	caCert *x509.Certificate
	caKey  crypto.Signer
	caPEM  []byte
	pool   *x509.CertPool

	clients []Client
	now     func() time.Time
}

// New loads the CA and registry from dir if they exist. A load failure is
// returned but the Manager is still usable: it accepts no certificates and
// refuses writes, so nothing on disk is overwritten.
func New(dir string) (*Manager, error) {
	m := &Manager{dir: dir, now: time.Now}
	if err := m.load(); err != nil {
		m.loadErr = err
		m.caCert, m.caKey, m.caPEM, m.pool, m.clients = nil, nil, nil, nil, nil
		return m, err
	}
	return m, nil
}

// Dir returns the state directory.
func (m *Manager) Dir() string { return m.dir }

// LoadError reports why stored state could not be loaded, if it could not.
func (m *Manager) LoadError() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.loadErr
}

func (m *Manager) load() error {
	certPEM, err := os.ReadFile(filepath.Join(m.dir, caCertName))
	if os.IsNotExist(err) {
		if _, kerr := os.Stat(filepath.Join(m.dir, caKeyName)); kerr == nil {
			return fmt.Errorf("%s exists without %s", caKeyName, caCertName)
		}
		return m.loadClients()
	}
	if err != nil {
		return fmt.Errorf("reading CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(m.dir, caKeyName))
	if err != nil {
		return fmt.Errorf("reading CA key: %w", err)
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}
	key, err := parseKeyPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("CA key: %w", err)
	}
	if !publicKeysEqual(cert.PublicKey, key.Public()) {
		return errors.New("CA key does not match CA certificate")
	}
	m.setCA(cert, key, certPEM)
	return m.loadClients()
}

func (m *Manager) loadClients() error {
	data, err := os.ReadFile(filepath.Join(m.dir, clientsName))
	if os.IsNotExist(err) {
		m.clients = nil
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", clientsName, err)
	}
	var clients []Client
	if err := json.Unmarshal(data, &clients); err != nil {
		return fmt.Errorf("parsing %s: %w", clientsName, err)
	}
	m.clients = clients
	return nil
}

func (m *Manager) setCA(cert *x509.Certificate, key crypto.Signer, certPEM []byte) {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	m.caCert, m.caKey, m.caPEM, m.pool = cert, key, certPEM, pool
}

// HasCA reports whether a CA exists.
func (m *Manager) HasCA() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.caCert != nil
}

// EnsureCA creates the CA if there is none yet.
func (m *Manager) EnsureCA() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureCALocked()
}

func (m *Manager) ensureCALocked() error {
	if m.loadErr != nil {
		return ErrUnavailable
	}
	if m.caCert != nil {
		return nil
	}
	return m.newCALocked()
}

func (m *Manager) newCALocked() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := m.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ProxyGate Client CA " + now.UTC().Format("2006-01-02"),
			Organization: []string{"ProxyGate"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return fmt.Errorf("creating %s: %w", m.dir, err)
	}
	// Key first: a crash between the writes leaves a key without a
	// certificate, which load reports instead of silently replacing.
	if err := writeAtomic(filepath.Join(m.dir, caKeyName), keyPEM, 0600); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(m.dir, caCertName), certPEM, 0644); err != nil {
		return err
	}
	m.setCA(cert, key, certPEM)
	return nil
}

// RotateCA replaces the CA with a new one. Every certificate issued by the
// old CA is marked revoked: clients need new certificates.
func (m *Manager) RotateCA() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return ErrUnavailable
	}
	now := m.now().UTC()
	prev := append([]Client(nil), m.clients...)
	for i := range m.clients {
		if !m.clients[i].Revoked {
			m.clients[i].Revoked = true
			m.clients[i].RevokedAt = &now
		}
	}
	if err := m.saveClientsLocked(); err != nil {
		m.clients = prev
		return err
	}
	return m.newCALocked()
}

// CAInfo describes the CA, or returns nil when there is none.
func (m *Manager) CAInfo() *CAInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.caCert == nil {
		return nil
	}
	return &CAInfo{
		Subject:     m.caCert.Subject.CommonName,
		Fingerprint: Fingerprint(m.caCert),
		NotBefore:   m.caCert.NotBefore,
		NotAfter:    m.caCert.NotAfter,
	}
}

// CAPEM returns the CA certificate in PEM form, or nil.
func (m *Manager) CAPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.caPEM...)
}

// Pool returns the pool of trusted client CAs, or nil when there is none.
func (m *Manager) Pool() *x509.CertPool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pool
}

// Clients returns a copy of every issued certificate, newest first.
func (m *Manager) Clients() []Client {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Client, len(m.clients))
	for i, c := range m.clients {
		out[len(m.clients)-1-i] = c
	}
	return out
}

// Client returns the client with the given ID.
func (m *Manager) Client(id string) (Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.clients {
		if c.ID == id {
			return c, true
		}
	}
	return Client{}, false
}

// Issue creates a client certificate with the given display name. The CA is
// created first if needed.
func (m *Manager) Issue(name string, validity time.Duration) (*Issued, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, invalidf("name is required")
	}
	if len(name) > 64 {
		return nil, invalidf("name is too long (max 64 characters)")
	}
	if validity <= 0 {
		validity = DefaultClientValidity
	}
	if validity > MaxClientValidity {
		return nil, invalidf("validity is too long (max %d days)", int(MaxClientValidity.Hours()/24))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureCALocked(); err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := m.now()
	notAfter := now.Add(validity)
	if notAfter.After(m.caCert.NotAfter) {
		notAfter = m.caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   name,
			Organization: []string{"ProxyGate client"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	client := Client{
		ID:          "client_" + hex.EncodeToString(serial.Bytes()[:8]),
		Name:        name,
		Serial:      serialHex(cert.SerialNumber),
		Fingerprint: Fingerprint(cert),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		CreatedAt:   now.UTC(),
	}
	m.clients = append(m.clients, client)
	if err := m.saveClientsLocked(); err != nil {
		m.clients = m.clients[:len(m.clients)-1]
		return nil, err
	}

	return &Issued{
		Client:  client,
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// PKCS12 bundles an issued certificate, its key and the CA into a
// password-protected .p12 file for import into browsers and OS key stores.
// legacy selects the older 3DES encoding that pre-2023 macOS, Windows and
// Android key stores require; otherwise AES-256 is used.
func (m *Manager) PKCS12(iss *Issued, password string, legacy bool) ([]byte, error) {
	m.mu.RLock()
	ca := m.caCert
	m.mu.RUnlock()
	enc := pkcs12.Modern2023
	if legacy {
		enc = pkcs12.LegacyDES
	}
	var chain []*x509.Certificate
	if ca != nil {
		chain = []*x509.Certificate{ca}
	}
	return enc.Encode(iss.Key, iss.Cert, chain, password)
}

// Revoke marks a client certificate revoked. Revoking twice is not an error.
func (m *Manager) Revoke(id string) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return Client{}, ErrUnavailable
	}
	for i := range m.clients {
		if m.clients[i].ID != id {
			continue
		}
		if m.clients[i].Revoked {
			return m.clients[i], nil
		}
		now := m.now().UTC()
		prev := m.clients[i]
		m.clients[i].Revoked = true
		m.clients[i].RevokedAt = &now
		if err := m.saveClientsLocked(); err != nil {
			m.clients[i] = prev
			return Client{}, err
		}
		return m.clients[i], nil
	}
	return Client{}, ErrNotFound
}

// Authorize decides whether cert, presented by a client and already chain
// verified by the TLS stack, may be accepted. It re-checks the signature
// against the current CA so that resumed TLS sessions from before a CA
// rotation are not honoured.
func (m *Manager) Authorize(cert *x509.Certificate) (Client, error) {
	if cert == nil {
		return Client{}, errors.New("no client certificate")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.caCert == nil {
		return Client{}, ErrNoCA
	}
	if err := cert.CheckSignatureFrom(m.caCert); err != nil {
		return Client{}, errors.New("certificate not issued by the current client CA")
	}
	now := m.now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return Client{}, errors.New("certificate is expired or not yet valid")
	}
	serial := serialHex(cert.SerialNumber)
	for _, c := range m.clients {
		if c.Serial != serial {
			continue
		}
		if c.Revoked {
			return Client{}, errors.New("certificate has been revoked")
		}
		return c, nil
	}
	return Client{}, errors.New("certificate is not in the client registry")
}

func (m *Manager) saveClientsLocked() error {
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return fmt.Errorf("creating %s: %w", m.dir, err)
	}
	clients := m.clients
	if clients == nil {
		clients = []Client{}
	}
	data, err := json.MarshalIndent(clients, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(m.dir, clientsName), data, 0600)
}

// Fingerprint is the colon-separated SHA-256 of the certificate's DER bytes.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func serialHex(n *big.Int) string { return strings.ToUpper(n.Text(16)) }

func randomSerial() (*big.Int, error) {
	// 128 random bits, top bit cleared so the DER encoding stays positive and
	// at least 8 bytes long for the client ID.
	for {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		if err != nil {
			return nil, err
		}
		if len(n.Bytes()) >= 8 {
			return n, nil
		}
	}
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM key found")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported key type")
	}
	return signer, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	ea, ok := a.(equaler)
	return ok && ea.Equal(b)
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("renaming %s: %w", path, err)
	}
	return nil
}
