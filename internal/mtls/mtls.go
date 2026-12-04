// Package mtls runs ProxyGate's built-in client certificate authority for
// mutual TLS: it keeps a CA, issues client certificates, tracks revocation
// and decides whether a certificate presented by a client is acceptable.
//
// State lives in one directory (data/mtls by default):
//
//	ca.crt        the CA certificate (safe to share)
//	ca.key        the CA private key (0600; with write access to clients.json
//	              as well, it can be used to mint accepted certificates)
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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const (
	caCertName  = "ca.crt"
	caKeyName   = "ca.key"
	clientsName = "clients.json"
	// nextSuffix marks a new CA staged during creation or rotation; see writeCA.
	nextSuffix = ".next"
	// restrictedDomain is the only namespace the CA may vouch for (RFC 2606
	// reserves .invalid, so no real site can be under it).
	restrictedDomain = "client.proxygate.invalid"

	// MaxNameLength is the longest client name, in characters.
	MaxNameLength = 64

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

	// Access: which routes the certificate opens. AllRoutes opens every
	// route that requires a client certificate; otherwise only the route
	// IDs in Routes.
	AllRoutes bool     `json:"all_routes"`
	Routes    []string `json:"routes"`
}

// Expired reports whether the certificate is past its NotAfter.
func (c Client) Expired(now time.Time) bool { return now.After(c.NotAfter) }

// Opens reports whether the certificate grants access to the route.
func (c Client) Opens(routeID string) bool {
	if c.AllRoutes {
		return true
	}
	for _, r := range c.Routes {
		if r == routeID {
			return true
		}
	}
	return false
}

// Access is the set of routes a certificate opens.
type Access struct {
	All    bool
	Routes []string
}

func (a Access) normalized() (Access, error) {
	if a.All {
		return Access{All: true}, nil
	}
	seen := map[string]bool{}
	var routes []string
	for _, r := range a.Routes {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		routes = append(routes, r)
	}
	if len(routes) == 0 {
		return Access{}, invalidf("choose at least one site, or all protected sites")
	}
	return Access{Routes: routes}, nil
}

// CAInfo describes the CA certificate for display.
type CAInfo struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	// Restricted is true when the CA can only issue client certificates and
	// is name-constrained so it cannot vouch for websites or email addresses.
	// Only then does the Apple profile install it as trusted. (macOS ignores
	// the CA's EKU for some policies, e.g. 802.1X and IPsec with CN-only
	// certificates, so ca.key must still be guarded.)
	Restricted bool `json:"restricted"`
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

	// listeners run, outside the lock, after a revocation or CA rotation so
	// the proxy can drop connections that are no longer authorized.
	listeners []func()
}

// OnChange registers fn to run after a certificate is revoked or the CA is
// rotated.
func (m *Manager) OnChange(fn func()) {
	m.mu.Lock()
	m.listeners = append(m.listeners, fn)
	m.mu.Unlock()
}

func (m *Manager) notify() {
	m.mu.RLock()
	fns := append([]func(){}, m.listeners...)
	m.mu.RUnlock()
	for _, fn := range fns {
		fn()
	}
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
	if err := m.recoverStagedCA(); err != nil {
		return err
	}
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

// recoverStagedCA finishes or discards a CA write interrupted by a crash or
// I/O error. writeCA stages both files as *.next, then renames the key and
// then the certificate. So:
//   - key.next and crt.next both present: nothing was swapped yet; the old
//     CA is intact and the staged files are discarded.
//   - only crt.next present: the key was swapped; complete the swap if the
//     staged certificate matches the key now in place.
func (m *Manager) recoverStagedCA() error {
	keyNext := filepath.Join(m.dir, caKeyName+nextSuffix)
	crtNext := filepath.Join(m.dir, caCertName+nextSuffix)
	_, kerr := os.Stat(keyNext)
	_, cerr := os.Stat(crtNext)
	switch {
	case kerr == nil:
		_ = os.Remove(keyNext)
		_ = os.Remove(crtNext)
		return nil
	case cerr == nil:
		certPEM, err := os.ReadFile(crtNext)
		if err != nil {
			return fmt.Errorf("reading staged CA certificate: %w", err)
		}
		keyPEM, err := os.ReadFile(filepath.Join(m.dir, caKeyName))
		if err != nil {
			return fmt.Errorf("reading CA key: %w", err)
		}
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			return fmt.Errorf("staged CA certificate: %w", err)
		}
		key, err := parseKeyPEM(keyPEM)
		if err != nil {
			return fmt.Errorf("CA key: %w", err)
		}
		if !publicKeysEqual(cert.PublicKey, key.Public()) {
			return fmt.Errorf("staged %s does not match %s; restore the CA files from a backup", caCertName+nextSuffix, caKeyName)
		}
		if err := renameFile(crtNext, filepath.Join(m.dir, caCertName)); err != nil {
			return fmt.Errorf("completing interrupted CA rotation: %w", err)
		}
		return syncDir(m.dir)
	}
	return nil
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
	// Certificates issued before per-certificate access existed have no
	// all_routes field; they opened every protected route, so keep that.
	var stored []struct {
		Client
		AllRoutes *bool `json:"all_routes"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return fmt.Errorf("parsing %s: %w", clientsName, err)
	}
	clients := make([]Client, len(stored))
	for i, sc := range stored {
		clients[i] = sc.Client
		clients[i].AllRoutes = sc.AllRoutes == nil || *sc.AllRoutes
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
	cert, key, certPEM, keyPEM, err := m.generateCA()
	if err != nil {
		return err
	}
	if err := m.writeCA(certPEM, keyPEM); err != nil {
		return err
	}
	m.setCA(cert, key, certPEM)
	return nil
}

// generateCA creates a new CA in memory only.
func (m *Manager) generateCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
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
		// Restrict the CA so a device that trusts it (needed on macOS for
		// browsers to offer the client certificate) cannot be fooled by a
		// website certificate it signed: it may only issue client
		// certificates, and any name it vouches for must be under a
		// reserved .invalid domain, with no IP addresses.
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{restrictedDomain},
		PermittedEmailAddresses:     []string{restrictedDomain},
		PermittedURIDomains:         []string{restrictedDomain},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM, nil
}

// writeCA replaces ca.key and ca.crt as close to atomically as two files
// allow: both are staged and synced as *.next first, then renamed key first.
// If anything fails before the renames the old CA is untouched; an
// interruption between the two renames is completed by recoverStagedCA on
// the next start. A failure in between also marks the manager unavailable,
// so it stops trusting anything until restarted.
func (m *Manager) writeCA(certPEM, keyPEM []byte) error {
	if err := ensureDir(m.dir); err != nil {
		return err
	}
	keyPath, crtPath := filepath.Join(m.dir, caKeyName), filepath.Join(m.dir, caCertName)
	if err := writeAtomic(keyPath+nextSuffix, keyPEM, 0600); err != nil {
		return err
	}
	if err := writeAtomic(crtPath+nextSuffix, certPEM, 0644); err != nil {
		_ = os.Remove(keyPath + nextSuffix)
		return err
	}
	if err := renameFile(keyPath+nextSuffix, keyPath); err != nil {
		_ = os.Remove(keyPath + nextSuffix)
		_ = os.Remove(crtPath + nextSuffix)
		return fmt.Errorf("installing CA key: %w", err)
	}
	if err := renameFile(crtPath+nextSuffix, crtPath); err != nil {
		// The new key is in place but the old certificate is not replaced.
		// Trust nothing now; recoverStagedCA completes this on restart.
		m.loadErr = fmt.Errorf("CA rotation interrupted (restart ProxyGate to complete it): %w", err)
		m.caCert, m.caKey, m.caPEM, m.pool = nil, nil, nil, nil
		return m.loadErr
	}
	return syncDir(m.dir)
}

// RotateCA replaces the CA with a new one. Every certificate issued by the
// old CA is marked revoked: clients need new certificates.
//
// The new CA is written before the registry is touched. If the CA cannot be
// written nothing changes. If the registry update fails afterwards, the old
// certificates are refused anyway because they no longer chain to the CA.
func (m *Manager) RotateCA() error {
	err := m.rotateCA()
	m.notify()
	return err
}

func (m *Manager) rotateCA() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return ErrUnavailable
	}
	cert, key, certPEM, keyPEM, err := m.generateCA()
	if err != nil {
		return err
	}
	if err := m.writeCA(certPEM, keyPEM); err != nil {
		return err
	}
	m.setCA(cert, key, certPEM)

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
		return fmt.Errorf("CA rotated, but recording the revocations failed (old certificates are refused regardless): %w", err)
	}
	return nil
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
		Restricted:  isRestricted(m.caCert),
	}
}

// isRestricted reports whether ca carries the client-only, name-constrained
// limits set by generateCA (CAs from earlier versions do not).
func isRestricted(ca *x509.Certificate) bool {
	if !ca.PermittedDNSDomainsCritical || len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return false
	}
	underInvalid := func(names []string) bool {
		if len(names) == 0 {
			return false
		}
		for _, n := range names {
			if !strings.HasSuffix(n, ".invalid") {
				return false
			}
		}
		return true
	}
	if !underInvalid(ca.PermittedDNSDomains) || !underInvalid(ca.PermittedEmailAddresses) || !underInvalid(ca.PermittedURIDomains) {
		return false
	}
	// Every IPv4 and IPv6 address must be excluded.
	all4, all6 := false, false
	for _, n := range ca.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		if ones == 0 && bits == 32 {
			all4 = true
		}
		if ones == 0 && bits == 128 {
			all6 = true
		}
	}
	return all4 && all6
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
func (m *Manager) Issue(name string, validity time.Duration, access Access) (*Issued, error) {
	name = strings.TrimSpace(name)
	if err := validateName(name); err != nil {
		return nil, err
	}
	access, err := access.normalized()
	if err != nil {
		return nil, err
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
		AllRoutes:   access.All,
		Routes:      access.Routes,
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
// By default it uses the 3DES encoding every key store accepts (Android and
// older macOS, iOS and Windows report a "wrong password" for AES files);
// with a generated or 12+ character password that is still strong. modern
// selects AES-256 for platforms that require it.
func (m *Manager) PKCS12(iss *Issued, password string, modern bool) ([]byte, error) {
	m.mu.RLock()
	ca := m.caCert
	m.mu.RUnlock()
	// 2048 MAC iterations instead of the library's legacy default of 1, which
	// made chosen passwords cheap to brute-force offline. Key stores accept
	// this (OpenSSL exports the same).
	enc := pkcs12.LegacyDES.WithIterations(2048)
	if modern {
		enc = pkcs12.Modern2023
	}
	var chain []*x509.Certificate
	if ca != nil {
		chain = []*x509.Certificate{ca}
	}
	return enc.Encode(iss.Key, iss.Cert, chain, password)
}

// SetAccess changes which routes a certificate opens. Live connections that
// lose access are cut (via the change listeners).
func (m *Manager) SetAccess(id string, access Access) (Client, error) {
	access, err := access.normalized()
	if err != nil {
		return Client{}, err
	}
	c, err := m.updateClient(id, func(c *Client) {
		c.AllRoutes, c.Routes = access.All, access.Routes
	})
	if err == nil {
		m.notify()
	}
	return c, err
}

// ForgetRoute removes a deleted route from every certificate's access list.
func (m *Manager) ForgetRoute(routeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return ErrUnavailable
	}
	prev := make([]Client, len(m.clients))
	copy(prev, m.clients)
	changed := false
	for i := range m.clients {
		var keep []string
		for _, r := range m.clients[i].Routes {
			if r == routeID {
				changed = true
				continue
			}
			keep = append(keep, r)
		}
		m.clients[i].Routes = keep
	}
	if !changed {
		return nil
	}
	if err := m.saveClientsLocked(); err != nil {
		m.clients = prev
		return err
	}
	return nil
}

func (m *Manager) updateClient(id string, fn func(*Client)) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return Client{}, ErrUnavailable
	}
	for i := range m.clients {
		if m.clients[i].ID != id {
			continue
		}
		prev := m.clients[i]
		fn(&m.clients[i])
		if err := m.saveClientsLocked(); err != nil {
			m.clients[i] = prev
			return Client{}, err
		}
		return m.clients[i], nil
	}
	return Client{}, ErrNotFound
}

// AppleProfile wraps a .p12 (and, if the CA is restricted, the CA itself)
// in an Apple configuration profile (.mobileconfig): one file that installs
// the certificate on macOS, iOS and iPadOS and makes the system consider it
// valid, so Safari and Chrome offer it. The .p12 password is not included;
// the installer asks for it.
func (m *Manager) AppleProfile(iss *Issued, p12 []byte) ([]byte, error) {
	m.mu.RLock()
	ca := m.caCert
	m.mu.RUnlock()
	uuid := func() string {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	}
	esc := func(v string) string {
		var b strings.Builder
		_ = xmlEscape(&b, v)
		return b.String()
	}
	b64 := func(d []byte) string { return base64Wrap(d) }
	base := "io.proxygate.client." + iss.Client.ID
	var payloads strings.Builder
	fmt.Fprintf(&payloads, `		<dict>
			<key>PayloadType</key><string>com.apple.security.pkcs12</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>%s.identity</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadDisplayName</key><string>Client certificate %s</string>
			<key>PayloadCertificateFileName</key><string>%s.p12</string>
			<key>PayloadContent</key>
			<data>
%s
			</data>
		</dict>
`, base, uuid(), esc(iss.Client.Name), esc(iss.Client.Name), b64(p12))
	includeCA := ca != nil && isRestricted(ca)
	if includeCA {
		fmt.Fprintf(&payloads, `		<dict>
			<key>PayloadType</key><string>com.apple.security.root</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>%s.ca</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadDisplayName</key><string>%s (client certificates only)</string>
			<key>PayloadCertificateFileName</key><string>proxygate-client-ca.crt</string>
			<key>PayloadContent</key>
			<data>
%s
			</data>
		</dict>
`, base, uuid(), esc(ca.Subject.CommonName), b64(ca.Raw))
	}
	profile := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
%s	</array>
	<key>PayloadDisplayName</key><string>ProxyGate access: %s</string>
	<key>PayloadDescription</key><string>Installs the client certificate "%s" so this device can open sites protected by ProxyGate.%s</string>
	<key>PayloadIdentifier</key><string>%s</string>
	<key>PayloadOrganization</key><string>ProxyGate</string>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadUUID</key><string>%s</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadRemovalDisallowed</key><false/>
</dict>
</plist>
`, payloads.String(), esc(iss.Client.Name), esc(iss.Client.Name), caNote(includeCA), base, uuid())
	return []byte(profile), nil
}

// Revoke marks a client certificate revoked. Revoking twice is not an error.
func (m *Manager) Revoke(id string) (Client, error) {
	c, changed, err := m.revoke(id)
	if changed {
		m.notify()
	}
	return c, err
}

func (m *Manager) revoke(id string) (Client, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return Client{}, false, ErrUnavailable
	}
	for i := range m.clients {
		if m.clients[i].ID != id {
			continue
		}
		if m.clients[i].Revoked {
			return m.clients[i], false, nil
		}
		now := m.now().UTC()
		prev := m.clients[i]
		m.clients[i].Revoked = true
		m.clients[i].RevokedAt = &now
		if err := m.saveClientsLocked(); err != nil {
			m.clients[i] = prev
			return Client{}, false, err
		}
		return m.clients[i], true, nil
	}
	return Client{}, false, ErrNotFound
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
	if err := ensureDir(m.dir); err != nil {
		return err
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
	return ColonHex(sum[:])
}

// ColonHex formats b as upper-case hex pairs joined by colons (AB:CD:...).
func ColonHex(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// validateName accepts 1-64 printable characters. Control characters would
// make the certificate unusable: the name is sent to backends in an HTTP
// header, and Go refuses header values containing them.
func validateName(name string) error {
	if name == "" {
		return invalidf("name is required")
	}
	if !utf8.ValidString(name) {
		return invalidf("name must be valid UTF-8")
	}
	if utf8.RuneCountInString(name) > MaxNameLength {
		return invalidf("name is too long (max %d characters)", MaxNameLength)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return invalidf("name may only contain printable characters")
		}
	}
	return nil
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

// renameFile is os.Rename; tests replace it to simulate I/O failures.
var renameFile = os.Rename

// ensureDir creates dir if needed and makes sure only the owner can use it,
// tightening an existing directory too.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("securing %s: %w", dir, err)
	}
	return nil
}

// writeAtomic writes data to path through a new, uniquely named temporary
// file in the same directory: it never follows or reuses an existing file or
// symlink, sets perm explicitly (independent of umask), and syncs the data
// before renaming it into place.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := renameFile(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("renaming %s: %w", path, err)
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes completed renames in dir durable. Not every platform can
// sync a directory (Windows cannot); that is not treated as an error.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
	return nil
}

func caNote(included bool) string {
	if !included {
		return ""
	}
	return " It also installs the ProxyGate CA, which is name-constrained so it cannot vouch for websites or email addresses. Remove this profile when you no longer use the certificate or after the CA is rotated."
}

// PruneRoutes removes route IDs that are not in valid from every
// certificate's access list (e.g. routes deleted while the CA state could
// not be saved, or a restored backup), so a future route reusing an old ID
// is never opened by certificates granted the old one.
func (m *Manager) PruneRoutes(valid map[string]bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return ErrUnavailable
	}
	prev := make([]Client, len(m.clients))
	copy(prev, m.clients)
	changed := false
	for i := range m.clients {
		var keep []string
		for _, r := range m.clients[i].Routes {
			if valid[r] {
				keep = append(keep, r)
			} else {
				changed = true
			}
		}
		m.clients[i].Routes = keep
	}
	if !changed {
		return nil
	}
	if err := m.saveClientsLocked(); err != nil {
		m.clients = prev
		return err
	}
	return nil
}

// ReferencedBy returns the names of certificates (revoked ones included)
// whose access list names routeID.
func (m *Manager) ReferencedBy(routeID string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var names []string
	for _, c := range m.clients {
		for _, r := range c.Routes {
			if r == routeID {
				names = append(names, c.Name)
				break
			}
		}
	}
	return names
}

func xmlEscape(b *strings.Builder, v string) error {
	return xml.EscapeText(b, []byte(v))
}

// base64Wrap encodes d as base64 in 64-character lines, as plist <data> uses.
func base64Wrap(d []byte) string {
	enc := base64.StdEncoding.EncodeToString(d)
	var b strings.Builder
	for i := 0; i < len(enc); i += 64 {
		end := i + 64
		if end > len(enc) {
			end = len(enc)
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("\t\t\t" + enc[i:end])
	}
	return b.String()
}
