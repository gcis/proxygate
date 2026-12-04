package proxy_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gcis/proxygate/internal/config"
	"github.com/gcis/proxygate/internal/mtls"
	"github.com/gcis/proxygate/internal/proxy"
)

type testAuthority struct{ m *mtls.Manager }

func (a testAuthority) Pool() *x509.CertPool { return a.m.Pool() }
func (a testAuthority) Authorize(c *x509.Certificate) (proxy.ClientIdentity, error) {
	cl, err := a.m.Authorize(c)
	return proxy.ClientIdentity{ID: cl.ID, Name: cl.Name, Serial: cl.Serial, Fingerprint: cl.Fingerprint}, err
}

// serverCert writes a self-signed server certificate for names and returns
// the file paths and a pool trusting it.
func serverCert(t *testing.T, names ...string) (string, string, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     names,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)      //nolint:errcheck
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600) //nolint:errcheck
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

func tlsPair(t *testing.T, iss *mtls.Issued) tls.Certificate {
	t.Helper()
	c, err := tls.X509KeyPair(iss.CertPEM, iss.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type mtlsHarness struct {
	t         *testing.T
	httpsPort int
	httpPort  int
	pool      *x509.CertPool
	ca        *mtls.Manager
	mgr       *config.Manager
}

// get performs an HTTPS request with SNI and Host set to host, presenting
// cert if non-nil. It reports whether the server asked for a certificate.
func (h *mtlsHarness) get(host, path string, cert *tls.Certificate, hdr map[string]string) (int, string, bool) {
	h.t.Helper()
	var asked atomic.Bool
	tc := &tls.Config{
		RootCAs:    h.pool,
		ServerName: host,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked.Store(true)
			if cert == nil {
				return &tls.Certificate{}, nil
			}
			return cert, nil
		},
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+path, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("GET https://%s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), asked.Load()
}

func newMTLSHarness(t *testing.T, routes func(certFile, keyFile string, bport int) []config.ProxyRoute) *mtlsHarness {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok cn="+r.Header.Get(proxy.HeaderClientCN)+" id="+r.Header.Get(proxy.HeaderClientID)) //nolint:errcheck
	}))
	t.Cleanup(backend.Close)

	certFile, keyFile, pool := serverCert(t, "secure.test", "open.test")
	mgr, err := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	h := &mtlsHarness{t: t, httpPort: freePort(t), httpsPort: freePort(t), pool: pool, mgr: mgr}
	_ = mgr.Update(func(c *config.Config) {
		c.Server.HTTPPort, c.Server.HTTPSPort = h.httpPort, h.httpsPort
		c.Routes = routes(certFile, keyFile, backendPort(t, backend))
	})

	h.ca, err = mtls.New(filepath.Join(t.TempDir(), "mtls"))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ca.EnsureCA(); err != nil {
		t.Fatal(err)
	}
	engine := proxy.NewEngine(mgr, silentLogger())
	engine.SetClientAuth(testAuthority{h.ca})
	if err := engine.Start(mgr.Get()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		engine.Stop(ctx) //nolint:errcheck
	})
	waitListening(t, h.httpPort)
	waitListening(t, h.httpsPort)
	return h
}

func tlsRoute(id, domain, prefix, certFile, keyFile string, bport int, mode string) config.ProxyRoute {
	return config.ProxyRoute{ID: id, Domain: domain, PathPrefix: prefix, TargetHost: "127.0.0.1", TargetPort: bport,
		Enabled: true, TLSEnabled: true, CertFile: certFile, KeyFile: keyFile, MTLS: mode}
}

func TestMTLS_RouteLevelEnforcement(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire),
			tlsRoute("open", "open.test", "", cf, kf, bport, ""),
		}
	})
	good, _ := h.ca.Issue("alice", 0)
	goodPair := tlsPair(t, good)

	// No certificate → 403 on the protected domain.
	if code, _, asked := h.get("secure.test", "/", nil, nil); code != http.StatusForbidden || !asked {
		t.Errorf("no cert: code=%d asked=%v", code, asked)
	}

	// Valid certificate → proxied, identity forwarded.
	code, body, _ := h.get("secure.test", "/", &goodPair, nil)
	if code != http.StatusOK || body != "ok cn=alice id="+good.Client.ID {
		t.Errorf("valid cert: %d %q", code, body)
	}

	// Forged identity headers are stripped and replaced.
	_, body, _ = h.get("secure.test", "/", &goodPair, map[string]string{proxy.HeaderClientCN: "root"})
	if body != "ok cn=alice id="+good.Client.ID {
		t.Errorf("forged header leaked: %q", body)
	}
	_, body, _ = h.get("open.test", "/", nil, map[string]string{proxy.HeaderClientCN: "root", proxy.HeaderClientID: "x"})
	if body != "ok cn= id=" {
		t.Errorf("forged header on open route leaked: %q", body)
	}

	// A domain with no mTLS route never asks for a certificate.
	if code, _, asked := h.get("open.test", "/", nil, nil); code != http.StatusOK || asked {
		t.Errorf("open domain: code=%d asked=%v", code, asked)
	}

	// Revocation applies immediately.
	if _, err := h.ca.Revoke(good.Client.ID); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.get("secure.test", "/", &goodPair, nil); code != http.StatusForbidden {
		t.Errorf("revoked cert: code=%d", code)
	}

	// SNI for the open domain with Host of the protected one: no cert was
	// requested, so the request must be refused rather than slip through.
	bob, _ := h.ca.Issue("bob", 0)
	bobPair := tlsPair(t, bob)
	var asked atomic.Bool
	tc := &tls.Config{RootCAs: h.pool, ServerName: "open.test", Certificates: []tls.Certificate{bobPair},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { asked.Store(true); return &bobPair, nil }}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+"/", nil)
	req.Host = "secure.test"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("SNI/Host mismatch: code=%d", resp.StatusCode)
	}
}

func TestMTLS_CertificateFromOtherCARejectedAtHandshake(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	other, _ := mtls.New(filepath.Join(t.TempDir(), "other"))
	foreign, _ := other.Issue("mallory", 0)
	pair := tlsPair(t, foreign)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		RootCAs: h.pool, ServerName: "secure.test",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil },
	}}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+"/", nil)
	req.Host = "secure.test"
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("foreign certificate must fail, got %d", resp.StatusCode)
	}
}

func TestMTLS_PathPrefixAndAllowList(t *testing.T) {
	var admin config.ProxyRoute
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		admin = tlsRoute("admin", "secure.test", "/admin", cf, kf, bport, config.MTLSRequire)
		return []config.ProxyRoute{
			tlsRoute("site", "secure.test", "", cf, kf, bport, ""),
			admin,
		}
	})
	alice, _ := h.ca.Issue("alice", 0)
	bob, _ := h.ca.Issue("bob", 0)
	alicePair, bobPair := tlsPair(t, alice), tlsPair(t, bob)

	// The catch-all route stays public; the certificate request is optional.
	if code, _, _ := h.get("secure.test", "/", nil, nil); code != http.StatusOK {
		t.Errorf("public path: %d", code)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", nil, nil); code != http.StatusForbidden {
		t.Errorf("admin without cert: %d", code)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", &bobPair, nil); code != http.StatusOK {
		t.Errorf("admin with any valid cert: %d", code)
	}

	// Restrict /admin to alice.
	if _, err := h.mgr.ModifyRoute("admin", func(r *config.ProxyRoute) error {
		r.MTLSAllowedClients = []string{alice.Client.ID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", &bobPair, nil); code != http.StatusForbidden {
		t.Errorf("bob not on allow list: %d", code)
	}
	if code, body, _ := h.get("secure.test", "/admin/x", &alicePair, nil); code != http.StatusOK {
		t.Errorf("alice on allow list: %d %s", code, body)
	}
}

func TestMTLS_GlobalDefaultAndOverride(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, ""),
			tlsRoute("open", "open.test", "", cf, kf, bport, config.MTLSOff),
		}
	})
	if code, _, _ := h.get("secure.test", "/", nil, nil); code != http.StatusOK {
		t.Fatalf("global off: %d", code)
	}
	_ = h.mgr.Update(func(c *config.Config) { c.MTLS.Mode = config.MTLSRequire })
	if code, _, asked := h.get("secure.test", "/", nil, nil); code != http.StatusForbidden || !asked {
		t.Errorf("global require (hot reload): code=%d asked=%v", code, asked)
	}
	if code, _, asked := h.get("open.test", "/", nil, nil); code != http.StatusOK || asked {
		t.Errorf("route override off: code=%d asked=%v", code, asked)
	}
}

func TestMTLS_HTTPOnlyRouteFailsClosed(t *testing.T) {
	engine, _ := newTestEngine(t, []config.ProxyRoute{
		{Domain: "plain.test", TargetHost: "127.0.0.1", TargetPort: 1, Enabled: true, MTLS: config.MTLSRequire},
	})
	req := httptest.NewRequest(http.MethodGet, "http://plain.test/", nil)
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("HTTP-only route requiring mTLS: %d", w.Code)
	}
}
