package proxy_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gcis/proxygate/internal/config"
	"github.com/gcis/proxygate/internal/mtls"
	"github.com/gcis/proxygate/internal/proxy"
)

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

// backendHandler echoes the identity headers and path it receives, every
// header whose name mentions "client" (to catch spoofed variants), and acts
// as a line-echo server for "Upgrade: echo" requests.
func backendHandler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") == "echo" {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n") //nolint:errcheck
		brw.Flush()                                                                                         //nolint:errcheck
		for {
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			brw.WriteString(line) //nolint:errcheck
			brw.Flush()           //nolint:errcheck
		}
	}
	if r.URL.Path == "/stream" {
		// Long-lived streaming response (like SSE) until the request ends.
		w.WriteHeader(http.StatusOK)
		for {
			if _, err := io.WriteString(w, "tick\n"); err != nil {
				return
			}
			http.NewResponseController(w).Flush() //nolint:errcheck
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	var extra []string
	for name, v := range r.Header {
		if strings.Contains(strings.ToLower(name), "client") && !legitIdentityHeaders[name] {
			extra = append(extra, name+"="+strings.Join(v, ","))
		}
	}
	sort.Strings(extra)
	fmt.Fprintf(w, "ok cn=%s id=%s path=%s extra=%v", r.Header.Get(proxy.HeaderClientCN), r.Header.Get(proxy.HeaderClientID), r.URL.Path, extra)
}

// legitIdentityHeaders are the exact names ProxyGate sets; anything else
// mentioning "client" reaching the backend is a leak.
var legitIdentityHeaders = map[string]bool{
	proxy.HeaderClientID: true, proxy.HeaderClientCN: true,
	proxy.HeaderClientSerial: true, proxy.HeaderClientFingerprint: true,
}

func (h *mtlsHarness) clientConfig(serverName string, cert *tls.Certificate, asked *atomic.Bool) *tls.Config {
	return &tls.Config{
		RootCAs:    h.pool,
		ServerName: serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if asked != nil {
				asked.Store(true)
			}
			if cert == nil {
				return &tls.Certificate{}, nil
			}
			return cert, nil
		},
	}
}

// get performs an HTTPS request with SNI and Host set to host, presenting
// cert if non-nil. It reports whether the server asked for a certificate.
func (h *mtlsHarness) get(host, path string, cert *tls.Certificate, hdr map[string]string) (int, string, bool) {
	h.t.Helper()
	var asked atomic.Bool
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: h.clientConfig(host, cert, &asked), DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+path, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header[k] = []string{v} // raw names, so non-canonical spellings are sent as-is
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("GET https://%s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), asked.Load()
}

// raw sends a request line with exactly the given target over TLS, so paths
// reach the proxy byte for byte (no client-side cleaning or escaping).
func (h *mtlsHarness) raw(host, target string, cert *tls.Certificate) (int, string) {
	h.t.Helper()
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(h.httpsPort), h.clientConfig(host, cert, nil))
	if err != nil {
		h.t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		h.t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func newMTLSHarness(t *testing.T, routes func(certFile, keyFile string, bport int) []config.ProxyRoute) *mtlsHarness {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(backendHandler))
	t.Cleanup(backend.Close)

	certFile, keyFile, pool := serverCert(t, "secure.test", "open.test")
	mgr, err := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	ports := freePorts(t, 2)
	h := &mtlsHarness{t: t, httpPort: ports[0], httpsPort: ports[1], pool: pool, mgr: mgr}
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
	engine.SetClientAuth(h.ca) // the real manager, as main wires it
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

func okBody(cn, id, path string) string {
	return fmt.Sprintf("ok cn=%s id=%s path=%s extra=[]", cn, id, path)
}

func TestMTLS_RouteLevelEnforcement(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire),
			tlsRoute("open", "open.test", "", cf, kf, bport, ""),
		}
	})
	good, _ := h.ca.Issue("alice", 0, mtls.Access{All: true})
	goodPair := tlsPair(t, good)

	code, body, asked := h.get("secure.test", "/", nil, nil)
	if code != http.StatusForbidden || !asked {
		t.Errorf("no cert: code=%d asked=%v", code, asked)
	}
	if strings.Contains(body, "revoked") || strings.Contains(body, "registry") {
		t.Errorf("403 must not explain the reason to the client: %q", body)
	}

	code, body, _ = h.get("secure.test", "/", &goodPair, nil)
	if code != http.StatusOK || body != okBody("alice", good.Client.ID, "/") {
		t.Errorf("valid cert: %d %q", code, body)
	}

	// A domain with no mTLS route never asks for a certificate.
	if code, _, asked := h.get("open.test", "/", nil, nil); code != http.StatusOK || asked {
		t.Errorf("open domain: code=%d asked=%v", code, asked)
	}

	// Revocation applies to the next request.
	if _, err := h.ca.Revoke(good.Client.ID); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.get("secure.test", "/", &goodPair, nil); code != http.StatusForbidden {
		t.Errorf("revoked cert: code=%d", code)
	}
}

func TestMTLS_ForgedIdentityHeadersStripped(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire),
			tlsRoute("open", "open.test", "", cf, kf, bport, ""),
		}
	})
	alice, _ := h.ca.Issue("alice", 0, mtls.Access{All: true})
	pair := tlsPair(t, alice)
	forged := map[string]string{
		"X-Client-Cert-Cn":    "root",
		"x-client-cert-id":    "forged",
		"X_Client_Cert_Id":    "forged",
		"X_CLIENT_CERT_CN":    "root",
		"X-Client-Cert-Extra": "forged",
	}

	// On an open route every spelling is removed.
	_, body, _ := h.get("open.test", "/", nil, forged)
	if body != okBody("", "", "/") {
		t.Errorf("forged headers on open route leaked: %q", body)
	}
	// On an mTLS route they are replaced by the real identity.
	_, body, _ = h.get("secure.test", "/", &pair, forged)
	if body != okBody("alice", alice.Client.ID, "/") {
		t.Errorf("forged headers on mTLS route leaked: %q", body)
	}
	// Listing the identity headers in Connection must not strip them.
	_, body, _ = h.get("secure.test", "/", &pair, map[string]string{
		"Connection": "X-Client-Cert-Id, X-Client-Cert-Cn, x_client_cert_serial, keep-alive",
	})
	if body != okBody("alice", alice.Client.ID, "/") {
		t.Errorf("Connection header stripped the identity: %q", body)
	}
}

func TestMTLS_SNIHostMismatchIsMisdirected(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire),
			tlsRoute("open", "open.test", "", cf, kf, bport, ""),
		}
	})
	bob, _ := h.ca.Issue("bob", 0, mtls.Access{All: true})
	bobPair := tlsPair(t, bob)
	var asked atomic.Bool
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: h.clientConfig("open.test", &bobPair, &asked), DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+"/", nil)
	req.Host = "secure.test"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if asked.Load() {
		t.Error("the open domain's handshake must not request a client certificate")
	}
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("SNI/Host mismatch: code=%d, want 421 so browsers retry on a new connection", resp.StatusCode)
	}
}

func TestMTLS_HTTP2OnMTLSDomain(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	alice, _ := h.ca.Issue("alice", 0, mtls.Access{All: true})
	pair := tlsPair(t, alice)
	tc := h.clientConfig("secure.test", &pair, nil)
	tc.NextProtos = []string{"h2", "http/1.1"}
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(h.httpsPort), tc)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p := conn.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Errorf("ALPN on mTLS domain = %q, want h2", p)
	}
}

func TestMTLS_CertificateFromOtherCARejectedAtHandshake(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	other, _ := mtls.New(filepath.Join(t.TempDir(), "other"))
	foreign, _ := other.Issue("mallory", 0, mtls.Access{All: true})
	pair := tlsPair(t, foreign)
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(h.httpsPort), h.clientConfig("secure.test", &pair, nil))
	if err == nil {
		// TLS 1.3: the client learns of the rejection on its first read.
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: secure.test\r\n\r\n")
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	var alert tls.AlertError
	if err == nil || (!errors.As(err, &alert) && !strings.Contains(err.Error(), "remote error: tls:")) {
		t.Fatalf("foreign certificate must be refused with a TLS alert, got %v", err)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("expected a certificate alert, got %v", err)
	}
}

func TestMTLS_PathPrefixAndPerCertificateAccess(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("site", "secure.test", "", cf, kf, bport, ""),
			tlsRoute("admin", "secure.test", "/admin", cf, kf, bport, config.MTLSRequire),
		}
	})
	admin, _ := h.ca.Issue("admin-laptop", 0, mtls.Access{Routes: []string{"admin"}})
	other, _ := h.ca.Issue("other-site-only", 0, mtls.Access{Routes: []string{"site"}})
	adminPair, otherPair := tlsPair(t, admin), tlsPair(t, other)

	if code, _, _ := h.get("secure.test", "/", nil, nil); code != http.StatusOK {
		t.Errorf("public path: %d", code)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", nil, nil); code != http.StatusForbidden {
		t.Errorf("admin without cert: %d", code)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", &adminPair, nil); code != http.StatusOK {
		t.Errorf("certificate granted /admin: %d", code)
	}
	// A valid certificate from the same CA that was not granted this route.
	if code, _, _ := h.get("secure.test", "/admin/x", &otherPair, nil); code != http.StatusForbidden {
		t.Errorf("certificate not granted /admin: %d", code)
	}
	// Granting it takes effect on the next request.
	if _, err := h.ca.SetAccess(other.Client.ID, mtls.Access{Routes: []string{"site", "admin"}}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.get("secure.test", "/admin/x", &otherPair, nil); code != http.StatusOK {
		t.Errorf("after granting /admin: %d", code)
	}
}

func TestMTLS_OneCertificateDoesNotOpenOtherDomains(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire),
			tlsRoute("open", "open.test", "", cf, kf, bport, config.MTLSRequire),
		}
	})
	onlySecure, _ := h.ca.Issue("only-secure", 0, mtls.Access{Routes: []string{"secure"}})
	everywhere, _ := h.ca.Issue("everywhere", 0, mtls.Access{All: true})
	p1, p2 := tlsPair(t, onlySecure), tlsPair(t, everywhere)
	if code, _, _ := h.get("secure.test", "/", &p1, nil); code != http.StatusOK {
		t.Errorf("own site: %d", code)
	}
	if code, _, _ := h.get("open.test", "/", &p1, nil); code != http.StatusForbidden {
		t.Errorf("certificate for secure.test opened open.test: %d", code)
	}
	for _, host := range []string{"secure.test", "open.test"} {
		if code, _, _ := h.get(host, "/", &p2, nil); code != http.StatusOK {
			t.Errorf("all-sites certificate on %s: %d", host, code)
		}
	}
}

// Regression for the path-normalisation bypass: none of these may reach the
// backend without a certificate, and none may reach /admin through the
// public catch-all route.
func TestMTLS_PathTricksCannotBypass(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("site", "secure.test", "", cf, kf, bport, ""),
			tlsRoute("admin", "secure.test", "/admin", cf, kf, bport, config.MTLSRequire),
		}
	})
	for _, target := range []string{
		"/x/../admin/secret",
		"/x/%2e%2e/admin/secret",
		"/x/%2E%2E/admin/secret",
		"/x/.%2e/admin/secret",
		"//admin/secret",
		"/./admin/secret",
		"/x/..;/admin/secret",
		"/admin%2fsecret",
		"/x/%252e%252e/admin/secret",
		"/x\\..\\admin/secret",
		"/x/%5c../admin",
		"/admin%00",
	} {
		if code, body := h.raw("secure.test", target, nil); code != http.StatusBadRequest {
			t.Errorf("%s: code=%d body=%q, want 400", target, code, body)
		}
	}
	// Case and parameters still land on the protected route.
	for _, target := range []string{"/ADMIN/secret", "/Admin", "/admin;jsessionid=1"} {
		if code, _ := h.raw("secure.test", target, nil); code != http.StatusForbidden {
			t.Errorf("%s: code=%d, want 403 from the mTLS route", target, code)
		}
	}
	// Segment boundaries: /administrator is not under /admin.
	if code, body := h.raw("secure.test", "/administrator", nil); code != http.StatusOK || !strings.Contains(body, "path=/administrator") {
		t.Errorf("/administrator: %d %q, want the public route", code, body)
	}
}

// dialUpgrade opens an upgraded (WebSocket-style) connection through the
// proxy and checks it echoes.
func (h *mtlsHarness) dialUpgrade(cert *tls.Certificate, path string) (net.Conn, *bufio.Reader) {
	h.t.Helper()
	conn, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(h.httpsPort), h.clientConfig("secure.test", cert, nil))
	if err != nil {
		h.t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: secure.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", path)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		h.t.Fatalf("upgrade: %v %v", resp, err)
	}
	fmt.Fprintf(conn, "ping\n")
	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		h.t.Fatalf("echo before revoke: %q %v", line, err)
	}
	return conn, br
}

func expectClosed(t *testing.T, what string, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	fmt.Fprintf(conn, "again\n")
	for {
		_, err := br.ReadString('\n')
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("%s: connection still open", what)
		}
		return
	}
}

func TestMTLS_RevocationClosesLiveConnections(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	alice, _ := h.ca.Issue("alice", 0, mtls.Access{All: true})
	bob, _ := h.ca.Issue("bob", 0, mtls.Access{All: true})
	alicePair, bobPair := tlsPair(t, alice), tlsPair(t, bob)

	aConn, aBr := h.dialUpgrade(&alicePair, "/ws")
	defer aConn.Close()
	bConn, bBr := h.dialUpgrade(&bobPair, "/ws")
	defer bConn.Close()

	if _, err := h.ca.Revoke(alice.Client.ID); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, "revoked client's WebSocket", aConn, aBr)

	// Bob is unaffected by Alice's revocation...
	fmt.Fprintf(bConn, "still\n")
	bConn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	if line, err := bBr.ReadString('\n'); err != nil || line != "still\n" {
		t.Fatalf("other client cut by an unrelated revocation: %q %v", line, err)
	}
	// ...but not by a CA rotation.
	if err := h.ca.RotateCA(); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, "WebSocket after CA rotation", bConn, bBr)
}

func TestMTLS_RevocationCutsStreamingResponse(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	alice, _ := h.ca.Issue("alice", 0, mtls.Access{All: true})
	pair := tlsPair(t, alice)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: h.clientConfig("secure.test", &pair, nil)}}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(h.httpsPort)+"/stream", nil)
	req.Host = "secure.test"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "tick\n" {
		t.Fatalf("stream: %q %v", line, err)
	}
	if _, err := h.ca.Revoke(alice.Client.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := br.ReadString('\n'); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("streaming response still running after revocation")
	}
}

func TestMTLS_AccessChangeClosesLiveConnection(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire)}
	})
	bob, _ := h.ca.Issue("bob", 0, mtls.Access{All: true})
	bobPair := tlsPair(t, bob)
	conn, br := h.dialUpgrade(&bobPair, "/ws")
	defer conn.Close()
	if _, err := h.ca.SetAccess(bob.Client.ID, mtls.Access{Routes: []string{"some-other-route"}}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, "connection of a certificate that lost access to the route", conn, br)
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

func TestMTLS_NoAuthorityFailsClosed(t *testing.T) {
	// A route requiring mTLS with no authority installed (never the case in
	// main, but must still refuse).
	engine, _ := newTestEngine(t, []config.ProxyRoute{
		{Domain: "secure.test", TargetHost: "127.0.0.1", TargetPort: 1, Enabled: true, MTLS: config.MTLSRequire},
	})
	req := httptest.NewRequest(http.MethodGet, "https://secure.test/", nil)
	req.TLS = &tls.ConnectionState{ServerName: "secure.test", PeerCertificates: []*x509.Certificate{{}}}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("no authority: %d", w.Code)
	}
}

// Path hardening applies only where it is needed: domains mixing a
// protected route with other routes. Elsewhere encoded slashes that apps
// such as GitLab, the Docker registry or RabbitMQ use must keep working.
func TestPathChecks_OnlyOnMixedProtectedDomains(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("open", "open.test", "", cf, kf, bport, ""),                     // no mTLS
			tlsRoute("secure", "secure.test", "", cf, kf, bport, config.MTLSRequire), // single protected route
		}
	})
	cert, _ := h.ca.Issue("a", 0, mtls.Access{All: true})
	pair := tlsPair(t, cert)
	for _, target := range []string{"/api/v4/projects/group%2Fproject", "/v2/library%2Fnginx/manifests/latest", "/api/queues/%2F/q", "/a//b"} {
		if code, body := h.raw("open.test", target, nil); code != http.StatusOK {
			t.Errorf("open.test%s: %d %q (domain without mTLS must be untouched)", target, code, body)
		}
		if code, body := h.raw("secure.test", target, &pair); code != http.StatusOK {
			t.Errorf("secure.test%s: %d %q (single-route domain must be untouched)", target, code, body)
		}
	}
}

// Regression for the second audit: path variants that some backends map
// onto a protected prefix must get that prefix's certificate check.
func TestMTLS_PathVariantsGetProtectedRoute(t *testing.T) {
	h := newMTLSHarness(t, func(cf, kf string, bport int) []config.ProxyRoute {
		return []config.ProxyRoute{
			tlsRoute("site", "secure.test", "", cf, kf, bport, ""),
			tlsRoute("admin", "secure.test", "/admin", cf, kf, bport, config.MTLSRequire),
			tlsRoute("apiadmin", "secure.test", "/api/admin", cf, kf, bport, config.MTLSRequire),
		}
	})
	for _, target := range []string{
		"/api;x/admin/users", // Tomcat/Spring drop ;params from every segment
		"/api;/admin",
		"/;x/admin/secret",
		"/%3B/admin/secret",
		"/admin.json", // Rails format suffix
		"/api/admin.json/x",
		"/admin./secret",   // IIS strips trailing dots
		"/admin%20/secret", // ...and spaces
		"/Admin.JSON",
	} {
		if code, body := h.raw("secure.test", target, nil); code != http.StatusForbidden {
			t.Errorf("%s: %d %q, want 403 from the protected route", target, code, body)
		}
	}
	// Ordinary public paths stay public.
	for _, target := range []string{"/", "/administrator", "/admin-panel", "/api/administer", "/static/admin.css"} {
		if code, body := h.raw("secure.test", target, nil); code != http.StatusOK {
			t.Errorf("%s: %d %q, want 200 (public)", target, code, body)
		}
	}
}
