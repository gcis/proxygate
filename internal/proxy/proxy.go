// Package proxy implements the core reverse proxy engine with dynamic routing and TLS.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gcis/proxygate/internal/config"
	"github.com/gcis/proxygate/internal/mtls"
)

type Engine struct {
	mu sync.RWMutex
	// routes is a flat slice of enabled routes, sorted so that longer
	// PathPrefixes come first (most-specific wins).
	routes     []*config.ProxyRoute
	tlsCerts   map[string]*tls.Certificate
	httpServer *http.Server
	tlsServer  *http.Server
	httpsPort  int // remembered so EnsureHTTPSStarted can bind the right port
	logger     *slog.Logger
	configMgr  *config.Manager

	// Mutual TLS. mtlsGlobal is the global default; mtlsDomains holds the
	// domains with at least one route requiring a client certificate, so the
	// handshake only asks for one there (other sites get no browser prompt).
	clientAuth  ClientAuthority
	mtlsGlobal  config.MTLSConfig
	mtlsDomains map[string]bool
	// hardenedDomains have at least one route requiring a client
	// certificate and more than one route, so a request could be matched as
	// one route and served by the backend as another. Only there are
	// ambiguous paths refused and protected prefixes matched protectively;
	// other domains are proxied exactly as before.
	hardenedDomains map[string]bool

	// live tracks in-flight requests (including upgraded WebSocket
	// connections) admitted with a client certificate, so they can be cut
	// when the certificate is revoked, the CA rotated or the route changed.
	liveMu      sync.Mutex
	live        map[*liveClient]struct{}
	stopRecheck context.CancelFunc
}

// ClientAuthority supplies the trusted client CAs and decides whether a
// presented client certificate is acceptable (signed, known, not revoked).
// *mtls.Manager implements it.
type ClientAuthority interface {
	Pool() *x509.CertPool
	Authorize(cert *x509.Certificate) (mtls.Client, error)
}

// recheckInterval is how often live mTLS connections are re-authorized, so a
// certificate that expires mid-connection is cut too.
const recheckInterval = 30 * time.Second

// Headers describing the verified client certificate, set on requests to
// mTLS routes. Incoming copies are always removed so clients cannot forge them.
const (
	HeaderClientID          = "X-Client-Cert-Id"
	HeaderClientCN          = "X-Client-Cert-Cn"
	HeaderClientSerial      = "X-Client-Cert-Serial"
	HeaderClientFingerprint = "X-Client-Cert-Fingerprint"
)

// normalizeHeaderName folds a header name the way CGI-style backends do
// (case-insensitive, '_' equivalent to '-').
func normalizeHeaderName(name string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
}

// isClientCertHeader matches every spelling a backend could read as one of
// the identity headers, including X_Client_Cert_Id.
func isClientCertHeader(name string) bool {
	return strings.HasPrefix(normalizeHeaderName(name), "x-client-cert")
}

// SetClientAuth installs the authority used for mutual TLS. If it can report
// changes (as *mtls.Manager does), live connections are re-checked on every
// revocation or CA rotation.
func (e *Engine) SetClientAuth(a ClientAuthority) {
	e.mu.Lock()
	e.clientAuth = a
	e.mu.Unlock()
	if n, ok := a.(interface{ OnChange(func()) }); ok {
		n.OnChange(e.RecheckClients)
	}
}

// ClientAuth returns the authority installed with SetClientAuth, or nil.
func (e *Engine) ClientAuth() ClientAuthority {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.clientAuth
}

func NewEngine(cfgMgr *config.Manager, logger *slog.Logger) *Engine {
	e := &Engine{
		tlsCerts:  make(map[string]*tls.Certificate),
		logger:    logger,
		configMgr: cfgMgr,
		live:      make(map[*liveClient]struct{}),
	}

	e.loadRoutes(cfgMgr.Get())
	cfgMgr.OnChange(func(cfg *config.Config) {
		e.loadRoutes(cfg)
		e.logger.Info("proxy routes reloaded", "count", len(cfg.Routes))
		// Modes or routes may have changed.
		e.RecheckClients()
	})

	return e
}

func (e *Engine) loadRoutes(cfg *config.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Collect enabled routes, sorted longest PathPrefix first so that
	// more-specific routes (e.g. "/mqtt") win over catch-alls ("").
	var newRoutes []*config.ProxyRoute
	for i := range cfg.Routes {
		r := cfg.Routes[i]
		if r.Enabled {
			rc := r
			newRoutes = append(newRoutes, &rc)
		}
	}
	// Stable sort: longer PathPrefix → higher priority.
	for i := 1; i < len(newRoutes); i++ {
		for j := i; j > 0 && len(newRoutes[j].PathPrefix) > len(newRoutes[j-1].PathPrefix); j-- {
			newRoutes[j], newRoutes[j-1] = newRoutes[j-1], newRoutes[j]
		}
	}
	e.routes = newRoutes

	e.mtlsGlobal = cfg.MTLS
	e.mtlsDomains = make(map[string]bool)
	perDomain := make(map[string]int)
	for _, route := range newRoutes {
		perDomain[route.Domain]++
		if route.MTLSRequired(cfg.MTLS) {
			e.mtlsDomains[route.Domain] = true
		}
	}
	e.hardenedDomains = make(map[string]bool)
	for d := range e.mtlsDomains {
		if perDomain[d] > 1 {
			e.hardenedDomains[d] = true
		}
	}

	// Load TLS certificates
	newCerts := make(map[string]*tls.Certificate)
	for _, route := range newRoutes {
		if route.TLSEnabled && route.CertFile != "" && route.KeyFile != "" {
			if _, already := newCerts[route.Domain]; already {
				continue
			}
			cert, err := tls.LoadX509KeyPair(route.CertFile, route.KeyFile)
			if err != nil {
				e.logger.Error("failed to load TLS cert", "domain", route.Domain, "error", err)
				continue
			}
			newCerts[route.Domain] = &cert
			e.logger.Info("loaded TLS certificate", "domain", route.Domain)
		}
	}
	e.tlsCerts = newCerts
}

func (e *Engine) LoadCertificate(domain, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading certificate for %s: %w", domain, err)
	}

	e.mu.Lock()
	e.tlsCerts[domain] = &cert
	e.mu.Unlock()

	e.logger.Info("loaded TLS certificate", "domain", domain)
	return nil
}

func (e *Engine) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if cert, ok := e.tlsCerts[hello.ServerName]; ok {
		return cert, nil
	}
	return nil, fmt.Errorf("no certificate for %s", hello.ServerName)
}

// matchRoute returns the best-matching enabled route for the given host and
// request path.  Routes with a PathPrefix are preferred over catch-alls; ties
// are broken by the order they appear in e.routes (longest prefix first).
func (e *Engine) matchRoute(host, path string) *config.ProxyRoute {
	for _, r := range e.routes {
		if r.Domain != host {
			continue
		}
		if prefixMatches(path, r.PathPrefix) {
			return r
		}
	}
	return nil
}

// prefixMatches reports whether path falls under prefix. Matching is on
// segment boundaries ("/admin" matches "/admin", "/admin/x" and "/admin;x"
// but not "/administrator") and ignores case, so that "/ADMIN" cannot reach
// a case-insensitive backend through a less protected route.
func prefixMatches(path, prefix string) bool {
	if prefix == "" {
		return true
	}
	if len(path) < len(prefix) || !strings.EqualFold(path[:len(prefix)], prefix) {
		return false
	}
	if len(path) == len(prefix) || strings.HasSuffix(prefix, "/") {
		return true
	}
	c := path[len(prefix)]
	return c == '/' || c == ';'
}

// protectiveRoute returns the route whose protection must apply to path.
// Backends disagree about what a path means: Tomcat and Spring drop
// ";params" from every segment, Rails serves "/admin.json" as "/admin", IIS
// strips trailing dots and spaces. If any such reading puts the request
// under a protected prefix that the literal match missed, that protected
// route is used (fail closed); otherwise chosen is returned unchanged.
// Called with e.mu held.
func (e *Engine) protectiveRoute(host, path string, chosen *config.ProxyRoute, global config.MTLSConfig) *config.ProxyRoute {
	var best *config.ProxyRoute
	for _, r := range e.routes {
		if r.Domain != host || r.PathPrefix == "" || !r.MTLSRequired(global) {
			continue
		}
		if couldReach(path, r.PathPrefix) && (best == nil || len(r.PathPrefix) > len(best.PathPrefix)) {
			best = r
		}
	}
	if best == nil || best == chosen {
		return chosen
	}
	if chosen == nil || !chosen.MTLSRequired(global) || len(best.PathPrefix) >= len(chosen.PathPrefix) {
		return best
	}
	return chosen
}

// couldReach reports whether some backend could read path as being under
// prefix: segments are compared case-insensitively after dropping
// ";params", trailing dots and spaces, and empty segments, and a segment
// with a format suffix ("admin.json") counts as the bare name.
func couldReach(path, prefix string) bool {
	norm := func(p string) []string {
		var out []string
		for _, seg := range strings.Split(strings.ToLower(p), "/") {
			if i := strings.IndexByte(seg, ';'); i >= 0 {
				seg = seg[:i]
			}
			seg = strings.TrimRight(seg, ". \t")
			if seg != "" {
				out = append(out, seg)
			}
		}
		return out
	}
	want, got := norm(prefix), norm(path)
	if len(want) == 0 || len(got) < len(want) {
		return false
	}
	for i, w := range want {
		if got[i] != w && !strings.HasPrefix(got[i], w+".") {
			return false
		}
	}
	return true
}

// unsafePathReason returns why a request path is refused, or "" if it is
// acceptable. Backends normalise dot-segments, duplicate slashes, encoded
// separators and backslashes differently from ProxyGate's prefix matching;
// refusing them keeps a request from being routed as one path and served as
// another (e.g. "/x/../admin" bypassing a client-certificate requirement on
// "/admin").
func unsafePathReason(u *url.URL) string {
	if !strings.HasPrefix(u.Path, "/") {
		return "" // "*" (OPTIONS) or empty: nothing to match
	}
	for _, p := range []string{strings.ToLower(u.EscapedPath()), strings.ToLower(u.Path)} {
		for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
			if strings.Contains(p, enc) {
				return "encoded dot, slash, backslash or NUL in path"
			}
		}
	}
	if strings.ContainsRune(u.Path, '\\') {
		return "backslash in path"
	}
	if strings.Contains(u.Path, "//") {
		return "empty path segment"
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7f {
			return "control character in path"
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i] // Tomcat-style "..;" is a dot-segment too
		}
		if seg == "." || seg == ".." {
			return "dot-segment in path"
		}
	}
	return ""
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}

	e.mu.RLock()
	hardened := e.hardenedDomains[host]
	mtlsGlobal := e.mtlsGlobal
	var route *config.ProxyRoute
	reason := ""
	if hardened {
		reason = unsafePathReason(r.URL)
	}
	if reason == "" {
		route = e.matchRoute(host, r.URL.Path)
		if hardened {
			route = e.protectiveRoute(host, r.URL.Path, route, mtlsGlobal)
		}
	}
	e.mu.RUnlock()

	if reason != "" {
		e.logger.Warn("refused request path", "host", host, "path", r.URL.EscapedPath(), "remote", r.RemoteAddr, "reason", reason)
		http.Error(w, "400 Bad Request - malformed path", http.StatusBadRequest)
		return
	}

	if route == nil {
		e.logger.Warn("no route found", "host", host, "path", r.URL.Path, "remote", r.RemoteAddr)
		http.Error(w, "502 Bad Gateway - No route configured for this host", http.StatusBadGateway)
		return
	}

	// Redirect HTTP to HTTPS if TLS is enabled
	if route.TLSEnabled && r.TLS == nil {
		target := "https://" + r.Host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}

	var client *mtls.Client
	if route.MTLSRequired(mtlsGlobal) {
		// A connection set up for another name (HTTP/2 coalescing across a
		// shared certificate) was never asked for a client certificate. 421
		// makes the browser retry on a connection of its own.
		if r.TLS != nil && !strings.EqualFold(strings.TrimSuffix(r.TLS.ServerName, "."), host) {
			http.Error(w, "421 Misdirected Request", http.StatusMisdirectedRequest)
			return
		}
		// Register the request as live before checking the certificate, so
		// a revocation or access change landing in between still finds and
		// cuts it.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		var lc *liveClient
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			lc = &liveClient{routeID: route.ID, cert: r.TLS.PeerCertificates[0], cancel: cancel}
			e.trackLive(lc)
			defer e.untrackLive(lc)
		}
		id, err := e.authorizeClient(r, route)
		if err == nil && ctx.Err() != nil {
			err = fmt.Errorf("authorization withdrawn while the request was being admitted")
		}
		if err != nil {
			// The reason goes to the log only: it would tell an unauthenticated
			// visitor whether a certificate is revoked, unknown, etc.
			e.logger.Warn("client certificate rejected",
				"domain", host, "path", r.URL.Path, "remote", r.RemoteAddr, "reason", err)
			http.Error(w, "403 Forbidden - a valid client certificate is required", http.StatusForbidden)
			return
		}
		client = &id
		r = r.WithContext(ctx)
		w = &hijackTracker{ResponseWriter: w, lc: lc}
	}

	targetURL := &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(strings.Trim(route.TargetHost, "[]"), strconv.Itoa(route.TargetPort)),
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.FlushInterval = -1 // Stream immediately (required for WebSocket/SSE)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		e.logger.Error("proxy error", "domain", route.Domain, "target", targetURL.String(), "error", err)
		http.Error(w, "502 Bad Gateway - Target unreachable", http.StatusBadGateway)
	}

	// Preserve original headers
	isUpgrade := r.Header.Get("Upgrade") != ""
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		for name := range req.Header {
			if isClientCertHeader(name) {
				delete(req.Header, name)
			}
		}
		// Hop-by-hop headers are removed after the Director runs, using the
		// names listed in Connection. Drop our own headers from that list so
		// a client cannot make the proxy strip the identity it sets.
		protectFromConnection(req.Header)
		if client != nil {
			req.Header.Set(HeaderClientID, client.ID)
			req.Header.Set(HeaderClientCN, client.Name)
			req.Header.Set(HeaderClientSerial, client.Serial)
			req.Header.Set(HeaderClientFingerprint, client.Fingerprint)
		}
		req.Header.Set("X-Forwarded-For", r.RemoteAddr)
		req.Header.Set("X-Forwarded-Host", host)
		req.Header.Set("X-Forwarded-Proto", r.URL.Scheme)
		if r.TLS != nil {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		req.Host = r.Host
	}

	if isUpgrade {
		e.logger.Info("proxying websocket",
			"domain", host,
			"target", targetURL.String(),
			"path", r.URL.Path,
		)
	} else {
		e.logger.Info("proxying request",
			"domain", host,
			"target", targetURL.String(),
			"method", r.Method,
			"path", r.URL.Path,
		)
	}

	proxy.ServeHTTP(w, r)
}

func (e *Engine) Start(cfg *config.Config) error {
	e.httpServer = &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Server.HTTPPort),
		Handler:           e,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Start HTTP server
	httpPort := cfg.Server.HTTPPort
	go func() {
		e.logger.Info("starting HTTP proxy", "port", httpPort)
		if err := e.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			if strings.Contains(err.Error(), "permission denied") && httpPort < 1024 {
				e.logger.Error("cannot bind privileged port — binary needs CAP_NET_BIND_SERVICE. "+
					"Run: sudo setcap 'cap_net_bind_service=+ep' /path/to/proxygate  "+
					"Or change http_port to 8080 in config. See docs/deployment.md for all options.",
					"port", httpPort)
			} else {
				e.logger.Error("HTTP server error", "error", err)
			}
		}
	}()

	// Remember the HTTPS port for on-demand startup
	e.httpsPort = cfg.Server.HTTPSPort

	// Periodically re-authorize live mTLS connections (catches expiry).
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	e.stopRecheck = cancel
	e.mu.Unlock()
	go func() {
		t := time.NewTicker(recheckInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.RecheckClients()
			}
		}
	}()

	// Start HTTPS server if any routes have TLS
	hasTLS := false
	for _, route := range cfg.Routes {
		if route.TLSEnabled && route.Enabled {
			hasTLS = true
			break
		}
	}

	if hasTLS {
		e.startHTTPS(cfg.Server.HTTPSPort)
	}

	return nil
}

// authorizeClient checks the client certificate on r for a route that
// requires one. The error explains why for the log; it is not shown to the
// client.
func (e *Engine) authorizeClient(r *http.Request, route *config.ProxyRoute) (mtls.Client, error) {
	if r.TLS == nil {
		return mtls.Client{}, fmt.Errorf("route requires a client certificate but is served over plain HTTP: enable TLS on it")
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return mtls.Client{}, fmt.Errorf("no client certificate presented")
	}
	e.mu.RLock()
	ca := e.clientAuth
	e.mu.RUnlock()
	return checkClientCert(ca, r.TLS.PeerCertificates[0], route)
}

// checkClientCert applies the authority and the certificate's access list.
func checkClientCert(ca ClientAuthority, cert *x509.Certificate, route *config.ProxyRoute) (mtls.Client, error) {
	if ca == nil {
		return mtls.Client{}, fmt.Errorf("client certificate authority not configured")
	}
	id, err := ca.Authorize(cert)
	if err != nil {
		return mtls.Client{}, err
	}
	if !id.Opens(route.ID) {
		return mtls.Client{}, fmt.Errorf("certificate %s (%s) does not open this route", id.ID, id.Name)
	}
	return id, nil
}

// protectFromConnection removes identity and forwarding header names from
// the Connection header, keeping legitimate tokens such as "Upgrade".
func protectFromConnection(h http.Header) {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			n := normalizeHeaderName(t)
			if strings.HasPrefix(n, "x-client-cert") || strings.HasPrefix(n, "x-forwarded-") {
				continue
			}
			keep = append(keep, t)
		}
	}
	h.Del("Connection")
	if len(keep) > 0 {
		h.Set("Connection", strings.Join(keep, ", "))
	}
}

// liveClient is one in-flight request admitted with a client certificate.
type liveClient struct {
	routeID string
	cert    *x509.Certificate
	cancel  context.CancelFunc

	mu     sync.Mutex
	conns  []net.Conn // connections hijacked for WebSocket upgrades
	closed bool
}

// disconnect cancels the request and closes any hijacked connection.
func (lc *liveClient) disconnect() {
	lc.cancel()
	lc.mu.Lock()
	lc.closed = true
	conns := lc.conns
	lc.conns = nil
	lc.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (lc *liveClient) addConn(c net.Conn) {
	lc.mu.Lock()
	closed := lc.closed
	if !closed {
		lc.conns = append(lc.conns, c)
	}
	lc.mu.Unlock()
	if closed {
		_ = c.Close()
	}
}

// hijackTracker records connections hijacked by the reverse proxy (WebSocket
// upgrades) so they can be closed when the client loses its authorization.
// Flush and other optional interfaces are reached through Unwrap.
type hijackTracker struct {
	http.ResponseWriter
	lc *liveClient
}

func (t *hijackTracker) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (t *hijackTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(t.ResponseWriter).Hijack()
	if err == nil && t.lc != nil {
		t.lc.addConn(c)
	}
	return c, rw, err
}

func (e *Engine) trackLive(lc *liveClient) {
	e.liveMu.Lock()
	if e.live == nil {
		e.live = make(map[*liveClient]struct{})
	}
	e.live[lc] = struct{}{}
	e.liveMu.Unlock()
}

func (e *Engine) untrackLive(lc *liveClient) {
	e.liveMu.Lock()
	delete(e.live, lc)
	e.liveMu.Unlock()
}

// RecheckClients re-authorizes every live request admitted with a client
// certificate and cuts those that no longer pass: revoked or expired
// certificates, a rotated CA, changed certificate access, or a removed or
// disabled route. It runs on revocation, CA rotation, config changes and on a timer.
func (e *Engine) RecheckClients() {
	e.mu.RLock()
	ca := e.clientAuth
	global := e.mtlsGlobal
	byID := make(map[string]*config.ProxyRoute, len(e.routes))
	for _, r := range e.routes {
		byID[r.ID] = r
	}
	e.mu.RUnlock()

	e.liveMu.Lock()
	live := make([]*liveClient, 0, len(e.live))
	for lc := range e.live {
		live = append(live, lc)
	}
	e.liveMu.Unlock()

	for _, lc := range live {
		route, ok := byID[lc.routeID]
		var err error
		switch {
		case !ok:
			err = fmt.Errorf("route removed or disabled")
		case !route.MTLSRequired(global):
			continue // no longer protected: nothing to enforce
		default:
			_, err = checkClientCert(ca, lc.cert, route)
		}
		if err != nil {
			e.logger.Warn("closing connection: client certificate no longer accepted",
				"route", lc.routeID, "client_cn", lc.cert.Subject.CommonName, "reason", err)
			lc.disconnect()
			e.untrackLive(lc)
		}
	}
}

// configForClient asks for a client certificate only on domains where a
// route needs one. The certificate is verified against the client CA if
// given; whether it is required is decided per route and path in ServeHTTP.
func (e *Engine) configForClient(base *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		e.mu.RLock()
		want := e.mtlsDomains[hello.ServerName]
		ca := e.clientAuth
		e.mu.RUnlock()
		if !want || ca == nil {
			return nil, nil
		}
		pool := ca.Pool()
		if pool == nil {
			return nil, nil // no CA yet: ServeHTTP rejects with a clear message
		}
		c := base.Clone()
		c.GetConfigForClient = nil
		c.ClientAuth = tls.VerifyClientCertIfGiven
		c.ClientCAs = pool
		return c, nil
	}
}

// newTLSConfig builds the shared tls.Config used by the HTTPS listener.
func (e *Engine) newTLSConfig() *tls.Config {
	base := e.baseTLSConfig()
	base.GetConfigForClient = e.configForClient(e.baseTLSConfig())
	return base
}

func (e *Engine) baseTLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: e.getCertificate,
		MinVersion:     tls.VersionTLS12,
		// Set explicitly: net/http adds these only to the listener's own
		// config, not to the per-client configs returned for mTLS domains,
		// which would otherwise fall back to HTTP/1.1.
		NextProtos: []string{"h2", "http/1.1"},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}
}

// startHTTPS starts the HTTPS listener.  Must be called with e.mu already
// released (it acquires its own lock for tlsServer assignment).
func (e *Engine) startHTTPS(port int) {
	e.mu.Lock()
	e.tlsServer = &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           e,
		TLSConfig:         e.newTLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	srv := e.tlsServer
	e.mu.Unlock()

	go func() {
		e.logger.Info("starting HTTPS proxy", "port", port)
		if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			if strings.Contains(err.Error(), "permission denied") && port < 1024 {
				e.logger.Error("cannot bind privileged port — binary needs CAP_NET_BIND_SERVICE. "+
					"Run: sudo setcap 'cap_net_bind_service=+ep' /path/to/proxygate  "+
					"Or change https_port to 8443 in config. See docs/deployment.md for all options.",
					"port", port)
			} else {
				e.logger.Error("HTTPS server error", "error", err)
			}
		}
	}()
}

// EnsureHTTPSStarted starts the HTTPS listener if it is not already running.
// This is called by certmanager after hot-loading a new certificate so that
// the HTTPS server comes up without a full process restart.
func (e *Engine) EnsureHTTPSStarted() {
	e.mu.RLock()
	running := e.tlsServer != nil
	port := e.httpsPort
	e.mu.RUnlock()

	if running {
		return
	}
	if port == 0 {
		port = 8443
	}
	e.startHTTPS(port)
}

func (e *Engine) Stop(ctx context.Context) error {
	var errs []error

	e.mu.Lock()
	if e.stopRecheck != nil {
		e.stopRecheck()
		e.stopRecheck = nil
	}
	e.mu.Unlock()

	if e.httpServer != nil {
		if err := e.httpServer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("HTTP shutdown: %w", err))
		}
	}

	if e.tlsServer != nil {
		if err := e.tlsServer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("HTTPS shutdown: %w", err))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("shutdown errors: %v", errs)
	}
	return nil
}

func (e *Engine) GetRouteStatus() []RouteStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var statuses []RouteStatus
	for _, route := range e.routes {
		status := RouteStatus{
			Domain:  route.Domain,
			Route:   *route,
			Active:  true,
			HasCert: e.tlsCerts[route.Domain] != nil,
			MTLS:    route.MTLSRequired(e.mtlsGlobal),
		}
		statuses = append(statuses, status)
	}
	return statuses
}

type RouteStatus struct {
	Domain  string            `json:"domain"`
	Route   config.ProxyRoute `json:"route"`
	Active  bool              `json:"active"`
	HasCert bool              `json:"has_cert"`
	MTLS    bool              `json:"mtls"`
}
