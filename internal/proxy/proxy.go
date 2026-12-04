// Package proxy implements the core reverse proxy engine with dynamic routing and TLS.
package proxy

import (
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
)

type Engine struct {
	mu         sync.RWMutex
	// routes is a flat slice of enabled routes, sorted so that longer
	// PathPrefixes come first (most-specific wins).
	routes     []*config.ProxyRoute
	tlsCerts   map[string]*tls.Certificate
	httpServer *http.Server
	tlsServer  *http.Server
	httpsPort  int  // remembered so EnsureHTTPSStarted can bind the right port
	logger     *slog.Logger
	configMgr  *config.Manager

	// Mutual TLS. mtlsGlobal is the global default; mtlsDomains holds the
	// domains with at least one route requiring a client certificate, so the
	// handshake only asks for one there (other sites get no browser prompt).
	clientAuth  ClientAuthority
	mtlsGlobal  config.MTLSConfig
	mtlsDomains map[string]bool
}

// ClientAuthority supplies the trusted client CAs and decides whether a
// presented client certificate is acceptable (signed, known, not revoked).
type ClientAuthority interface {
	Pool() *x509.CertPool
	Authorize(cert *x509.Certificate) (ClientIdentity, error)
}

// ClientIdentity names an accepted client certificate.
type ClientIdentity struct {
	ID          string
	Name        string
	Serial      string
	Fingerprint string
}

// Headers describing the verified client certificate, set on requests to
// mTLS routes. Incoming copies are always removed so clients cannot forge them.
const (
	HeaderClientID          = "X-Client-Cert-Id"
	HeaderClientCN          = "X-Client-Cert-Cn"
	HeaderClientSerial      = "X-Client-Cert-Serial"
	HeaderClientFingerprint = "X-Client-Cert-Fingerprint"
)

var clientCertHeaders = []string{HeaderClientID, HeaderClientCN, HeaderClientSerial, HeaderClientFingerprint}

// SetClientAuth installs the authority used for mutual TLS.
func (e *Engine) SetClientAuth(a ClientAuthority) {
	e.mu.Lock()
	e.clientAuth = a
	e.mu.Unlock()
}

func NewEngine(cfgMgr *config.Manager, logger *slog.Logger) *Engine {
	e := &Engine{
		tlsCerts:  make(map[string]*tls.Certificate),
		logger:    logger,
		configMgr: cfgMgr,
	}

	e.loadRoutes(cfgMgr.Get())
	cfgMgr.OnChange(func(cfg *config.Config) {
		e.loadRoutes(cfg)
		e.logger.Info("proxy routes reloaded", "count", len(cfg.Routes))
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
	for _, route := range newRoutes {
		if route.MTLSRequired(cfg.MTLS) {
			e.mtlsDomains[route.Domain] = true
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
		if r.PathPrefix == "" || strings.HasPrefix(path, r.PathPrefix) {
			return r
		}
	}
	return nil
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}

	e.mu.RLock()
	route := e.matchRoute(host, r.URL.Path)
	mtlsGlobal := e.mtlsGlobal
	e.mu.RUnlock()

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

	var client *ClientIdentity
	if route.MTLSRequired(mtlsGlobal) {
		id, reason := e.authorizeClient(r, route)
		if id == nil {
			e.logger.Warn("client certificate rejected",
				"domain", host, "path", r.URL.Path, "remote", r.RemoteAddr, "reason", reason)
			http.Error(w, "403 Forbidden - "+reason, http.StatusForbidden)
			return
		}
		client = id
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
		for _, h := range clientCertHeaders {
			req.Header.Del(h)
		}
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
// requires one. It returns the identity, or nil and a reason safe to show
// the client.
func (e *Engine) authorizeClient(r *http.Request, route *config.ProxyRoute) (*ClientIdentity, string) {
	if r.TLS == nil {
		return nil, "this route requires a client certificate, which needs HTTPS: enable TLS on the route"
	}
	e.mu.RLock()
	ca := e.clientAuth
	e.mu.RUnlock()
	if ca == nil {
		return nil, "client certificates are not available"
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return nil, "a client certificate is required"
	}
	id, err := ca.Authorize(r.TLS.PeerCertificates[0])
	if err != nil {
		return nil, "client certificate not accepted: " + err.Error()
	}
	if len(route.MTLSAllowedClients) > 0 {
		allowed := false
		for _, a := range route.MTLSAllowedClients {
			if a == id.ID {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, "this client certificate is not allowed on this route"
		}
	}
	return &id, ""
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
