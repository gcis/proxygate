package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/gcis/proxygate/internal/config"
	"github.com/gcis/proxygate/internal/mtls"
)

// minP12Password is the shortest password accepted when the caller chooses
// one. The legacy (3DES, 1 MAC iteration) format is cheap to brute-force, so
// a short chosen password would protect the private key poorly.
const minP12Password = 12

// initMTLS uses the client CA already installed in the proxy engine (as
// main does, before the proxy starts) or, failing that, loads one from
// data/mtls and installs it, so the two always share a single manager.
func (s *Server) initMTLS() {
	defer s.pruneCertificateRoutes()
	if s.engine != nil {
		if m, ok := s.engine.ClientAuth().(*mtls.Manager); ok && m != nil {
			s.mtls = m
			return
		}
	}
	m, err := mtls.New(filepath.Join(s.dataDir, "mtls"))
	if err != nil {
		s.logger.Error("client CA state could not be loaded; routes requiring client certificates will reject every request",
			"dir", m.Dir(), "error", err)
	}
	s.mtls = m
	if s.engine != nil {
		s.engine.SetClientAuth(m)
	}
}

// pruneCertificateRoutes drops route IDs that no longer exist from
// certificates' access lists, in case a deletion could not update them.
func (s *Server) pruneCertificateRoutes() {
	if s.mtls == nil || s.mtls.LoadError() != nil {
		return
	}
	valid := map[string]bool{}
	for _, r := range s.configMgr.Get().Routes {
		valid[r.ID] = true
	}
	if err := s.mtls.PruneRoutes(valid); err != nil {
		s.logger.Warn("could not remove unknown routes from client certificate access", "error", err)
	}
}

// normalizeMTLSMode accepts the route-level values; "inherit" and "" mean
// "use the global default".
func normalizeMTLSMode(raw string, allowInherit bool) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "inherit":
		if allowInherit {
			return "", nil
		}
		return config.MTLSOff, nil
	case config.MTLSOff, config.MTLSRequire:
		return v, nil
	}
	if allowInherit {
		return "", fmt.Errorf(`mtls must be "inherit", "off" or "require"`)
	}
	return "", fmt.Errorf(`mode must be "off" or "require"`)
}

type mtlsClientView struct {
	mtls.Client
	State string `json:"state"` // active, expired, revoked
}

func (s *Server) mtlsClientViews() []mtlsClientView {
	now := time.Now()
	clients := s.mtls.Clients()
	out := make([]mtlsClientView, 0, len(clients))
	for _, c := range clients {
		state := "active"
		switch {
		case c.Revoked:
			state = "revoked"
		case c.Expired(now):
			state = "expired"
		}
		out = append(out, mtlsClientView{Client: c, State: state})
	}
	return out
}

// mtlsRouteView describes a route for the certificate pages: whether it
// requires a client certificate and which active certificates open it.
type mtlsRouteView struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	URL       string   `json:"url"`
	TLS       bool     `json:"tls"`
	Protected bool     `json:"protected"`
	OpenedBy  []string `json:"opened_by"`
}

// mtlsRoutes lists every enabled route with its certificate coverage.
func (s *Server) mtlsRoutes(cfg *config.Config) []mtlsRouteView {
	now := time.Now()
	clients := s.mtls.Clients()
	out := []mtlsRouteView{}
	for _, r := range cfg.Routes {
		if !r.Enabled {
			continue
		}
		v := mtlsRouteView{
			ID: r.ID, Label: r.Domain + r.PathPrefix, URL: "https://" + r.Domain + r.PathPrefix,
			TLS: r.TLSEnabled, Protected: r.MTLSRequired(cfg.MTLS), OpenedBy: []string{},
		}
		for _, c := range clients {
			if !c.Revoked && !c.Expired(now) && c.Opens(r.ID) {
				v.OpenedBy = append(v.OpenedBy, c.ID)
			}
		}
		out = append(out, v)
	}
	return out
}

// mtlsCoverage lists, for the given global mode, which enabled routes
// require a client certificate and which of those cannot be reached because
// they are not served over HTTPS.
func mtlsCoverage(cfg *config.Config) (protected, httpOnly []string) {
	for _, r := range cfg.Routes {
		if !r.Enabled || !r.MTLSRequired(cfg.MTLS) {
			continue
		}
		label := r.Domain + r.PathPrefix
		protected = append(protected, label)
		if !r.TLSEnabled {
			httpOnly = append(httpOnly, label)
		}
	}
	return protected, httpOnly
}

func (s *Server) handleMTLSStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.configMgr.Get()
	mode := cfg.MTLS.Mode
	if mode == "" {
		mode = config.MTLSOff
	}
	protected, httpOnly := mtlsCoverage(cfg)
	resp := map[string]interface{}{
		"mode":             mode,
		"ca":               s.mtls.CAInfo(),
		"clients":          s.mtlsClientViews(),
		"protected_routes": nonNil(protected),
		"http_only_routes": nonNil(httpOnly),
		"routes":           s.mtlsRoutes(cfg),
	}
	if err := s.mtls.LoadError(); err != nil {
		resp["error"] = err.Error()
	}
	jsonResponse(w, http.StatusOK, resp)
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *Server) handleUpdateMTLSConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	mode, err := normalizeMTLSMode(req.Mode, false)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if mode == config.MTLSRequire {
		// Requiring certificates before a CA exists would lock everyone out
		// with no way to issue one, so create it now.
		if err := s.mtls.EnsureCA(); err != nil {
			writeMTLSError(w, err)
			return
		}
	}
	if err := s.configMgr.Update(func(cfg *config.Config) {
		cfg.MTLS.Mode = mode
	}); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	protected, httpOnly := mtlsCoverage(s.configMgr.Get())
	s.wsHub.Broadcast(WSMessage{Type: "mtls_changed", Payload: map[string]string{"mode": mode}})
	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"status":           "updated",
		"mode":             mode,
		"protected_routes": nonNil(protected),
		"http_only_routes": nonNil(httpOnly),
	})
}

func (s *Server) handleCreateMTLSCA(w http.ResponseWriter, r *http.Request) {
	if err := s.mtls.EnsureCA(); err != nil {
		writeMTLSError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"status": "ok", "ca": s.mtls.CAInfo()})
}

func (s *Server) handleRotateMTLSCA(w http.ResponseWriter, r *http.Request) {
	if err := s.mtls.RotateCA(); err != nil {
		s.logger.Error("client CA rotation failed", "error", err)
		writeMTLSError(w, err)
		return
	}
	s.logger.Warn("client CA rotated; every previously issued client certificate is revoked")
	s.wsHub.Broadcast(WSMessage{Type: "mtls_changed", Payload: map[string]string{"event": "ca_rotated"}})
	jsonResponse(w, http.StatusOK, map[string]interface{}{"status": "rotated", "ca": s.mtls.CAInfo()})
}

func (s *Server) handleDownloadMTLSCA(w http.ResponseWriter, r *http.Request) {
	data := s.mtls.CAPEM()
	if len(data) == 0 {
		jsonError(w, http.StatusNotFound, mtls.ErrNoCA.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="proxygate-client-ca.crt"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleIssueMTLSClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		ValidityDays int      `json:"validity_days"`
		Password     string   `json:"password"`
		Encryption   string   `json:"encryption"` // "compatible" (default) or "modern"
		AllRoutes    bool     `json:"all_routes"`
		Routes       []string `json:"routes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	maxDays := int(mtls.MaxClientValidity.Hours() / 24)
	if req.ValidityDays < 0 || req.ValidityDays > maxDays {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("validity_days must be between 1 and %d (0 or omitted means 365)", maxDays))
		return
	}
	if len(req.Password) > 128 {
		jsonError(w, http.StatusBadRequest, "password is too long")
		return
	}
	modern := false
	switch strings.ToLower(strings.TrimSpace(req.Encryption)) {
	case "", "compatible":
	case "modern":
		modern = true
	default:
		jsonError(w, http.StatusBadRequest, `encryption must be "compatible" or "modern"`)
		return
	}
	if err := s.checkRouteIDs(req.Routes); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Password != "" && len([]rune(req.Password)) < minP12Password {
		jsonError(w, http.StatusBadRequest, fmt.Sprintf("password must be at least %d characters, or leave it empty to generate one", minP12Password))
		return
	}
	// The response carries a private key and its password; under
	// require_secure_login it must not cross the network in plain HTTP.
	if s.security.RequireSecureLogin && transportOf(r).passwordOverNetworkUnencrypted() {
		jsonError(w, http.StatusForbidden,
			"issuing client certificates over plain HTTP is disabled (security.require_secure_login); use HTTPS or connect from localhost")
		return
	}
	password := req.Password
	if password == "" {
		var err error
		if password, err = generatePassword(); err != nil {
			jsonError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	iss, err := s.mtls.Issue(req.Name, time.Duration(req.ValidityDays)*24*time.Hour,
		mtls.Access{All: req.AllRoutes, Routes: req.Routes})
	if err != nil {
		writeMTLSError(w, err)
		return
	}
	p12, err := s.mtls.PKCS12(iss, password, modern)
	var profile []byte
	if err == nil {
		// Apple key stores accept the compatible encoding; use it inside the
		// profile whatever was chosen for the standalone .p12.
		appleP12 := p12
		if modern {
			appleP12, err = s.mtls.PKCS12(iss, password, false)
		}
		if err == nil {
			profile, err = s.mtls.AppleProfile(iss, appleP12)
		}
	}
	if err != nil {
		// The certificate is registered but unusable without its key: revoke it.
		_, _ = s.mtls.Revoke(iss.Client.ID)
		jsonError(w, http.StatusInternalServerError, "building certificate bundle: "+err.Error())
		return
	}

	s.logger.Info("client certificate issued", "id", iss.Client.ID, "name", iss.Client.Name, "expires", iss.Client.NotAfter)
	s.wsHub.Broadcast(WSMessage{Type: "mtls_changed", Payload: map[string]string{"event": "client_issued", "id": iss.Client.ID}})

	// The private key exists only in this response.
	w.Header().Set("Cache-Control", "no-store")
	jsonResponse(w, http.StatusCreated, map[string]interface{}{
		"client":       mtlsClientView{Client: iss.Client, State: "active"},
		"password":     password,
		"p12":          base64.StdEncoding.EncodeToString(p12),
		"mobileconfig": base64.StdEncoding.EncodeToString(profile),
		"cert_pem":     string(iss.CertPEM),
		"key_pem":      string(iss.KeyPEM),
		"ca_pem":       string(s.mtls.CAPEM()),
	})
}

// checkRouteIDs verifies that every ID names an existing route.
func (s *Server) checkRouteIDs(ids []string) error {
	known := map[string]bool{}
	for _, r := range s.configMgr.Get().Routes {
		known[r.ID] = true
	}
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" && !known[id] {
			return fmt.Errorf("unknown route %q", id)
		}
	}
	return nil
}

func (s *Server) handleUpdateMTLSClientAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AllRoutes bool     `json:"all_routes"`
		Routes    []string `json:"routes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.checkRouteIDs(req.Routes); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.mtls.SetAccess(r.PathValue("id"), mtls.Access{All: req.AllRoutes, Routes: req.Routes})
	if err != nil {
		writeMTLSError(w, err)
		return
	}
	s.logger.Info("client certificate access changed", "id", c.ID, "name", c.Name, "all_routes", c.AllRoutes, "routes", c.Routes)
	s.wsHub.Broadcast(WSMessage{Type: "mtls_changed", Payload: map[string]string{"event": "client_access_changed", "id": c.ID}})
	jsonResponse(w, http.StatusOK, map[string]interface{}{"status": "updated", "client": c})
}

func (s *Server) handleRevokeMTLSClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := s.mtls.Revoke(id)
	if err != nil {
		writeMTLSError(w, err)
		return
	}
	s.logger.Info("client certificate revoked", "id", c.ID, "name", c.Name)
	s.wsHub.Broadcast(WSMessage{Type: "mtls_changed", Payload: map[string]string{"event": "client_revoked", "id": c.ID}})
	jsonResponse(w, http.StatusOK, map[string]interface{}{"status": "revoked", "client": mtlsClientView{Client: c, State: "revoked"}})
}

func writeMTLSError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mtls.ErrNotFound):
		jsonError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, mtls.ErrUnavailable):
		jsonError(w, http.StatusServiceUnavailable, err.Error())
	case errors.As(err, new(mtls.InvalidError)):
		jsonError(w, http.StatusBadRequest, err.Error())
	default:
		jsonError(w, http.StatusInternalServerError, err.Error())
	}
}

// generatePassword returns a random password of 20 letters and digits
// (about 115 bits), without look-alike characters or separators: dashes
// were often read as formatting and left out when typing.
func generatePassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	var b strings.Builder
	for i := 0; i < 20; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String(), nil
}
