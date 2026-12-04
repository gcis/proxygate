package api_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gcis/proxygate/internal/acme"
	"github.com/gcis/proxygate/internal/api"
	"github.com/gcis/proxygate/internal/config"
	"github.com/gcis/proxygate/internal/godaddy"
	"github.com/gcis/proxygate/internal/mtls"
	"github.com/gcis/proxygate/internal/proxy"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// mtlsServer builds a server like serverSetup, but lets the test prepare the
// data directory and config first (security settings are read at startup).
func mtlsServer(t *testing.T, prep func(dir string, cfg *config.Manager)) (http.Handler, *config.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	cfgMgr, err := config.NewManager(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if prep != nil {
		prep(dir, cfgMgr)
	}
	acmeClient, err := acme.NewClient("test@example.com", filepath.Join(dir, "certs"), "https://acme-staging-v02.api.letsencrypt.org/directory", hSilentLogger())
	if err != nil {
		t.Fatal(err)
	}
	engine := proxy.NewEngine(cfgMgr, hSilentLogger())
	srv := api.NewServer(cfgMgr, engine, acmeClient, godaddy.NewClient("", "", "https://api.godaddy.com", hSilentLogger()), nil, hSilentLogger())
	return withAPIToken(t, dir, srv), cfgMgr, dir
}

func mtlsJSON(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return m
}

func TestMTLS_StatusBeforeAnything(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	w := doReq(srv, http.MethodGet, "/api/mtls", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	m := mtlsJSON(t, w.Body.Bytes())
	if m["mode"] != "off" || m["ca"] != nil {
		t.Errorf("fresh status: %v", m)
	}
	if w := doReq(srv, http.MethodGet, "/api/mtls/ca.crt", nil); w.Code != http.StatusNotFound {
		t.Errorf("CA download before CA exists: %d", w.Code)
	}
}

func TestMTLS_IssueDownloadRevoke(t *testing.T) {
	srv, _ := serverSetup(t, nil)

	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"alice laptop","validity_days":90}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("issue: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("responses carrying a private key must not be cached")
	}
	m := mtlsJSON(t, w.Body.Bytes())
	password, _ := m["password"].(string)
	if len(password) < 16 {
		t.Errorf("generated password too short: %q", password)
	}
	p12, err := base64.StdEncoding.DecodeString(m["p12"].(string))
	if err != nil {
		t.Fatal(err)
	}
	_, cert, chain, err := pkcs12.DecodeChain(p12, password)
	if err != nil {
		t.Fatalf("p12 does not open with the returned password: %v", err)
	}
	if cert.Subject.CommonName != "alice laptop" || len(chain) != 1 {
		t.Errorf("p12 contents: %s chain=%d", cert.Subject.CommonName, len(chain))
	}
	for _, k := range []string{"cert_pem", "key_pem", "ca_pem"} {
		if !strings.Contains(m[k].(string), "-----BEGIN") {
			t.Errorf("%s missing", k)
		}
	}
	client := m["client"].(map[string]interface{})
	id := client["id"].(string)
	if client["state"] != "active" {
		t.Errorf("state %v", client["state"])
	}

	// The private key is never listed again.
	w = doReq(srv, http.MethodGet, "/api/mtls", nil)
	if strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatal("status leaks a private key")
	}
	st := mtlsJSON(t, w.Body.Bytes())
	if st["ca"] == nil || len(st["clients"].([]interface{})) != 1 {
		t.Errorf("status after issue: %v", st)
	}

	w = doReq(srv, http.MethodGet, "/api/mtls/ca.crt", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("CA download: %d %q", w.Code, w.Header().Get("Content-Disposition"))
	}

	w = doReq(srv, http.MethodPost, "/api/mtls/clients/"+id+"/revoke", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	if c := mtlsJSON(t, w.Body.Bytes())["client"].(map[string]interface{}); c["state"] != "revoked" {
		t.Errorf("revoked state: %v", c["state"])
	}
	if w := doReq(srv, http.MethodPost, "/api/mtls/clients/client_missing/revoke", nil); w.Code != http.StatusNotFound {
		t.Errorf("revoke unknown: %d", w.Code)
	}
}

func TestMTLS_IssueValidation(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	for _, body := range []string{
		`{"all_routes":true,"name":""}`,
		`{"all_routes":true,"name":"x","validity_days":-1}`,
		`{"all_routes":true,"name":"x","validity_days":99999}`,
		`{"all_routes":true,"name":"` + strings.Repeat("a", 65) + `"}`,
		`{"all_routes":true,"name":"x","unknown":1}`,
	} {
		if w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(body)); w.Code != http.StatusBadRequest {
			t.Errorf("%s → %d %s", body, w.Code, w.Body)
		}
	}
	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"x","password":"chosen-password-1"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("custom password: %d %s", w.Code, w.Body)
	}
	m := mtlsJSON(t, w.Body.Bytes())
	p12, _ := base64.StdEncoding.DecodeString(m["p12"].(string))
	if _, _, _, err := pkcs12.DecodeChain(p12, "chosen-password-1"); err != nil || m["password"] != "chosen-password-1" {
		t.Errorf("custom password not used: %v", err)
	}
}

func TestMTLS_GlobalConfig(t *testing.T) {
	srv, cfgMgr := serverSetup(t, nil)
	if w := doReq(srv, http.MethodPut, "/api/mtls/config", strings.NewReader(`{"mode":"sometimes"}`)); w.Code != http.StatusBadRequest {
		t.Errorf("bad mode: %d", w.Code)
	}

	doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(`{"domain":"plain.example.com","target_host":"127.0.0.1","target_port":3000}`))
	w := doReq(srv, http.MethodPut, "/api/mtls/config", strings.NewReader(`{"mode":"require"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("require: %d %s", w.Code, w.Body)
	}
	if cfgMgr.Get().MTLS.Mode != "require" {
		t.Error("mode not saved")
	}
	m := mtlsJSON(t, w.Body.Bytes())
	if httpOnly := m["http_only_routes"].([]interface{}); len(httpOnly) != 1 || httpOnly[0] != "plain.example.com" {
		t.Errorf("HTTP-only routes must be reported: %v", m["http_only_routes"])
	}
	// Enabling mTLS creates the CA so a certificate can be issued at once.
	if st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes()); st["ca"] == nil {
		t.Error("CA must exist once mTLS is required")
	}
}

func TestMTLS_RotateCA(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"a"}`))
	before := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes())["ca"].(map[string]interface{})["fingerprint"]
	if w := doReq(srv, http.MethodPost, "/api/mtls/ca/rotate", nil); w.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes())
	if st["ca"].(map[string]interface{})["fingerprint"] == before {
		t.Error("CA not rotated")
	}
	if c := st["clients"].([]interface{})[0].(map[string]interface{}); c["state"] != "revoked" {
		t.Errorf("old client after rotation: %v", c["state"])
	}
}

func TestMTLS_RequiresAuth(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	for _, p := range []string{"/api/mtls", "/api/mtls/ca.crt"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("Authorization", "Bearer pgt_not-a-real-token")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: %d", p, w.Code)
		}
	}
}

func TestMTLS_CreateCAEndpoint(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	w := doReq(srv, http.MethodPost, "/api/mtls/ca", nil)
	if w.Code != http.StatusOK || mtlsJSON(t, w.Body.Bytes())["ca"] == nil {
		t.Fatalf("create CA: %d %s", w.Code, w.Body)
	}
	fp := mtlsJSON(t, w.Body.Bytes())["ca"].(map[string]interface{})["fingerprint"]
	// Idempotent: a second call keeps the same CA.
	w = doReq(srv, http.MethodPost, "/api/mtls/ca", nil)
	if mtlsJSON(t, w.Body.Bytes())["ca"].(map[string]interface{})["fingerprint"] != fp {
		t.Error("creating the CA twice replaced it")
	}
}

func TestMTLS_BrokenStateReturns503(t *testing.T) {
	srv, _, _ := mtlsServer(t, func(dir string, _ *config.Manager) {
		os.MkdirAll(filepath.Join(dir, "mtls"), 0700)                               //nolint:errcheck
		os.WriteFile(filepath.Join(dir, "mtls", "ca.crt"), []byte("garbage"), 0644) //nolint:errcheck
		os.WriteFile(filepath.Join(dir, "mtls", "ca.key"), []byte("garbage"), 0600) //nolint:errcheck
	})
	st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes())
	if st["error"] == nil {
		t.Error("status must report the broken state")
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/mtls/clients", `{"all_routes":true,"name":"a"}`},
		{http.MethodPost, "/api/mtls/ca", ""},
		{http.MethodPost, "/api/mtls/ca/rotate", ""},
		{http.MethodPut, "/api/mtls/config", `{"mode":"require"}`},
	} {
		var body *strings.Reader
		if c.body != "" {
			body = strings.NewReader(c.body)
		}
		var w *httptest.ResponseRecorder
		if body != nil {
			w = doReq(srv, c.method, c.path, body)
		} else {
			w = doReq(srv, c.method, c.path, nil)
		}
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s: %d %s, want 503", c.method, c.path, w.Code, w.Body)
		}
	}
}

func TestMTLS_IssueRespectsRequireSecureLogin(t *testing.T) {
	srv, _, _ := mtlsServer(t, func(_ string, cfg *config.Manager) {
		cfg.Update(func(c *config.Config) { c.Security.RequireSecureLogin = true }) //nolint:errcheck
	})
	// httptest requests come from 192.0.2.1 over plain HTTP.
	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"a"}`))
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatalf("issuance over plain HTTP from the network: %d %s", w.Code, w.Body)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"a"}`))
	req.RemoteAddr = "127.0.0.1:5000"
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Errorf("issuance from localhost: %d %s", w.Code, w.Body)
	}
}

func TestMTLS_ShortChosenPasswordRejected(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"all_routes":true,"name":"a","password":"short"}`))
	if w.Code != http.StatusBadRequest {
		t.Errorf("short password: %d", w.Code)
	}
}

func TestMTLS_InvalidRouteDoesNotCreateCA(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(
		`{"domain":"not a domain","target_host":"127.0.0.1","target_port":3000,"mtls":"require"}`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid route: %d", w.Code)
	}
	if st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes()); st["ca"] != nil {
		t.Error("a rejected request must not create the CA")
	}
}

func mtlsRoute(t *testing.T, srv http.Handler, id, domain, mode string) {
	t.Helper()
	w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(
		`{"id":"`+id+`","domain":"`+domain+`","target_host":"127.0.0.1","target_port":3000,"mtls":"`+mode+`"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("create route %s: %d %s", id, w.Code, w.Body)
	}
}

func issue(t *testing.T, srv http.Handler, body string) map[string]interface{} {
	t.Helper()
	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("issue %s: %d %s", body, w.Code, w.Body)
	}
	return mtlsJSON(t, w.Body.Bytes())
}

func TestMTLS_RouteModeField(t *testing.T) {
	srv, cfgMgr := serverSetup(t, nil)
	mtlsRoute(t, srv, "r1", "app.example.com", "require")
	if r := cfgMgr.GetRoute("r1"); r.MTLS != "require" {
		t.Errorf("mtls = %q", r.MTLS)
	}
	if st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes()); st["ca"] == nil {
		t.Error("a route requiring mTLS must create the CA")
	}
	if w := doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls":"maybe"}`)); w.Code != http.StatusBadRequest {
		t.Errorf("bad mode: %d", w.Code)
	}
	// Omitting the field keeps it; "" and "inherit" both mean inherit.
	doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"target_port":3001}`))
	if r := cfgMgr.GetRoute("r1"); r.MTLS != "require" || r.TargetPort != 3001 {
		t.Errorf("partial update lost mtls: %+v", r)
	}
	doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls":""}`))
	if r := cfgMgr.GetRoute("r1"); r.MTLS != "" {
		t.Errorf(`"mtls":"" = %q, want inherit`, r.MTLS)
	}
	// The old per-route allow-list field no longer exists.
	if w := doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls_allowed_clients":[]}`)); w.Code != http.StatusBadRequest {
		t.Errorf("removed field accepted: %d", w.Code)
	}
}

func TestMTLS_IssueRequiresChosenSites(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	mtlsRoute(t, srv, "r1", "app.example.com", "require")
	for _, body := range []string{
		`{"name":"a"}`,                            // nothing chosen
		`{"name":"a","routes":[]}`,                // empty list
		`{"name":"a","routes":["no-such-route"]}`, // unknown route
		`{"name":"a","routes":["r1"],"encryption":"weird"}`,
	} {
		if w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(body)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", body, w.Code, w.Body)
		}
	}
	res := issue(t, srv, `{"name":"a","routes":["r1"," r1 "]}`)
	c := res["client"].(map[string]interface{})
	if c["all_routes"] != false || len(c["routes"].([]interface{})) != 1 {
		t.Errorf("access = %v %v", c["all_routes"], c["routes"])
	}
}

func TestMTLS_RoutesSummaryAndAccessEdit(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	mtlsRoute(t, srv, "r1", "one.example.com", "require")
	mtlsRoute(t, srv, "r2", "two.example.com", "")
	a := issue(t, srv, `{"name":"a","routes":["r1"]}`)["client"].(map[string]interface{})["id"].(string)
	b := issue(t, srv, `{"name":"b","all_routes":true}`)["client"].(map[string]interface{})["id"].(string)

	openers := func() map[string][]interface{} {
		st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes())
		out := map[string][]interface{}{}
		for _, r := range st["routes"].([]interface{}) {
			m := r.(map[string]interface{})
			out[m["id"].(string)] = m["opened_by"].([]interface{})
		}
		return out
	}
	o := openers()
	if len(o["r1"]) != 2 || len(o["r2"]) != 1 || o["r2"][0] != b {
		t.Errorf("opened_by = %v", o)
	}

	// Edit a's access: r2 instead of r1.
	w := doReq(srv, http.MethodPut, "/api/mtls/clients/"+a+"/access", strings.NewReader(`{"routes":["r2"]}`))
	if w.Code != http.StatusOK {
		t.Fatalf("edit access: %d %s", w.Code, w.Body)
	}
	o = openers()
	if len(o["r1"]) != 1 || len(o["r2"]) != 2 {
		t.Errorf("after edit opened_by = %v", o)
	}
	for _, body := range []string{`{"routes":[]}`, `{"routes":["nope"]}`} {
		if w := doReq(srv, http.MethodPut, "/api/mtls/clients/"+a+"/access", strings.NewReader(body)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	if w := doReq(srv, http.MethodPut, "/api/mtls/clients/client_missing/access", strings.NewReader(`{"all_routes":true}`)); w.Code != http.StatusNotFound {
		t.Errorf("unknown client: %d", w.Code)
	}

	// Deleting a route removes it from certificates' access.
	if w := doReq(srv, http.MethodDelete, "/api/routes/r2", nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes())
	for _, c := range st["clients"].([]interface{}) {
		m := c.(map[string]interface{})
		if m["id"] == a {
			if rs, _ := m["routes"].([]interface{}); len(rs) != 0 {
				t.Errorf("deleted route still listed: %v", rs)
			}
		}
	}
}

func TestMTLS_IssueReturnsAppleProfileAndCompatibleP12(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	res := issue(t, srv, `{"name":"Alice <iPhone> & Co","all_routes":true}`)
	password := res["password"].(string)
	if strings.ContainsAny(password, "- ") || len(password) < 20 {
		t.Errorf("generated password should be 20+ characters without separators: %q", password)
	}
	profile, err := base64.StdEncoding.DecodeString(res["mobileconfig"].(string))
	if err != nil {
		t.Fatal(err)
	}
	ps := string(profile)
	for _, want := range []string{"com.apple.security.pkcs12", "com.apple.security.root", "Alice &lt;iPhone&gt; &amp; Co"} {
		if !strings.Contains(ps, want) {
			t.Errorf("profile missing %q", want)
		}
	}
	if strings.Contains(ps, password) || strings.Contains(ps, "<key>Password</key>") {
		t.Error("the profile must not contain the password")
	}
	// The standalone .p12 defaults to the encoding every key store accepts.
	p12, _ := base64.StdEncoding.DecodeString(res["p12"].(string))
	if _, _, _, err := pkcs12.DecodeChain(p12, password); err != nil {
		t.Fatalf("p12: %v", err)
	}
	modern := issue(t, srv, `{"name":"b","all_routes":true,"encryption":"modern"}`)
	mp12, _ := base64.StdEncoding.DecodeString(modern["p12"].(string))
	if _, _, _, err := pkcs12.DecodeChain(mp12, modern["password"].(string)); err != nil {
		t.Fatalf("modern p12: %v", err)
	}
}

func TestMTLS_RouteIDStillReferencedCannotBeReused(t *testing.T) {
	srv, cfgMgr, _ := mtlsServer(t, nil)
	mtlsRoute(t, srv, "r1", "one.example.com", "require")
	issue(t, srv, `{"name":"a","routes":["r1"]}`)
	// A deletion that could not update the certificates (the delete handler
	// normally removes the ID from them): remove the route from config only.
	if err := cfgMgr.RemoveRoute("r1"); err != nil {
		t.Fatal(err)
	}
	w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(`{"id":"r1","domain":"new.example.com","target_host":"127.0.0.1","target_port":3000}`))
	if w.Code != http.StatusConflict {
		t.Errorf("reusing an id a certificate still lists: %d %s, want 409", w.Code, w.Body)
	}
	// After a normal delete the id is free again.
	mtlsRoute(t, srv, "r2", "two.example.com", "require")
	issue(t, srv, `{"name":"b","routes":["r2"]}`)
	if w := doReq(srv, http.MethodDelete, "/api/routes/r2", nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(`{"id":"r2","domain":"three.example.com","target_host":"127.0.0.1","target_port":3000}`)); w.Code != http.StatusCreated {
		t.Errorf("id after a normal delete: %d %s", w.Code, w.Body)
	}
}

func TestMTLS_StaleRouteGrantsPrunedAtStartup(t *testing.T) {
	srv, cfgMgr, dir := mtlsServer(t, nil)
	mtlsRoute(t, srv, "r1", "one.example.com", "require")
	mtlsRoute(t, srv, "keep", "keep.example.com", "require")
	issue(t, srv, `{"name":"a","routes":["r1","keep"]}`)
	cfgMgr.RemoveRoute("r1") //nolint:errcheck
	// Restart: a new server on the same data directory.
	cfg2, err := config.NewManager(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	acmeClient, _ := acme.NewClient("t@example.com", filepath.Join(dir, "certs"), "https://acme-staging-v02.api.letsencrypt.org/directory", hSilentLogger())
	api.NewServer(cfg2, proxy.NewEngine(cfg2, hSilentLogger()), acmeClient, godaddy.NewClient("", "", "https://api.godaddy.com", hSilentLogger()), nil, hSilentLogger())
	m, err := mtls.New(filepath.Join(dir, "mtls"))
	if err != nil {
		t.Fatal(err)
	}
	c := m.Clients()[0]
	if len(c.Routes) != 1 || c.Routes[0] != "keep" {
		t.Errorf("routes after restart = %v, want [keep]", c.Routes)
	}
}

func TestRoutePrefixTrailingSlashNormalised(t *testing.T) {
	srv, cfgMgr := serverSetup(t, nil)
	w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(`{"id":"p","domain":"app.example.com","path_prefix":"/admin/","target_host":"127.0.0.1","target_port":3000}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if r := cfgMgr.GetRoute("p"); r.PathPrefix != "/admin" {
		t.Errorf("prefix = %q, want /admin", r.PathPrefix)
	}
}
