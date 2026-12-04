package api_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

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

	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"name":"alice laptop","validity_days":90}`))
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
		`{"name":""}`,
		`{"name":"x","validity_days":-1}`,
		`{"name":"x","validity_days":99999}`,
		`{"name":"` + strings.Repeat("a", 65) + `"}`,
		`{"name":"x","unknown":1}`,
	} {
		if w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(body)); w.Code != http.StatusBadRequest {
			t.Errorf("%s → %d %s", body, w.Code, w.Body)
		}
	}
	w := doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"name":"x","password":"chosen-one","legacy":true}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("custom password: %d %s", w.Code, w.Body)
	}
	m := mtlsJSON(t, w.Body.Bytes())
	p12, _ := base64.StdEncoding.DecodeString(m["p12"].(string))
	if _, _, _, err := pkcs12.DecodeChain(p12, "chosen-one"); err != nil || m["password"] != "chosen-one" {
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

func TestMTLS_RouteFields(t *testing.T) {
	srv, cfgMgr := serverSetup(t, nil)
	w := doReq(srv, http.MethodPost, "/api/routes", strings.NewReader(
		`{"id":"r1","domain":"app.example.com","target_host":"127.0.0.1","target_port":3000,"mtls":"require"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if r := cfgMgr.GetRoute("r1"); r.MTLS != "require" {
		t.Errorf("mtls = %q", r.MTLS)
	}
	if st := mtlsJSON(t, doReq(srv, http.MethodGet, "/api/mtls", nil).Body.Bytes()); st["ca"] == nil {
		t.Error("a route requiring mTLS must create the CA")
	}

	if w := doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls":"maybe"}`)); w.Code != http.StatusBadRequest {
		t.Errorf("bad mode: %d", w.Code)
	}
	if w := doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls_allowed_clients":["client_unknown"]}`)); w.Code != http.StatusBadRequest {
		t.Errorf("unknown client: %d", w.Code)
	}

	issued := mtlsJSON(t, doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"name":"a"}`)).Body.Bytes())
	id := issued["client"].(map[string]interface{})["id"].(string)
	w = doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls_allowed_clients":["`+id+`","`+id+`"," "]}`))
	if w.Code != http.StatusOK {
		t.Fatalf("allow list: %d %s", w.Code, w.Body)
	}
	if r := cfgMgr.GetRoute("r1"); len(r.MTLSAllowedClients) != 1 || r.MTLSAllowedClients[0] != id {
		t.Errorf("allow list = %v", r.MTLSAllowedClients)
	}

	// "inherit" clears the override; an empty list clears the allow list.
	w = doReq(srv, http.MethodPut, "/api/routes/r1", strings.NewReader(`{"mtls":"inherit","mtls_allowed_clients":[]}`))
	if w.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	if r := cfgMgr.GetRoute("r1"); r.MTLS != "" || r.MTLSAllowedClients != nil {
		t.Errorf("not cleared: %+v", r)
	}
}

func TestMTLS_RotateCA(t *testing.T) {
	srv, _ := serverSetup(t, nil)
	doReq(srv, http.MethodPost, "/api/mtls/clients", strings.NewReader(`{"name":"a"}`))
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
