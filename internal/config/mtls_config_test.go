package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeMTLSMode(t *testing.T) {
	cases := []struct {
		raw       string
		route     bool
		want      string
		wantKnown bool
	}{
		{"require", true, MTLSRequire, true},
		{" Require ", true, MTLSRequire, true},
		{"OFF", true, MTLSOff, true},
		{"", true, "", true},
		{"inherit", true, "", true},
		{"Inherit", true, "", true},
		{"required", true, MTLSRequire, false}, // typo fails closed
		{"yes", true, MTLSRequire, false},
		{"", false, MTLSOff, true},
		{"inherit", false, MTLSRequire, false}, // not valid globally
		{"REQUIRE", false, MTLSRequire, true},
	}
	for _, c := range cases {
		got, known := NormalizeMTLSMode(c.raw, c.route)
		if got != c.want || known != c.wantKnown {
			t.Errorf("NormalizeMTLSMode(%q, %v) = %q, %v; want %q, %v", c.raw, c.route, got, known, c.want, c.wantKnown)
		}
	}
}

func TestLoad_MTLSTyposFailClosedAndWarn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := `{"mtls":{"mode":"Require"},"routes":[
		{"id":"a","domain":"a.example.com","target_host":"127.0.0.1","target_port":1,"enabled":true,"mtls":"required"},
		{"id":"b","domain":"b.example.com","target_host":"127.0.0.1","target_port":1,"enabled":true,"mtls":"OFF"},
		{"id":"c","domain":"c.example.com","target_host":"127.0.0.1","target_port":1,"enabled":true,"mtls":"inherit"}
	]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := m.Get()
	if cfg.MTLS.Mode != MTLSRequire {
		t.Errorf("global %q", cfg.MTLS.Mode)
	}
	byID := map[string]ProxyRoute{}
	for _, r := range cfg.Routes {
		byID[r.ID] = r
	}
	if !byID["a"].MTLSRequired(cfg.MTLS) || byID["a"].MTLS != MTLSRequire {
		t.Errorf(`"required" typo must fail closed: %q`, byID["a"].MTLS)
	}
	if byID["b"].MTLS != MTLSOff || byID["c"].MTLS != "" {
		t.Errorf("normalisation: b=%q c=%q", byID["b"].MTLS, byID["c"].MTLS)
	}
	if w := m.Warnings(); len(w) != 1 {
		t.Errorf("want one warning (route a), got %v", w)
	}
}

func TestRouteCollision_PrefixIgnoresCase(t *testing.T) {
	m, err := NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateRoute(ProxyRoute{Domain: "a.example.com", PathPrefix: "/api", TargetHost: "h", TargetPort: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateRoute(ProxyRoute{Domain: "a.example.com", PathPrefix: "/API", TargetHost: "h", TargetPort: 1}); err != ErrRouteConflict {
		t.Errorf("prefixes differing only in case must collide (the proxy matches them case-insensitively): %v", err)
	}
}

func TestLoad_WarnsAboutMisspelledMTLSKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := `{"mtls_mode":"require","routes":[
		{"id":"a","domain":"a.example.com","target_host":"127.0.0.1","target_port":1,"enabled":true,"mtls_mode":"require"},
		{"id":"b","domain":"b.example.com","target_host":"127.0.0.1","target_port":1,"enabled":true,"mtls":"require"}
	]}`
	os.WriteFile(path, []byte(data), 0600) //nolint:errcheck
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	w := m.Warnings()
	if len(w) != 2 {
		t.Fatalf("want warnings for the top-level and route keys, got %v", w)
	}
}
