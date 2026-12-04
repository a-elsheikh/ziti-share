package config

import "testing"

func TestLoadRejectsMalformedResourceLimits(t *testing.T) {
	t.Setenv("SHARE_GATEWAY_PUBLIC_DOMAIN", "share.example.com")
	t.Setenv("ZITI_CONTROLLER_URL", "https://controller.example.com")
	t.Setenv("SHARE_GATEWAY_MAX_CONNECTIONS_TOTAL", "many")
	if _, err := Load(); err == nil {
		t.Fatal("malformed connection limit was accepted")
	}
}

func TestLoadRejectsNonPositiveTimeouts(t *testing.T) {
	t.Setenv("SHARE_GATEWAY_PUBLIC_DOMAIN", "share.example.com")
	t.Setenv("ZITI_CONTROLLER_URL", "https://controller.example.com")
	t.Setenv("SHARE_GATEWAY_CLEANUP_INTERVAL", "0s")
	if _, err := Load(); err == nil {
		t.Fatal("non-positive cleanup interval was accepted")
	}
}

func TestLoadRejectsExcessiveConnectionLimit(t *testing.T) {
	t.Setenv("SHARE_GATEWAY_PUBLIC_DOMAIN", "share.example.com")
	t.Setenv("ZITI_CONTROLLER_URL", "https://controller.example.com")
	t.Setenv("SHARE_GATEWAY_MAX_CONNECTIONS_TOTAL", "1000000000")
	if _, err := Load(); err == nil {
		t.Fatal("excessive connection limit was accepted")
	}
}

func TestLoadKeepsStateBesideExistingAliasFile(t *testing.T) {
	t.Setenv("SHARE_GATEWAY_PUBLIC_DOMAIN", "Share.Example.com.")
	t.Setenv("ZITI_CONTROLLER_URL", "https://controller.example.com")
	t.Setenv("SHARE_GATEWAY_ALIAS_FILE", "/data/custom.json")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.StateDir != "/data" || c.AliasFile != "/data/custom.json" || c.AdminHost != "share.example.com" {
		t.Fatalf("config = %+v", c)
	}
	t.Setenv("SHARE_GATEWAY_ALIAS_FILE", "")
	t.Setenv("SHARE_GATEWAY_STATE_DIR", "/state")
	t.Setenv("SHARE_GATEWAY_ADMIN_HOST", "admin.example.net")
	t.Setenv("SHARE_GATEWAY_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.1")
	if c, err = Load(); err != nil {
		t.Fatal(err)
	}
	if c.AliasFile != "/state/aliases.json" || c.AdminHost != "admin.example.net" || len(c.TrustedProxies) != 2 {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadRejectsUnknownAuthModeAndProxy(t *testing.T) {
	t.Setenv("SHARE_GATEWAY_PUBLIC_DOMAIN", "share.example.com")
	t.Setenv("ZITI_CONTROLLER_URL", "https://controller.example.com")
	t.Setenv("ZITI_AUTH_MODE", "basic")
	if _, err := Load(); err == nil {
		t.Fatal("unknown auth mode was accepted")
	}
	t.Setenv("ZITI_AUTH_MODE", "")
	t.Setenv("SHARE_GATEWAY_TRUSTED_PROXIES", "proxy")
	if _, err := Load(); err == nil {
		t.Fatal("invalid trusted proxy was accepted")
	}
}
