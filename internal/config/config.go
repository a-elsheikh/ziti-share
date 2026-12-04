package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is fixed at startup. Values that can change while the gateway runs
// live in the settings package.
type Config struct {
	StateDir              string
	AliasFile             string
	Listen                string
	PublicDomain          string
	AdminHost             string
	ClientIPHeader        string
	TrustedProxies        []netip.Prefix
	ControllerURL         string
	AuthMode              string
	ZitiCAFile            string
	UpstreamCAFile        string
	ResourcePrefix        string
	ManagedBy             string
	MaxBodyBytes          int64
	MaxConnections        int
	MaxTotalConnections   int
	CleanupInterval       time.Duration
	ProvisionTimeout      time.Duration
	ShutdownTimeout       time.Duration
	UpstreamHeaderTimeout time.Duration
	SSHDialTimeout        time.Duration
	ZitiCAPool            *x509.CertPool
}

// Controller sign-in methods. Auto picks OIDC for controllers that prefer it.
const (
	AuthAuto   = "auto"
	AuthLegacy = "legacy"
	AuthOIDC   = "oidc"
)

func Load() (Config, error) {
	if err := validateResourceEnvironment(); err != nil {
		return Config{}, err
	}
	c := Config{
		StateDir:              env("SHARE_GATEWAY_STATE_DIR", ""),
		AliasFile:             env("SHARE_GATEWAY_ALIAS_FILE", ""),
		Listen:                env("SHARE_GATEWAY_LISTEN", ":8443"),
		PublicDomain:          envHost("SHARE_GATEWAY_PUBLIC_DOMAIN", ""),
		ClientIPHeader:        env("SHARE_GATEWAY_CLIENT_IP_HEADER", "X-Ziti-Share-Client-IP"),
		ControllerURL:         strings.TrimSuffix(env("ZITI_CONTROLLER_URL", ""), "/"),
		AuthMode:              strings.ToLower(env("ZITI_AUTH_MODE", AuthAuto)),
		ResourcePrefix:        env("SHARE_GATEWAY_RESOURCE_PREFIX", "ziti-share-"),
		ManagedBy:             env("SHARE_GATEWAY_MANAGED_BY", "ziti-share-gateway"),
		MaxBodyBytes:          envInt64("SHARE_GATEWAY_MAX_BODY_BYTES", 10<<30),
		MaxConnections:        envInt("SHARE_GATEWAY_MAX_CONNECTIONS_PER_SHARE", 64),
		MaxTotalConnections:   envInt("SHARE_GATEWAY_MAX_CONNECTIONS_TOTAL", 256),
		CleanupInterval:       envDuration("SHARE_GATEWAY_CLEANUP_INTERVAL", 5*time.Second),
		ProvisionTimeout:      envDuration("SHARE_GATEWAY_PROVISION_TIMEOUT", 45*time.Second),
		ShutdownTimeout:       envDuration("SHARE_GATEWAY_SHUTDOWN_TIMEOUT", 25*time.Second),
		UpstreamHeaderTimeout: envDuration("SHARE_GATEWAY_UPSTREAM_HEADER_TIMEOUT", 30*time.Second),
		SSHDialTimeout:        envDuration("SHARE_GATEWAY_SSH_DIAL_TIMEOUT", 30*time.Second),
		ZitiCAFile:            os.Getenv("ZITI_CA_FILE"),
		UpstreamCAFile:        os.Getenv("SHARE_GATEWAY_UPSTREAM_CA_FILE"),
	}
	c.AdminHost = envHost("SHARE_GATEWAY_ADMIN_HOST", c.PublicDomain)
	// Deployments that only set the alias file keep their state beside it.
	if c.StateDir == "" {
		c.StateDir = "/var/lib/ziti-share"
		if c.AliasFile != "" {
			c.StateDir = filepath.Dir(c.AliasFile)
		}
	}
	if c.AliasFile == "" {
		c.AliasFile = filepath.Join(c.StateDir, "aliases.json")
	}
	if c.AuthMode != AuthAuto && c.AuthMode != AuthLegacy && c.AuthMode != AuthOIDC {
		return c, errors.New("ZITI_AUTH_MODE must be auto, oidc or legacy")
	}
	for _, raw := range strings.Split(env("SHARE_GATEWAY_TRUSTED_PROXIES", "127.0.0.0/8,::1/128"), ",") {
		prefix, err := parsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return c, fmt.Errorf("SHARE_GATEWAY_TRUSTED_PROXIES: %w", err)
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix)
	}
	if c.ZitiCAFile != "" {
		b, readErr := os.ReadFile(c.ZitiCAFile)
		if readErr != nil {
			return c, fmt.Errorf("read Ziti CA: %w", readErr)
		}
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return c, errors.New("ZITI_CA_FILE contains no certificates")
		}
		c.ZitiCAPool = pool
	}
	if c.PublicDomain == "" || c.ControllerURL == "" {
		return c, errors.New("public domain and controller URL are required")
	}
	if c.MaxConnections < 1 || c.MaxTotalConnections < 1 || c.MaxBodyBytes < 1 || c.CleanupInterval <= 0 || c.ProvisionTimeout <= 0 || c.ShutdownTimeout <= 0 || c.UpstreamHeaderTimeout <= 0 {
		return c, errors.New("resource limits must be positive")
	}
	if c.MaxConnections > 1024 || c.MaxTotalConnections > 4096 || c.MaxBodyBytes > 1<<40 {
		return c, errors.New("resource limits exceed safe maximums")
	}
	if c.SSHDialTimeout <= 0 || c.SSHDialTimeout > 10*time.Minute {
		return c, errors.New("SSH dial timeout must be positive and at most 10m")
	}
	if c.CleanupInterval > time.Hour || c.ProvisionTimeout > 10*time.Minute || c.ShutdownTimeout > 10*time.Minute || c.UpstreamHeaderTimeout > 10*time.Minute {
		return c, errors.New("resource durations exceed safe maximums")
	}
	return c, nil
}

func validateResourceEnvironment() error {
	for _, key := range []string{"SHARE_GATEWAY_MAX_CONNECTIONS_PER_SHARE", "SHARE_GATEWAY_MAX_CONNECTIONS_TOTAL"} {
		if value := os.Getenv(key); value != "" {
			if _, err := strconv.Atoi(value); err != nil {
				return fmt.Errorf("%s must be an integer", key)
			}
		}
	}
	if value := os.Getenv("SHARE_GATEWAY_MAX_BODY_BYTES"); value != "" {
		if _, err := strconv.ParseInt(value, 10, 64); err != nil {
			return errors.New("SHARE_GATEWAY_MAX_BODY_BYTES must be an integer")
		}
	}
	for _, key := range []string{"SHARE_GATEWAY_CLEANUP_INTERVAL", "SHARE_GATEWAY_PROVISION_TIMEOUT", "SHARE_GATEWAY_SHUTDOWN_TIMEOUT", "SHARE_GATEWAY_UPSTREAM_HEADER_TIMEOUT", "SHARE_GATEWAY_SSH_DIAL_TIMEOUT"} {
		if value := os.Getenv(key); value != "" {
			if _, err := time.ParseDuration(value); err != nil {
				return fmt.Errorf("%s must be a duration", key)
			}
		}
	}
	return nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.ParsePrefix(raw)
}

func envHost(key, fallback string) string {
	return strings.ToLower(strings.TrimSuffix(env(key, fallback), "."))
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
func envInt(key string, fallback int) int {
	v, err := strconv.Atoi(os.Getenv(key))
	if err == nil {
		return v
	}
	return fallback
}
func envInt64(key string, fallback int64) int64 {
	v, err := strconv.ParseInt(os.Getenv(key), 10, 64)
	if err == nil {
		return v
	}
	return fallback
}
func envDuration(key string, fallback time.Duration) time.Duration {
	v, err := time.ParseDuration(os.Getenv(key))
	if err == nil {
		return v
	}
	return fallback
}
