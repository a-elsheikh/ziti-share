package ziti

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	edgeapis "github.com/openziti/sdk-golang/edge-apis"

	"github.com/a-elsheikh/ziti-share/internal/config"
)

// session is the request header that authenticates management API calls.
type session struct{ header, value string }

// OpenZiti 1.x signs in with API sessions. 2.x prefers OIDC, deprecates API
// sessions, and needs OIDC when several controllers share one address.
const (
	oldestMajor = 1
	newestMajor = 2
	oidcMajor   = 2
)

func (m *RESTManager) ControllerInfo(ctx context.Context) (ControllerInfo, error) {
	var out envelope[struct {
		Version string `json:"version"`
	}]
	if err := m.request(ctx, http.MethodGet, "/version", nil, &out, false); err != nil {
		return ControllerInfo{}, err
	}
	info := ControllerInfo{Version: out.Data.Version}
	major, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(info.Version), "v"), ".")
	var err error
	if info.major, err = strconv.Atoi(major); err != nil || info.major < oldestMajor || info.major > newestMajor {
		return ControllerInfo{}, fmt.Errorf("unsupported OpenZiti controller version %q; supported major versions are %d to %d", info.Version, oldestMajor, newestMajor)
	}
	m.mu.RLock()
	info.OIDC = m.session.header == "Authorization"
	m.mu.RUnlock()
	return info, nil
}

func (m *RESTManager) AuthenticateCredentials(ctx context.Context, username, password string) error {
	if username == "" || password == "" {
		return errors.New("username and password are required")
	}
	// Checked on every sign-in: the controller may have been upgraded since.
	oidc := m.authMode == config.AuthOIDC
	if m.authMode == config.AuthAuto {
		info, err := m.ControllerInfo(ctx)
		if err != nil {
			return err
		}
		oidc = info.major >= oidcMajor && m.servesOIDC(ctx)
	}
	authenticate := m.legacySession
	if oidc {
		authenticate = m.oidcSession
	}
	session, err := authenticate(ctx, username, password)
	if err != nil {
		return fmt.Errorf("management authentication: %w", err)
	}
	m.mu.Lock()
	m.username, m.password, m.session = username, password, session
	m.mu.Unlock()
	return nil
}

func (m *RESTManager) legacySession(ctx context.Context, username, password string) (session, error) {
	var out envelope[struct {
		Token string `json:"token"`
	}]
	if err := m.request(ctx, http.MethodPost, "/authenticate?method=password", map[string]string{"username": username, "password": password}, &out, false); err != nil {
		return session{}, err
	}
	if out.Data.Token == "" {
		return session{}, errors.New("controller returned no session token")
	}
	return session{"zt-session", out.Data.Token}, nil
}

// servesOIDC checks this listener: a controller can advertise OIDC while
// serving it on a different address from the management API.
func (m *RESTManager) servesOIDC(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+m.host()+"/oidc/.well-known/openid-configuration", nil)
	if err != nil {
		return false
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (m *RESTManager) oidcSession(ctx context.Context, username, password string) (session, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		return session{}, err
	}
	// The SDK installs its own redirect policy, so it needs a separate client.
	client := &http.Client{Transport: boundTransport{ctx, m.client.Transport}, Jar: jar}
	tokens, err := edgeapis.NewEdgeOidcAuthenticator(&edgeapis.EdgeOidcAuthConfig{
		ApiHost: m.host(), HttpClient: client, Credentials: edgeapis.NewUpdbCredentials(username, password),
	}).Authenticate()
	if err != nil {
		return session{}, err
	}
	return session{"Authorization", "Bearer " + tokens.AccessToken}, nil
}

func (m *RESTManager) host() string {
	u, err := url.Parse(m.baseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// boundTransport applies the caller's deadline to SDK calls that take no context.
type boundTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t boundTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(r.WithContext(t.ctx))
}
