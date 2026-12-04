package admin

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/a-elsheikh/ziti-share/internal/auth"
	"github.com/a-elsheikh/ziti-share/internal/settings"
)

func TestBootstrapRequiresSuccessfulLoginAndSetsSecureSession(t *testing.T) {
	var current *Handler
	sessions := auth.NewStore()
	login := func(_ context.Context, username, password string) (*Handler, error) {
		if username != "admin" || password != "correct" {
			return nil, errors.New("denied")
		}
		current = &Handler{Options: Options{Sessions: sessions, Settings: settings.Fixed(settings.Defaults())}}
		return current, nil
	}
	b, err := NewBootstrap(login, func() *Handler { return current }, TrustedProxies{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	b.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "https://share.example.com/login", nil))
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("login page has no CSRF token")
	}
	form := url.Values{"csrf": {match[1]}, "username": {"admin"}, "password": {"correct"}}
	req := httptest.NewRequest(http.MethodPost, "https://share.example.com/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://share.example.com")
	response := httptest.NewRecorder()
	b.ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", response.Code)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %#v", cookies)
	}
}

func TestBootstrapRateLimitsAndHidesAuthenticationErrors(t *testing.T) {
	login := func(context.Context, string, string) (*Handler, error) {
		return nil, errors.New("controller leaked detail")
	}
	b, err := NewBootstrap(login, func() *Handler { return nil }, TrustedProxies{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < loginAttempts+1; attempt++ {
		form := url.Values{"csrf": {b.csrf}, "username": {"admin"}, "password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, "https://share.example.com/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		b.ServeHTTP(response, req)
		if attempt < loginAttempts && strings.Contains(response.Body.String(), "controller leaked detail") {
			t.Fatal("controller error was disclosed")
		}
		if attempt == loginAttempts && response.Code != http.StatusTooManyRequests {
			t.Fatalf("rate-limited status = %d", response.Code)
		}
	}
}

func TestLoginClientComesFromTrustedProxiesOnly(t *testing.T) {
	proxies := TrustedProxies{Header: "X-Forwarded-For", Networks: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}}
	request := httptest.NewRequest(http.MethodPost, "https://share.example.com/login", nil)
	// A client can invent leading entries; the trusted proxy appends the last.
	request.Header.Set("X-Forwarded-For", "203.0.113.7, 192.0.2.10")
	for remote, want := range map[string]string{
		"172.18.0.4:1234":          "192.0.2.10",
		"[::ffff:172.18.0.4]:1234": "192.0.2.10",
		"198.51.100.20:1234":       "198.51.100.20",
		"127.0.0.1:1234":           "127.0.0.1",
	} {
		request.RemoteAddr = remote
		if client := proxies.client(request); client != want {
			t.Errorf("client from %s = %q; want %q", remote, client, want)
		}
	}
}

func TestUnlockedPortalRedirectsUnauthenticatedBrowsers(t *testing.T) {
	for _, sessionState := range []string{"missing", "invalid", "revoked", "cleared", "valid"} {
		t.Run(sessionState, func(t *testing.T) {
			sessions := auth.NewStore()
			token := "invalid-token"
			if sessionState != "missing" && sessionState != "invalid" {
				var err error
				token, err = sessions.Create()
				if err != nil {
					t.Fatal(err)
				}
			}
			if sessionState == "revoked" {
				sessions.Revoke(token)
			} else if sessionState == "cleared" {
				sessions.Clear()
			}
			h := &Handler{Options: Options{Sessions: sessions}}
			b, err := NewBootstrap(nil, func() *Handler { return h }, TrustedProxies{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				method, path string
				wantStatus   int
			}{
				{http.MethodGet, "/", http.StatusSeeOther},
				{http.MethodHead, "/", http.StatusSeeOther},
				{http.MethodGet, "/admin.js", http.StatusSeeOther},
				{http.MethodGet, "/api/shares", http.StatusUnauthorized},
				{http.MethodHead, "/api/shares", http.StatusUnauthorized},
				{http.MethodGet, "/api/services", http.StatusUnauthorized},
				{http.MethodGet, "/api", http.StatusUnauthorized},
				{http.MethodPost, "/shares", http.StatusUnauthorized},
				{http.MethodPost, "/shares/id/revoke", http.StatusUnauthorized},
				{http.MethodPost, "/logout", http.StatusUnauthorized},
				{http.MethodPost, "/api/shares", http.StatusUnauthorized},
				{http.MethodDelete, "/api/shares/id", http.StatusUnauthorized},
			} {
				// An authenticated asset request proves the normal handler is
				// still used without requiring provisioning dependencies here.
				if sessionState == "valid" && (tc.path != "/admin.js" || tc.method != http.MethodGet) {
					continue
				}
				request := httptest.NewRequest(tc.method, "https://share.example.com"+tc.path, nil)
				if sessionState != "missing" {
					request.AddCookie(&http.Cookie{Name: auth.AdminCookieName, Value: token})
				}
				response := httptest.NewRecorder()
				b.ServeHTTP(response, request)
				wantStatus := tc.wantStatus
				if sessionState == "valid" {
					wantStatus = http.StatusOK
				}
				if response.Code != wantStatus {
					t.Errorf("%s %s status=%d; want %d", tc.method, tc.path, response.Code, wantStatus)
				}
				wantLocation := ""
				if wantStatus == http.StatusSeeOther {
					wantLocation = "/login"
				}
				if response.Header().Get("Location") != wantLocation {
					t.Errorf("%s %s location=%q; want %q", tc.method, tc.path, response.Header().Get("Location"), wantLocation)
				}
				if response.Header().Get("Cache-Control") != "no-store" {
					t.Error("authentication response must not be cached")
				}
			}
			// The redirect target must remain accessible without a session,
			// even after the process has already been unlocked.
			page := httptest.NewRecorder()
			b.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "https://share.example.com/login", nil))
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/login"`) {
				t.Fatalf("login page=%d %s", page.Code, page.Body.String())
			}
		})
	}
}
