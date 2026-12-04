package proxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

type dialContext struct{ address string }

func (d dialContext) DialContext(ctx context.Context, _ string, _ ziti.Destination) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.address)
}
func (dialContext) Close() {}

type fakeManager struct{ upstream string }

func (f fakeManager) ControllerInfo(context.Context) (ziti.ControllerInfo, error) {
	return ziti.ControllerInfo{}, nil
}
func (f fakeManager) ListShareableServices(context.Context) ([]ziti.Service, error) {
	return []ziti.Service{{ID: "service-id", Name: "service", UpstreamScheme: "http", UpstreamHost: "app.internal", UpstreamPort: 80, Destination: ziti.Destination{Protocol: "tcp", Address: "app.internal", Port: 80}}}, nil
}
func (f fakeManager) CreateShareIdentity(context.Context, string) (*ziti.ProvisionedIdentity, error) {
	return &ziti.ProvisionedIdentity{ID: "identity"}, nil
}
func (f fakeManager) CreateDialPolicy(context.Context, string, string, string) (*ziti.ProvisionedPolicy, error) {
	return &ziti.ProvisionedPolicy{ID: "policy"}, nil
}
func (f fakeManager) EnrollIdentity(context.Context, *ziti.ProvisionedIdentity) (ziti.Context, error) {
	return dialContext{f.upstream}, nil
}
func (fakeManager) DeleteDialPolicy(context.Context, string) error { return nil }
func (fakeManager) DeleteIdentity(context.Context, string) error   { return nil }
func (fakeManager) CleanupMarkedResources(context.Context) error   { return nil }

func TestProxyPreservesTargetAndSanitizesHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/photos/a?q=1" {
			t.Errorf("request URI = %q", r.URL.RequestURI())
		}
		if r.Host != "app.internal" {
			t.Errorf("host = %q", r.Host)
		}
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("X-Ziti-Share-Client-IP") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("Referer") != "" {
			t.Errorf("unsafe forwarding headers: %v", r.Header)
		}
		if r.Header.Get("Origin") != "http://app.internal" {
			t.Errorf("origin = %q", r.Header.Get("Origin"))
		}
		_, _ = io.WriteString(w, "proxied")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(created.URL, "https://")
	req := httptest.NewRequest(http.MethodGet, "http://"+host+"/photos/a?q=1", nil)
	req.Host = host
	req.Header.Set("X-Forwarded-For", "attacker")
	req.Header.Set("X-Real-IP", "attacker")
	req.Header.Set("X-Ziti-Share-Client-IP", "192.0.2.10")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("Forwarded", "host="+host)
	req.Header.Set("Referer", "https://"+host+"/private")
	req.Header.Set("Origin", "http://"+host)
	w := httptest.NewRecorder()
	New(m, "share.example.com", 1024, 8, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "proxied" {
		t.Fatalf("response = %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("referrer policy = %q", w.Header().Get("Referrer-Policy"))
	}
	_ = m.Shutdown(context.Background())
}

func TestExclusiveClaimAndCookieIsolation(t *testing.T) {
	requests := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if _, err := r.Cookie(clientCookieName); err == nil {
			t.Error("gateway cookie reached upstream")
		}
		http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "ok", Domain: ".example.com", Path: "/", Secure: true})
		http.SetCookie(w, &http.Cookie{Name: clientCookieName, Value: "overwrite", Path: "/", Secure: true})
		w.Header().Set("Clear-Site-Data", `"cookies"`)
		_, _ = io.WriteString(w, "exclusive content")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", TTL: time.Minute, Exclusive: true})
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(created.URL, "https://")
	handler := New(m, "share.example.com", 1024, 8, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	landing := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://"+host+"/photos/a?q=1", nil)
	request.Host = host
	handler.ServeHTTP(landing, request)
	if landing.Code != http.StatusOK || requests != 0 {
		t.Fatalf("landing status=%d upstream requests=%d", landing.Code, requests)
	}
	if got := landing.Header().Values("Referrer-Policy"); !slices.Equal(got, []string{"no-referrer"}) {
		t.Fatalf("claim page referrer policy = %q", got)
	}
	match := regexp.MustCompile(`name="claim_nonce" value="([^"]+)"`).FindStringSubmatch(landing.Body.String())
	if len(match) != 2 {
		t.Fatal("claim nonce missing")
	}
	form := url.Values{"ziti_share_claim": {"1"}, "claim_nonce": {match[1]}}
	claim := httptest.NewRequest(http.MethodPost, "https://"+host+"/photos/a?q=1", strings.NewReader(form.Encode()))
	claim.Host = host
	claim.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	claimed := httptest.NewRecorder()
	handler.ServeHTTP(claimed, claim)
	if claimed.Code != http.StatusSeeOther || claimed.Header().Get("Location") != "/photos/a?q=1" {
		t.Fatalf("claim response=%d location=%q", claimed.Code, claimed.Header().Get("Location"))
	}
	clientCookies := claimed.Result().Cookies()
	if len(clientCookies) != 1 || clientCookies[0].Name != clientCookieName || !clientCookies[0].Secure || !clientCookies[0].HttpOnly {
		t.Fatalf("client cookie=%#v", clientCookies)
	}
	denied := httptest.NewRecorder()
	deniedRequest := httptest.NewRequest(http.MethodGet, "https://"+host+"/photos/a?q=1", nil)
	deniedRequest.Host = host
	handler.ServeHTTP(denied, deniedRequest)
	if denied.Code != http.StatusNotFound {
		t.Fatalf("unbound status=%d", denied.Code)
	}
	authorized := httptest.NewRequest(http.MethodGet, "https://"+host+"/photos/a?q=1", nil)
	authorized.Host = host
	authorized.AddCookie(clientCookies[0])
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, authorized)
	if response.Code != http.StatusOK || response.Body.String() != "exclusive content" || requests != 1 {
		t.Fatalf("response=%d body=%q requests=%d", response.Code, response.Body.String(), requests)
	}
	if response.Header().Get("Clear-Site-Data") != "" {
		t.Fatal("cookie-clearing response was forwarded")
	}
	appCookies := response.Result().Cookies()
	if len(appCookies) != 1 || appCookies[0].Name != "app_session" || appCookies[0].Domain != "" {
		t.Fatalf("upstream cookies=%#v", appCookies)
	}
	_ = m.Shutdown(context.Background())
}

func TestGlobalCapacityFailsFast(t *testing.T) {
	handler := New(nil, "share.example.com", 1024, 1, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	handler.connections <- struct{}{}
	request := httptest.NewRequest(http.MethodGet, "https://unknown.share.example.com/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "1" {
		t.Fatalf("capacity response=%d retry-after=%q", response.Code, response.Header().Get("Retry-After"))
	}
}

func TestProxyAliases(t *testing.T) {
	type received struct {
		Host, Origin string
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("Forwarded") != "" {
			t.Errorf("untrusted forwarding headers reached upstream: %v", r.Header)
		}
		_ = json.NewEncoder(w).Encode(received{Host: r.Host, Origin: r.Header.Get("Origin")})
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	created, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", NoExpiry: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := New(m, "share.example.com", 1024, 8, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	capability := strings.TrimPrefix(created.URL, "https://")
	for _, tc := range []struct{ host, origin, wantHost, wantOrigin string }{
		{"bob.example.com", "https://bob.example.com", "bob.example.com", "https://bob.example.com"},
		{"alice.bob.example.com", "https://alice.bob.example.com", "alice.bob.example.com", "https://alice.bob.example.com"},
		{"alice.bob.example.com", "https://bob.example.com", "alice.bob.example.com", "https://bob.example.com"},
		{"deep.alice.bob.example.com", "https://deep.alice.bob.example.com", "deep.alice.bob.example.com", "https://deep.alice.bob.example.com"},
		{"Bob.Example.Com.:443", "https://Bob.Example.Com.:443", "Bob.Example.Com.:443", "https://Bob.Example.Com.:443"},
		{capability, "https://" + capability, "app.internal", "http://app.internal"},
		{strings.ToUpper(capability) + ".:443", "https://" + strings.ToUpper(capability) + ".:443", "app.internal", "http://app.internal"},
		{"bob.example.com", "not an origin", "bob.example.com", ""},
		{"bob.example.com", "null", "bob.example.com", ""},
		{"alice.bob.example.com", "http://alice.bob.example.com", "alice.bob.example.com", "http://alice.bob.example.com"},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/", nil)
		request.Header.Set("Origin", tc.origin)
		request.Header.Set("X-Forwarded-Host", "attacker.example.net")
		request.Header.Set("Forwarded", "host=attacker.example.net")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var got received
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || response.Code != http.StatusOK {
			t.Fatalf("host=%q response=%d %q err=%v", tc.host, response.Code, response.Body.String(), err)
		}
		if got.Host != tc.wantHost || got.Origin != tc.wantOrigin {
			t.Errorf("host=%q upstream=%#v; want host=%q origin=%q", tc.host, got, tc.wantHost, tc.wantOrigin)
		}
	}
	if err := m.Revoke(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"bob.example.com", "alice.bob.example.com", "unknown.example.com"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("host=%q status=%d", host, response.Code)
		}
	}
}

func TestProxyReferrerPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		policies []string
	}{
		{"missing", http.StatusOK, nil},
		{"origin", http.StatusOK, []string{"origin"}},
		{"no-referrer", http.StatusOK, []string{"no-referrer"}},
		{"strict-origin", http.StatusOK, []string{"strict-origin-when-cross-origin"}},
		{"unsafe-url", http.StatusOK, []string{"unsafe-url"}},
		{"comma-separated", http.StatusOK, []string{"no-referrer, origin"}},
		{"multiple-fields", http.StatusOK, []string{"no-referrer", "origin"}},
		{"redirect", http.StatusSeeOther, []string{"origin"}},
		{"unauthorized", http.StatusUnauthorized, []string{"same-origin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, order := range []string{"alias-first", "capability-first"} {
				t.Run(order, func(t *testing.T) {
					upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						for _, policy := range tc.policies {
							w.Header().Add("Referrer-Policy", policy)
						}
						w.WriteHeader(tc.status)
					}))
					defer upstream.Close()
					u, _ := url.Parse(upstream.URL)
					m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 2, time.Hour, time.Hour)
					t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
					created, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", NoExpiry: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
					if err != nil {
						t.Fatal(err)
					}
					handler := New(m, "share.example.com", 1024, 8, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
					capability := strings.TrimPrefix(created.URL, "https://")
					hosts := []struct {
						host  string
						alias bool
					}{
						{"bob.example.com", true},
						{capability, false},
						{"alice.bob.example.com", true},
						{strings.ToUpper(capability) + ".:443", false},
						{"Bob.Example.Com.:443", true},
						{capability, false},
					}
					if order == "capability-first" {
						hosts[0], hosts[1] = hosts[1], hosts[0]
					}
					for _, path := range []string{"/authorize", "/other"} {
						for _, host := range hosts {
							response := httptest.NewRecorder()
							handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://"+host.host+path, nil))
							if response.Code != tc.status {
								t.Fatalf("host=%q path=%q status=%d; want %d", host.host, path, response.Code, tc.status)
							}
							want := []string{"no-referrer"}
							if host.alias && len(tc.policies) > 0 {
								want = tc.policies
							}
							if got := response.Header().Values("Referrer-Policy"); !slices.Equal(got, want) {
								t.Errorf("host=%q path=%q referrer policy=%q; want %q", host.host, path, got, want)
							}
						}
					}
				})
			}
		})
	}
}

func TestProxyReferrerPolicyConcurrent(t *testing.T) {
	policies := map[string]string{"/authorize": "origin", "/other": "same-origin"}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if policy := policies[r.URL.Path]; policy != "" {
			w.Header().Set("Referrer-Policy", policy)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 16, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	created, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", NoExpiry: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := New(m, "share.example.com", 1024, 16, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, host := range []struct {
		name  string
		host  string
		alias bool
	}{
		{"alias", "bob.example.com", true},
		{"wildcard-alias", "alice.bob.example.com", true},
		{"capability", strings.TrimPrefix(created.URL, "https://"), false},
	} {
		for _, path := range []string{"/authorize", "/other", "/missing"} {
			t.Run(host.name+path, func(t *testing.T) {
				t.Parallel()
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://"+host.host+path, nil))
				if response.Code != http.StatusOK {
					t.Fatalf("status=%d; want %d", response.Code, http.StatusOK)
				}
				want := "no-referrer"
				if policy := policies[path]; host.alias && policy != "" {
					want = policy
				}
				if got := response.Header().Values("Referrer-Policy"); !slices.Equal(got, []string{want}) {
					t.Errorf("referrer policy=%q; want %q", got, want)
				}
			})
		}
	}
}

func TestNoExpiryExclusiveClaimUsesSessionCookie(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	m := shares.New(fakeManager{upstream: u.Host}, "share.example.com", 2, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	_, err := m.Create(context.Background(), shares.CreateRequest{ServiceID: "service-id", NoExpiry: true, Exclusive: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	handler := New(m, "share.example.com", 1024, 8, time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	landing := httptest.NewRecorder()
	handler.ServeHTTP(landing, httptest.NewRequest(http.MethodGet, "https://bob.example.com/", nil))
	if got := landing.Header().Values("Referrer-Policy"); !slices.Equal(got, []string{"no-referrer"}) {
		t.Fatalf("alias claim page referrer policy = %q", got)
	}
	match := regexp.MustCompile(`name="claim_nonce" value="([^"]+)"`).FindStringSubmatch(landing.Body.String())
	if len(match) != 2 {
		t.Fatal("claim nonce missing")
	}
	form := url.Values{"ziti_share_claim": {"1"}, "claim_nonce": {match[1]}}
	request := httptest.NewRequest(http.MethodPost, "https://bob.example.com/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("claim status=%d cookies=%v", response.Code, cookies)
	}
	cookie := cookies[0]
	if !cookie.Expires.IsZero() || cookie.MaxAge != 0 || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("session cookie=%#v", cookie)
	}
	// Ownership is share-wide, but the browser's cookie remains host-only.
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, "https://alice.bob.example.com/", nil))
	if denied.Code != http.StatusNotFound {
		t.Fatalf("other alias without owner cookie = %d", denied.Code)
	}
}
