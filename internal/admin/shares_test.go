package admin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/auth"
	"github.com/a-elsheikh/ziti-share/internal/settings"
	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

type shareTestContext struct{}

func (shareTestContext) DialContext(context.Context, string, ziti.Destination) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { _ = b.Close() }()
	return a, nil
}
func (shareTestContext) Close() {}

type shareTestManager struct{}

func (shareTestManager) ControllerInfo(context.Context) (ziti.ControllerInfo, error) {
	return ziti.ControllerInfo{}, nil
}
func (shareTestManager) ListShareableServices(context.Context) ([]ziti.Service, error) {
	return []ziti.Service{{ID: "svc", Name: "app", UpstreamScheme: "http", UpstreamHost: "app.internal", UpstreamPort: 80, Destination: ziti.Destination{Protocol: "tcp", Address: "app.internal", Port: 80}}}, nil
}
func (shareTestManager) CreateShareIdentity(context.Context, string) (*ziti.ProvisionedIdentity, error) {
	return &ziti.ProvisionedIdentity{ID: "identity"}, nil
}
func (shareTestManager) CreateDialPolicy(context.Context, string, string, string) (*ziti.ProvisionedPolicy, error) {
	return &ziti.ProvisionedPolicy{ID: "policy"}, nil
}
func (shareTestManager) EnrollIdentity(context.Context, *ziti.ProvisionedIdentity) (ziti.Context, error) {
	return shareTestContext{}, nil
}
func (shareTestManager) DeleteDialPolicy(context.Context, string) error { return nil }
func (shareTestManager) DeleteIdentity(context.Context, string) error   { return nil }
func (shareTestManager) CleanupMarkedResources(context.Context) error   { return nil }

func TestShareCreationAPIAndForm(t *testing.T) {
	for _, mode := range []string{"api", "form"} {
		t.Run(mode, func(t *testing.T) {
			zm := shareTestManager{}
			m := shares.New(zm, "share.example.com", 2, 2, time.Hour, time.Hour)
			t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
			catalog, err := shares.OpenAliases(filepath.Join(t.TempDir(), "aliases.json"), m)
			if err != nil {
				t.Fatal(err)
			}
			h, err := New(Options{Manager: m, Aliases: catalog, Ziti: zm, Sessions: auth.NewStore(), Settings: settings.Fixed(settings.Defaults()), ProvisionTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			if mode == "api" {
				request := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(`{"serviceId":"svc","aliases":["bob.example.com","*.bob.example.com"],"noExpiry":true}`))
				request.Header.Set("X-CSRF-Token", h.csrf)
				h.createAPI(response, request)
				if response.Code != http.StatusCreated {
					t.Fatalf("API = %d %s", response.Code, response.Body.String())
				}
				var created shares.Created
				if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || !created.NoExpiry || created.ExpiresAt != nil || len(created.Aliases) != 2 {
					t.Fatalf("API result = %#v, %v", created, err)
				}
			} else {
				form := url.Values{"csrf": {h.csrf}, "serviceId": {"svc"}, "upstreamPort": {"80"}, "noExpiry": {"true"}, "ttl": {"ignored"}, "aliases": {"bob.example.com\r\n*.bob.example.com"}}
				request := httptest.NewRequest(http.MethodPost, "/shares", strings.NewReader(form.Encode()))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				h.createForm(response, request)
				if response.Code != http.StatusSeeOther {
					t.Fatalf("form = %d %s", response.Code, response.Body.String())
				}
			}
			views := m.List()
			if len(views) != 1 || !views[0].NoExpiry || len(views[0].Aliases) != 2 {
				t.Fatalf("shares = %#v", views)
			}
			page := httptest.NewRecorder()
			h.page(page, httptest.NewRequest(http.MethodGet, "/", nil), "/", "")
			if !strings.Contains(page.Body.String(), "Never") || !strings.Contains(page.Body.String(), "*.bob.example.com") {
				t.Fatalf("page omitted aliases or expiry: %s", page.Body.String())
			}
		})
	}
}

func TestCreationRejectsInvalidAPIExpiry(t *testing.T) {
	limits := settings.Defaults()
	limits.MaxTTL = time.Hour
	for _, body := range []string{
		`{"serviceId":"svc","ttlSeconds":9223372036854775807}`,
		`{"serviceId":"svc","ttlSeconds":-1}`,
		`{"serviceId":"svc","ttlSeconds":3601}`,
		`{"serviceId":"svc","noExpiry":true,"ttlSeconds":60}`,
		`{"serviceId":"svc"}`,
	} {
		m := shares.New(shareTestManager{}, "share.example.com", 2, 2, time.Hour, time.Hour)
		h := &Handler{Options: Options{Manager: m, Settings: settings.Fixed(limits), ProvisionTimeout: time.Second}, csrf: "csrf"}
		request := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(body))
		request.Header.Set("X-CSRF-Token", h.csrf)
		response := httptest.NewRecorder()
		h.createAPI(response, request)
		_ = m.Shutdown(context.Background())
		if response.Code != http.StatusBadRequest {
			t.Errorf("body=%s status=%d", body, response.Code)
		}
	}
}
