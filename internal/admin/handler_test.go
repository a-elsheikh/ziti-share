package admin

import (
	"context"
	"log/slog"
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

type missingServices struct{ ziti.Manager }

func (missingServices) ListShareableServices(context.Context) ([]ziti.Service, error) {
	return nil, nil
}

func TestAliasAdminRecoveryUI(t *testing.T) {
	zm := missingServices{}
	m := shares.New(zm, "share.example.com", 2, 1, time.Hour, time.Hour)
	defer m.Shutdown(context.Background())
	c, err := shares.OpenAliases(filepath.Join(t.TempDir(), "aliases.json"), m)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Manager: m, Aliases: c, Ziti: zm, Sessions: auth.NewStore(), Settings: settings.Fixed(settings.Defaults()), ProvisionTimeout: time.Second, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	session := httptest.NewRecorder()
	if err = h.EstablishSession(session); err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(session.Result().Cookies()[0])
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	form := url.Values{"action": {"create"}, "name": {"build"}, "port": {"22"}, "serviceId": {"removed-service"}}
	if w := request("POST", "/aliases", form); w.Code != 403 || len(c.List()) != 0 {
		t.Fatal("unprotected alias mutation")
	}
	form.Set("csrf", h.csrf)
	if w := request("POST", "/aliases", form); w.Code != 303 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	for path, wants := range map[string][]string{
		"/ssh":      {"Needs attention", "service is not shareable", "Retry", "ProxyCommand websocat --binary --no-line wss://build.share.example.com/ssh", "</html>"},
		"/":         {`name="aliases"`, `name="noExpiry"`, "1 need attention", "no shareable services", "</html>"},
		"/services": {"no shareable services", "</html>"},
		"/settings": {`name="serviceRoles" value="public-shareable"`, "</html>"},
	} {
		w := request("GET", path, nil)
		for _, want := range wants {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
	form.Set("action", "edit")
	form.Set("publicHost", "ssh.example.net")
	if w := request("POST", "/aliases", form); w.Code != 303 {
		t.Fatalf("edit: %d %s", w.Code, w.Body.String())
	}
	page := request("GET", "/ssh", nil).Body.String()
	for _, want := range []string{"Host build\n    HostName ssh.example.net", "wss://ssh.example.net/ssh", "ssh.example.net &lt;key-type&gt;"} {
		if !strings.Contains(page, want) {
			t.Fatalf("custom connection instructions missing %q", want)
		}
	}
}

func TestCreatedShareFlashSurvivesOneRedirectOnly(t *testing.T) {
	h := &Handler{}
	expires := time.Now().Add(time.Hour)
	created := shares.Created{View: shares.View{ID: "share-id", URL: "https://secret.share.example.com", ExpiresAt: &expires}}
	set := httptest.NewRecorder()
	if err := h.setCreated(set, created); err != nil {
		t.Fatal(err)
	}
	cookies := set.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("flash cookie = %#v", cookies)
	}
	request := httptest.NewRequest("GET", "https://share.example.com/", nil)
	request.AddCookie(cookies[0])
	consumed := httptest.NewRecorder()
	got := h.consumeCreated(consumed, request)
	if got == nil || got.ID != created.ID || got.URL != created.URL {
		t.Fatalf("created = %#v", got)
	}
	cleared := consumed.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Fatalf("flash cookie not cleared: %#v", cleared)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	sessions := auth.NewStore()
	token, err := sessions.Create()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Options: Options{Sessions: sessions}, csrf: "csrf"}
	form := url.Values{"csrf": {"csrf"}}
	request := httptest.NewRequest(http.MethodPost, "https://share.example.com/logout", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: auth.AdminCookieName, Value: token})
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || sessions.Valid(token) {
		t.Fatalf("logout status=%d valid=%v", response.Code, sessions.Valid(token))
	}
}

func TestLongAliasesFitCreatedFlashCookie(t *testing.T) {
	h := &Handler{}
	created := shares.Created{View: shares.View{ID: "share-id", URL: "https://secret.share.example.com", NoExpiry: true}}
	for range 32 {
		created.Aliases = append(created.Aliases, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+".example.com")
	}
	response := httptest.NewRecorder()
	if err := h.setCreated(response, created); err != nil {
		t.Fatal(err)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || len(cookies[0].String()) > 4096 {
		t.Fatalf("flash cookie = %#v", cookies)
	}
	request := httptest.NewRequest(http.MethodGet, "https://share.example.com/", nil)
	request.AddCookie(cookies[0])
	got := h.consumeCreated(httptest.NewRecorder(), request)
	if got == nil || got.URL != created.URL || !got.NoExpiry {
		t.Fatalf("flash = %#v", got)
	}
}
