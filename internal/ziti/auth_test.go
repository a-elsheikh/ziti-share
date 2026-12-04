package ziti

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/a-elsheikh/ziti-share/internal/config"
)

func TestCredentialsExistOnlyAfterSuccessfulAuthentication(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input map[string]string
		_ = json.NewDecoder(r.Body).Decode(&input)
		if input["username"] != "admin" || input["password"] != "correct" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"token": "session-token"}})
	}))
	defer server.Close()
	m := &RESTManager{baseURL: server.URL, client: server.Client()}
	if err := m.AuthenticateCredentials(context.Background(), "admin", "wrong"); err == nil {
		t.Fatal("invalid credentials accepted")
	}
	if m.username != "" || m.password != "" || m.session != (session{}) {
		t.Fatal("failed credentials were retained")
	}
	if err := m.AuthenticateCredentials(context.Background(), "admin", "correct"); err != nil {
		t.Fatal(err)
	}
	if m.username != "admin" || m.password != "correct" || m.session != (session{"zt-session", "session-token"}) {
		t.Fatal("successful credentials were not retained")
	}
	m.ClearCredentials()
	if m.username != "" || m.password != "" || m.session != (session{}) {
		t.Fatal("credentials were not cleared")
	}
}

func TestAutoModeSignsInPerControllerVersion(t *testing.T) {
	for version, wantOIDC := range map[string]bool{"v1.6.12": false, "v2.0.9": true} {
		t.Run(version, func(t *testing.T) {
			var triedOIDC, triedLegacy bool
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/version":
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"version": version}})
				case "/oidc/.well-known/openid-configuration":
				case "/authenticate":
					triedLegacy = true
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"token": "session-token"}})
				default:
					triedOIDC = true
					http.Error(w, "stop", http.StatusBadRequest)
				}
			}))
			defer server.Close()
			m := &RESTManager{baseURL: server.URL, client: server.Client(), authMode: config.AuthAuto}
			err := m.AuthenticateCredentials(context.Background(), "admin", "correct")
			if triedOIDC != wantOIDC || triedLegacy == wantOIDC || (err == nil) == wantOIDC {
				t.Fatalf("oidc=%v legacy=%v err=%v", triedOIDC, triedLegacy, err)
			}
		})
	}
}
