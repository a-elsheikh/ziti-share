package ziti

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	zitisdk "github.com/openziti/sdk-golang/ziti"

	"github.com/a-elsheikh/ziti-share/internal/config"
)

// TestLiveController provisions a share end to end against a real controller
// and router. It is skipped unless ZITI_TEST_CONTROLLER is set, for example to
// the address of `ziti edge quickstart`.
func TestLiveController(t *testing.T) {
	address := os.Getenv("ZITI_TEST_CONTROLLER")
	if address == "" {
		t.Skip("ZITI_TEST_CONTROLLER is not set")
	}
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := zitisdk.GetControllerWellKnownCaPool("https://" + u.Host)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, mode := range []string{config.AuthAuto, config.AuthLegacy, config.AuthOIDC} {
		t.Run(mode, func(t *testing.T) {
			m, err := NewRESTManager(config.Config{ControllerURL: address, AuthMode: mode, ResourcePrefix: "live-test-", ManagedBy: "live-test", ZitiCAPool: pool})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.AuthenticateCredentials(ctx, os.Getenv("ZITI_TEST_USERNAME"), "wrong"); err == nil {
				t.Fatal("wrong password accepted")
			}
			if err := m.AuthenticateCredentials(ctx, os.Getenv("ZITI_TEST_USERNAME"), os.Getenv("ZITI_TEST_PASSWORD")); err != nil {
				t.Fatal(err)
			}
			info, err := m.ControllerInfo(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("controller %s, OIDC sign-in %v", info.Version, info.OIDC)
			m.SetServiceRoles([]string{"live-test"})
			if err := m.CleanupMarkedResources(ctx); err != nil {
				t.Fatal(err)
			}
			// An expired session is renewed with the credentials in memory.
			m.session.value += "expired"
			if _, err := m.ListShareableServices(ctx); err != nil {
				t.Fatalf("session renewal: %v", err)
			}
			waitForRouter(t, ctx, m)
			host := liveService(t, ctx, m)
			defer host.Close()

			services, err := m.ListShareableServices(ctx)
			if err != nil || len(services) != 1 {
				t.Fatalf("services = %+v, %v", services, err)
			}
			identity, err := m.CreateShareIdentity(ctx, "share")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.CreateDialPolicy(ctx, "share", identity.ID, services[0].ID); err != nil {
				t.Fatal(err)
			}
			share, err := m.EnrollIdentity(ctx, identity)
			if err != nil {
				t.Fatal(err)
			}
			defer share.Close()
			if body := liveGet(ctx, share, services[0]); !strings.Contains(body, "hello from the overlay") {
				t.Fatalf("response = %q", body)
			}
			if err := m.CleanupMarkedResources(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A freshly started controller accepts sign-ins before its router is ready.
func waitForRouter(t *testing.T, ctx context.Context, m *RESTManager) {
	t.Helper()
	for {
		var routers envelope[[]struct {
			IsOnline bool `json:"isOnline"`
		}]
		if err := m.request(ctx, http.MethodGet, "/edge-routers", nil, &routers, true); err != nil {
			t.Fatal(err)
		}
		for _, router := range routers.Data {
			if router.IsOnline {
				return
			}
		}
		time.Sleep(time.Second)
	}
}

// liveService hosts a small HTTP server on a new Ziti service.
func liveService(t *testing.T, ctx context.Context, m *RESTManager) Context {
	t.Helper()
	create := func(path string, body map[string]any) string {
		var out envelope[entity]
		body["tags"] = m.tags("host")
		if err := m.request(ctx, http.MethodPost, path, body, &out, true); err != nil {
			t.Fatal(err)
		}
		return out.Data.ID
	}
	name := fmt.Sprintf("live-test-%d", time.Now().UnixNano())
	service := create("/services", map[string]any{"name": name, "encryptionRequired": true, "roleAttributes": []string{"live-test"}})
	t.Cleanup(func() { _ = m.delete(context.Background(), "/services/"+service) })
	identity, err := m.CreateShareIdentity(ctx, "host")
	if err != nil {
		t.Fatal(err)
	}
	create("/service-policies", map[string]any{"name": m.prefix + "bind", "type": "Bind", "semantic": "AnyOf", "identityRoles": []string{"@" + identity.ID}, "serviceRoles": []string{"@" + service}})
	host, err := m.EnrollIdentity(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := host.(sdkContext).Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello from the overlay") }))
	return host
}

// The terminator and policy take a moment to reach the router.
func liveGet(ctx context.Context, share Context, service Service) string {
	var last string
	for range 40 {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := share.DialContext(attempt, service.Name, service.Destination)
		cancel()
		if err != nil {
			last = err.Error()
			time.Sleep(500 * time.Millisecond)
			continue
		}
		defer conn.Close()
		fmt.Fprint(conn, "GET / HTTP/1.0\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		return line
	}
	return last
}
