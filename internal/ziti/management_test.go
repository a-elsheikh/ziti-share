package ziti

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestShareableServicesUseHostConfigDefaults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{
			{"id": "shareable", "name": "immich", "roleAttributes": []string{"public-shareable"}, "config": map[string]any{"host.v1": map[string]any{"protocol": "tcp", "address": "immich.internal", "port": 443}}},
			{"id": "private", "name": "private", "roleAttributes": []string{"internal"}, "config": map[string]any{"host.v1": map[string]any{"address": "private.internal"}}},
		}})
	}))
	defer server.Close()
	m := &RESTManager{baseURL: server.URL, client: server.Client(), roles: []string{"public-shareable"}}
	services, err := m.ListShareableServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(services) != 1 || services[0].UpstreamHost != "immich.internal" || services[0].UpstreamScheme != "https" {
		t.Fatalf("services = %#v", services)
	}
}

func TestForwardingDefaultsAndAppData(t *testing.T) {
	item := entity{ID: "weave-id", Name: "weave", RoleAttributes: []string{"public-shareable"}, Config: map[string]json.RawMessage{
		"host.v1":      json.RawMessage(`{"forwardProtocol":true,"forwardAddress":true,"forwardPort":true,"allowedAddresses":["app.example.net","*.app.example.net"],"allowedPortRanges":[{"low":443,"high":443}],"allowedProtocols":["tcp","udp"]}`),
		"intercept.v1": json.RawMessage(`{"protocols":["tcp","udp"],"addresses":["app.example.net","*.app.example.net"],"portRanges":[{"low":443,"high":443}]}`),
	}}
	service, ok := serviceDefaults(item)
	if !ok {
		t.Fatal("forwarding service was rejected")
	}
	if service.UpstreamHost != "app.example.net" || service.UpstreamPort != 443 || service.Destination.Protocol != "tcp" {
		t.Fatalf("defaults = %#v", service)
	}
	appData, err := destinationAppData(service.Destination)
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]string
	if err := json.Unmarshal(appData, &values); err != nil {
		t.Fatal(err)
	}
	if values["dst_protocol"] != "tcp" || values["dst_hostname"] != "app.example.net" || values["dst_port"] != "443" {
		t.Fatalf("app data = %s", appData)
	}
	service.Destination.Address = "preview.app.example.net"
	if err := ValidateDestination(service.Destination); err != nil {
		t.Fatalf("wildcard destination rejected: %v", err)
	}
	service.Destination.Address = "attacker.example"
	if err := ValidateDestination(service.Destination); err == nil {
		t.Fatal("out-of-policy destination accepted")
	}
}

func TestControllerInfoAcceptsVersionPrefix(t *testing.T) {
	for _, version := range []string{"1.6.12", "v1.6.12", "v2.0.9"} {
		t.Run(version, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"version": version}})
			}))
			defer server.Close()
			m := &RESTManager{baseURL: server.URL, client: server.Client()}
			info, err := m.ControllerInfo(context.Background())
			if err != nil || info.Version != version {
				t.Fatalf("info=%#v err=%v", info, err)
			}
		})
	}
}

func TestControllerInfoRejectsUnknownMajor(t *testing.T) {
	for _, version := range []string{"v0.34.2", "v3.0.0", "unknown", ""} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"version": version}})
		}))
		m := &RESTManager{baseURL: server.URL, client: server.Client()}
		if _, err := m.ControllerInfo(context.Background()); err == nil {
			t.Errorf("version %q was accepted", version)
		}
		server.Close()
	}
}

func TestServiceRolesSelectShareableServices(t *testing.T) {
	m := &RESTManager{}
	web := entity{RoleAttributes: []string{"web"}}
	m.SetServiceRoles([]string{"ssh", "web"})
	if !m.shareable(web) || m.shareable(entity{}) {
		t.Fatal("role match is wrong")
	}
	m.SetServiceRoles([]string{"*"})
	if !m.shareable(entity{}) {
		t.Fatal("* should offer services without roles")
	}
}

func TestCleanupDeletesOnlyPositivelyOwnedResources(t *testing.T) {
	var mu sync.Mutex
	policies := []entity{{ID: "owned-policy", Name: "ziti-share-policy-a", Tags: map[string]any{"managedBy": "ziti-share-gateway"}}, {ID: "wrong-tag", Name: "ziti-share-policy-b", Tags: map[string]any{"managedBy": "someone-else"}}, {ID: "wrong-name", Name: "ordinary-policy", Tags: map[string]any{"managedBy": "ziti-share-gateway"}}}
	identities := []entity{{ID: "owned-identity", Name: "ziti-share-a", Tags: map[string]any{"managedBy": "ziti-share-gateway"}}, {ID: "ordinary", Name: "ordinary", Tags: map[string]any{"managedBy": "ziti-share-gateway"}}}
	deleted := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodDelete {
			deleted[r.URL.Path] = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		items := identities
		if r.URL.Path == "/service-policies" {
			items = policies
		}
		live := make([]entity, 0)
		for _, item := range items {
			if !deleted[r.URL.Path+"/"+item.ID] {
				live = append(live, item)
			}
		}
		_ = json.NewEncoder(w).Encode(envelope[[]entity]{Data: live})
	}))
	defer server.Close()
	m := &RESTManager{baseURL: server.URL, client: server.Client(), prefix: "ziti-share-", managedBy: "ziti-share-gateway"}
	if err := m.CleanupMarkedResources(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !deleted["/service-policies/owned-policy"] || !deleted["/identities/owned-identity"] {
		t.Fatalf("owned resources not deleted: %v", deleted)
	}
	for _, path := range []string{"/service-policies/wrong-tag", "/service-policies/wrong-name", "/identities/ordinary"} {
		if deleted[path] {
			t.Fatalf("unrelated resource deleted: %s", path)
		}
	}
}
