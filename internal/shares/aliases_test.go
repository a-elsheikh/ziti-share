package shares

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAliasesAndNginxPrecedence(t *testing.T) {
	m := New(&fakeZiti{}, "share.gateway.test", 10, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	create := func(aliases ...string) Created {
		t.Helper()
		created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: aliases})
		if err != nil {
			t.Fatal(err)
		}
		return created
	}
	broad := create("*.example.com")
	narrow := create("BOB.EXAMPLE.COM.", "*.bob.example.com")
	exact := create("alice.bob.example.com")
	trailing := create("alice.bob.*")
	create("foo.share.*")
	for _, tc := range []struct{ host, id string }{
		{"bob.example.com", narrow.ID},
		{"Bob.Example.Com.:443", narrow.ID},
		{"alice.bob.example.com", exact.ID},
		{"deep.alice.bob.example.com", narrow.ID},
		{"other.example.com", broad.ID},
		{"alice.bob.example.net", trailing.ID},
		{strings.TrimPrefix(narrow.URL, "https://"), narrow.ID},
	} {
		share, err := m.ResolveHost(tc.host)
		if err != nil || share.ID != tc.id {
			t.Errorf("ResolveHost(%q) = %v, %v; want %s", tc.host, share, err, tc.id)
		}
	}
	for _, host := range []string{"example.com", "bob.example.net", "bob.example.com.attacker.net", "unknown.test", "https://bob.example.com", "bob.example.com:bad", "foo.share.gateway.test", "alice.bob.share.gateway.test"} {
		if _, err := m.ResolveHost(host); !errors.Is(err, ErrNotFound) {
			t.Errorf("ResolveHost(%q) = %v", host, err)
		}
	}
	// Returned views must not expose the runtime alias slice to mutation.
	narrow.Aliases[0] = "attacker.example.net"
	if _, err := m.ResolveHost("bob.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(context.Background(), narrow.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveHost(strings.TrimPrefix(narrow.URL, "https://")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked capability = %v", err)
	}
	// After removal of the more-specific registration, the broad alias applies.
	share, err := m.ResolveHost("bob.example.com")
	if err != nil || share.ID != broad.ID {
		t.Fatalf("broad fallback = %v, %v", share, err)
	}
}

func TestAliasValidation(t *testing.T) {
	m := New(&fakeZiti{}, "share.example.com", 10, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	for _, aliases := range [][]string{
		{""}, {"*"}, {"foo.*.example.com"}, {"*.*.example.com"},
		{"https://bob.example.com"}, {"bob.example.com:443"},
		{"localhost"}, {"127.0.0.1"}, {"-bob.example.com"}, {"bob_.example.com"},
		{"share.example.com"}, {"*.share.example.com"}, {"*.com"}, {"share.example.*"},
		{"foo.share.example.com"}, {"foo.share.example.com.*"},
		{"bob.example.com", "BOB.EXAMPLE.COM."},
	} {
		if _, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: aliases}); err == nil {
			t.Errorf("accepted aliases %v", aliases)
		}
	}
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"BOB.EXAMPLE.COM"}}); err == nil {
		t.Fatal("accepted already registered alias")
	}
	if err := m.Revoke(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveHost("bob.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked alias = %v", err)
	}
	if _, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"bob.example.com"}}); err != nil {
		t.Fatalf("alias reuse: %v", err)
	}
}

func TestNoExpirySurvivesSweepAndCanClaimAndRevoke(t *testing.T) {
	m := New(&fakeZiti{}, "share.example.com", 2, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Exclusive: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if created.ExpiresAt != nil || !created.NoExpiry || created.RemainingTTL != "Never" {
		t.Fatalf("no-expiry view = %#v", created)
	}
	encoded, err := json.Marshal(created)
	if err != nil || !strings.Contains(string(encoded), `"expiresAt":null`) {
		t.Fatalf("JSON = %s, %v", encoded, err)
	}
	m.now = func() time.Time { return created.CreatedAt.AddDate(100, 0, 0) }
	m.sweep()
	share, err := m.ResolveHost("bob.example.com")
	if err != nil {
		t.Fatal(err)
	}
	client, err := m.Claim(share, m.ClaimNonce(share))
	if err != nil || m.ClientAccess(share, client) != ClientAllowed {
		t.Fatalf("no-expiry claim = %v", err)
	}
	if err := m.Revoke(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveHost("deep.bob.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked wildcard = %v", err)
	}
	for _, req := range []CreateRequest{
		{ServiceID: "svc-1"},
		{ServiceID: "svc-1", TTL: -time.Second},
		{ServiceID: "svc-1", TTL: 2 * time.Hour},
		{ServiceID: "svc-1", NoExpiry: true, TTL: time.Minute},
	} {
		if _, err := m.Create(context.Background(), req); err == nil {
			t.Errorf("accepted invalid TTL request %#v", req)
		}
	}
}

func TestExpiredAliasIsDisabled(t *testing.T) {
	m := New(&fakeZiti{}, "share.example.com", 2, 2, time.Hour, time.Hour)
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", TTL: time.Minute, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return *created.ExpiresAt }
	// Client checks reject expired shares even before the cleanup worker runs.
	m.mu.RLock()
	share := m.byID[created.ID]
	m.mu.RUnlock()
	if m.ClientAccess(share, "") != ClientDenied {
		t.Fatal("expired client was allowed")
	}
	if _, err := m.ResolveHost("bob.example.com"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired alias = %v", err)
	}
	if _, err := m.ResolveHost("deep.bob.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired wildcard = %v", err)
	}
}

func TestNoExpiryShutdownDisablesAllRoutes(t *testing.T) {
	m := New(&fakeZiti{}, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"bob.example.com", "*.bob.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"bob.example.com", "deep.bob.example.com", strings.TrimPrefix(created.URL, "https://")} {
		if _, err := m.ResolveHost(host); !errors.Is(err, ErrNotFound) {
			t.Errorf("route after shutdown %q = %v", host, err)
		}
	}
}
