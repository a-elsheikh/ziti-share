package shares

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllNoExpirySharesSurviveRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "http-shares.json")
	open := func() *Manager {
		t.Helper()
		m := New(&fakeZiti{}, "share.example.com", 8, 1, time.Hour, time.Hour)
		if err := m.OpenHTTP(path); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := open()
	create := func(req CreateRequest) Created {
		t.Helper()
		req.ServiceID = "svc-1"
		v, err := m.Create(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	plain := create(CreateRequest{NoExpiry: true, Description: "no hostnames"})
	private := create(CreateRequest{NoExpiry: true, Exclusive: true, Aliases: []string{"app.example.net", "*.app.example.net"}, UpstreamHost: "backend.internal"})
	timed := create(CreateRequest{TTL: time.Minute})
	s, _ := m.ResolveHost("app.example.net")
	owner, err := m.Claim(s, m.ClaimNonce(s))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), owner) || strings.Contains(string(raw), timed.URL) {
		t.Fatal("timed share or client cookie leaked into store", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("store must be private")
	}
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	m = open()
	if _, err := m.ResolveHost("app.example.net"); err == nil {
		t.Fatal("published before restoration")
	}
	m.RestoreHTTP(ctx, time.Second)
	for _, v := range []Created{plain, private} {
		live, err := m.ResolveHost(strings.TrimPrefix(v.URL, "https://"))
		if err != nil || live.ID != v.ID || live.URL != v.URL || !live.CreatedAt.Equal(v.CreatedAt) || !live.ExpiresAt.IsZero() || live.Description != v.Description {
			t.Fatal("lost share identity after restart", err)
		}
	}
	claimed, err := m.ResolveHost("a.app.example.net")
	if err != nil || claimed.UpstreamHost != "backend.internal" || m.ClientAccess(claimed, "") != ClientDenied || m.ClientAccess(claimed, owner) != ClientAllowed {
		t.Fatal("lost wildcard, destination or exclusive ownership", err)
	}
	if _, err := m.ResolveHost(strings.TrimPrefix(timed.URL, "https://")); err == nil {
		t.Fatal("timed share restored")
	}
	if err := m.Revoke(ctx, private.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	m = open()
	defer m.Shutdown(ctx)
	m.RestoreHTTP(ctx, time.Second)
	if rows := m.List(); len(rows) != 1 || rows[0].ID != plain.ID {
		t.Fatal("revoked share restored")
	}
}

func TestFailedHTTPRestoreReservesHostname(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "http-shares.json")
	start := func(f *fakeZiti) *Manager {
		t.Helper()
		m := New(f, "share.example.com", 2, 1, time.Hour, time.Hour)
		if err := m.OpenHTTP(path); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := start(&fakeZiti{})
	v, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"app.example.net"}})
	if err != nil {
		t.Fatal(err)
	}
	m.Shutdown(ctx)
	f := &fakeZiti{policyErr: errors.New("controller unavailable")}
	m = start(f)
	defer m.Shutdown(ctx)
	m.RestoreHTTP(ctx, time.Second)
	if rows := m.List(); len(rows) != 1 || rows[0].State != RestoreFailed || rows[0].RestoreError == "" {
		t.Fatal("failed restore not reported")
	}
	f.policyErr = nil
	if _, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", TTL: time.Minute, Aliases: []string{"*.example.net"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveHost("app.example.net"); err == nil {
		t.Fatal("failed exact route fell through to another share")
	}
	if err := m.RetryHTTP(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	s, err := m.ResolveHost("app.example.net")
	if err != nil || s.ID != v.ID {
		t.Fatal("failed retry", err)
	}
}

func TestHTTPWriteFailureIsAtomic(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeZiti{}, "share.example.com", 4, 1, time.Hour, time.Hour)
	defer m.Shutdown(ctx)
	path := filepath.Join(t.TempDir(), "shares.json")
	if err := m.OpenHTTP(path); err != nil {
		t.Fatal(err)
	}
	req := CreateRequest{ServiceID: "svc-1", NoExpiry: true, Exclusive: true}
	v, err := m.Create(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(ctx, req); err == nil {
		t.Fatal("published share with failed write")
	}
	if err := m.Revoke(ctx, v.ID); err == nil {
		t.Fatal("accepted non-durable revocation")
	}
	s, err := m.ResolveHost(strings.TrimPrefix(v.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	if cookie, err := m.Claim(s, m.ClaimNonce(s)); err == nil || cookie != "" || m.ClientAccess(s, "") != ClientUnclaimed {
		t.Fatal("accepted non-durable claim")
	}
	if len(m.List()) != 1 {
		t.Fatal("unexpected published route")
	}
}

func TestImportMemoryOnlyShares(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeZiti{}, "share.example.com", 4, 1, time.Hour, time.Hour)
	defer m.Shutdown(ctx)
	if _, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	v, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", NoExpiry: true, Exclusive: true})
	if err != nil {
		t.Fatal(err)
	}
	export := func() *bytes.Reader {
		t.Helper()
		b, err := json.Marshal(m.List())
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(b)
	}
	path := filepath.Join(t.TempDir(), "http-shares.json")
	if n, err := ImportHTTP(export(), m.domain, path); err != nil || n != 1 {
		t.Fatal("legacy export not imported", err)
	}
	if _, err := ImportHTTP(export(), m.domain, path); err == nil {
		t.Fatal("overwrote existing store")
	}
	newManager := New(&fakeZiti{}, m.domain, 4, 1, time.Hour, time.Hour)
	defer newManager.Shutdown(ctx)
	if err := newManager.OpenHTTP(path); err != nil {
		t.Fatal(err)
	}
	newManager.RestoreHTTP(ctx, time.Second)
	if restored := newManager.List(); len(restored) != 1 || restored[0].URL != v.URL || restored[0].ID != v.ID || restored[0].State != Active {
		t.Fatal("migrated link not restored")
	}
	s, _ := m.ResolveHost(strings.TrimPrefix(v.URL, "https://"))
	if _, err := m.Claim(s, m.ClaimNonce(s)); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "http-shares.json")
	if _, err := ImportHTTP(export(), m.domain, path); err == nil {
		t.Fatal("import reset a legacy claim")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partially imported file")
	}
}
