package shares

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestoreAliasesAfterUnlock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "aliases.json")
	open := func() (*Manager, *AliasCatalog) {
		t.Helper()
		m := New(&fakeZiti{}, "share.example.com", 8, 2, time.Hour, time.Hour)
		c, err := OpenAliases(path, m)
		if err != nil {
			t.Fatal(err)
		}
		return m, c
	}
	change := func(c *AliasCatalog, action, name string, port int) {
		t.Helper()
		if err := c.Change(ctx, action, Alias{Name: name, ServiceID: "svc-1", Port: port}); err != nil {
			t.Fatal(err)
		}
	}
	m, c := open()
	for _, name := range []string{"ready", "disabled", "deleted", "bad-port"} {
		change(c, "create", name, 80)
	}
	change(c, "disable", "disabled", 0)
	change(c, "delete", "deleted", 0)
	change(c, "edit", "bad-port", 22)
	if m.ResolveAlias("bad-port") != nil {
		t.Fatal("fixed service silently ignored requested port")
	}
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	m, c = open()
	defer m.Shutdown(ctx)
	if m.ResolveAlias("ready") != nil {
		t.Fatal("alias reachable before restore")
	}
	c.Restore(ctx, time.Second)
	if m.ResolveAlias("ready") == nil || len(m.List()) != 0 {
		t.Fatal("ready alias missing or leaked into temporary shares")
	}
	rows := c.List()
	if len(rows) != 3 || rows[0].Name != "bad-port" || rows[0].Status != "Needs attention" || rows[0].Detail == "" || rows[1].Status != "Disabled" || rows[2].Status != "Ready" {
		t.Fatalf("restored rows: %+v", rows)
	}
	change(c, "edit", "bad-port", 80)
	if m.ResolveAlias("bad-port") == nil {
		t.Fatal("corrected target not restored")
	}
	if err := c.Change(ctx, "create", Alias{Name: "ready", Port: 22, ServiceID: "other"}); err == nil {
		t.Fatal("duplicate alias replaced")
	}
	m.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	m.sweep()
	if m.ResolveAlias("ready") == nil {
		t.Fatal("permanent alias expired")
	}
}

func TestSSHCustomHostnameLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "aliases.json")
	open := func() (*Manager, *AliasCatalog) {
		t.Helper()
		m := New(&fakeZiti{}, "share.example.com", 8, 1, time.Hour, time.Hour)
		c, err := OpenAliases(path, m)
		if err != nil {
			t.Fatal(err)
		}
		return m, c
	}
	m, c := open()
	a := Alias{Name: "build", PublicHost: " SSH.Example.NET. ", ServiceID: "svc-1", Port: 80}
	if err := c.Change(ctx, "create", a); err != nil {
		t.Fatal(err)
	}
	check := func(host string, ready bool) {
		t.Helper()
		s, err := m.ResolveHost(host)
		if ready {
			if err != nil || s.SSHName != "build" || s.SSHHost != c.List()[0].Host || s.URL != "wss://"+s.SSHHost+"/ssh" {
				t.Fatal("incorrect SSH route", host, err)
			}
		} else if err != ErrNotFound {
			t.Fatal("unexpected route", host, err)
		}
	}
	check("SSH.example.net.:443", true)
	check("build.share.example.com", false)
	if err := c.Change(ctx, "disable", a); err != nil {
		t.Fatal(err)
	}
	check("ssh.example.net", false)
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	m, c = open()
	defer m.Shutdown(ctx)
	c.Restore(ctx, time.Second)
	if got := c.List()[0]; got.Status != "Disabled" || got.PublicHost != "ssh.example.net" {
		t.Fatal(got)
	}
	for _, pattern := range []string{"ssh.example.net", "*.example.net", "ssh.example.*"} {
		if _, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", TTL: time.Minute, Aliases: []string{pattern}}); err == nil {
			t.Fatal("disabled SSH hostname not reserved against", pattern)
		}
	}
	b := a
	b.Name = "other"
	if err := c.Change(ctx, "create", b); err == nil {
		t.Fatal("duplicate SSH endpoint accepted")
	}
	if err := c.Change(ctx, "enable", a); err != nil {
		t.Fatal(err)
	}
	check("ssh.example.net", true)
	a.PublicHost = "new.example.org"
	if err := c.Change(ctx, "edit", a); err != nil {
		t.Fatal(err)
	}
	check("new.example.org", true)
	check("ssh.example.net", false)
	if _, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", TTL: time.Minute, Aliases: []string{"*.example.net"}}); err != nil {
		t.Fatal("old hostname not released", err)
	}
	a.PublicHost = "ssh.example.net"
	if err := c.Change(ctx, "edit", a); err == nil {
		t.Fatal("SSH claimed an existing HTTP wildcard")
	}
	check("new.example.org", true)
	a.PublicHost = ""
	if err := c.Change(ctx, "edit", a); err != nil {
		t.Fatal(err)
	}
	check("build.share.example.com", true)
	check("new.example.org", false)
}

func TestInvalidSSHPublicHostname(t *testing.T) {
	for _, host := range []string{"*.example.net", "https://ssh.example.net", "ssh.example.net:443", "ssh.example.net/ssh", "127.0.0.1", "localhost", "Share.example.COM.", strings.Repeat("a", 52) + ".share.example.com", ".", "ssh..example.net"} {
		a := Alias{Name: "build", PublicHost: host, ServiceID: "svc", Port: 22}
		if err := a.normalize("share.example.com"); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestAliasWriteFailurePreservesLiveRoute(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "aliases.json")
	m := New(&fakeZiti{}, "share.example.com", 2, 2, time.Hour, time.Hour)
	defer m.Shutdown(ctx)
	c, err := OpenAliases(path, m)
	if err != nil {
		t.Fatal(err)
	}
	a := Alias{Name: "build", ServiceID: "svc-1", Port: 80}
	if err := c.Change(ctx, "create", a); err != nil {
		t.Fatal(err)
	}
	// Force rename to fail, including when tests run as root.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.Change(ctx, "disable", a); err == nil || m.ResolveAlias("build") == nil || !c.List()[0].Enabled {
		t.Fatal("disk failure changed routing")
	}
}

func TestSavedSSHAndHTTPWildcardCoexist(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeZiti{}, "share.example.com", 4, 2, time.Hour, time.Hour)
	defer m.Shutdown(ctx)
	c, err := OpenAliases(filepath.Join(t.TempDir(), "aliases.json"), m)
	if err != nil {
		t.Fatal(err)
	}
	httpShare, err := m.Create(ctx, CreateRequest{ServiceID: "svc-1", NoExpiry: true, Aliases: []string{"build.share.*"}})
	if err != nil {
		t.Fatal(err)
	}
	a := Alias{Name: "build", ServiceID: "svc-1", Port: 80}
	if err := c.Change(ctx, "create", a); err != nil {
		t.Fatal(err)
	}
	ssh, err := m.ResolveHost("BUILD.share.example.com:443")
	if err != nil || ssh.SSHName != "build" || ssh.ID == httpShare.ID {
		t.Fatal("SSH alias routed as HTTP")
	}
	if err := m.Revoke(ctx, ssh.ID); err != ErrNotFound {
		t.Fatal("HTTP revocation crossed into SSH namespace")
	}
	if err := c.Change(ctx, "disable", a); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveHost("build.share.example.com"); err != ErrNotFound {
		t.Fatal("disabled SSH alias fell through to HTTP wildcard")
	}
	http, err := m.ResolveHost("build.share.internal.net")
	if err != nil || http.ID != httpShare.ID || !http.ExpiresAt.IsZero() {
		t.Fatal("HTTP wildcard or no-expiry behavior changed")
	}
}
