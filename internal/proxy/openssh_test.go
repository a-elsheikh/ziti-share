package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/shares"
	"golang.org/x/crypto/ssh"
)

// Uses real OpenSSH and websocat when installed. The only network fixtures are
// loopback: a TLS ingress forwarding Host, a Ziti dial stub, and an SSH server.
func TestOpenSSHOverHTTPS(t *testing.T) {
	for _, bin := range []string{"ssh", "websocat"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func() (ed25519.PrivateKey, ssh.Signer) {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return priv, s
	}
	_, hostKey := key()
	priv, userKey := key()
	pk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	identity := write("identity", pem.EncodeToMemory(pk))
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	conf := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() == "agent" && bytes.Equal(key.Marshal(), userKey.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, fmt.Errorf("unrecognized SSH client")
	}}
	conf.AddHostKey(hostKey)
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go fixtureSSH(conn, conf)
		}
	}()
	state := filepath.Join(dir, "aliases.json")
	h, c := aliasGateway(t, target.Addr().String(), state)
	const host = "ssh.example.net"
	if err := c.Change(context.Background(), "create", shares.Alias{Name: "build", PublicHost: host, ServiceID: "service-id", Port: 80}); err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Handler]
	current.Store(h)
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = host
		current.Load().ServeHTTP(w, r)
	}))
	defer front.Close()
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}))
	known := write("known_hosts", append([]byte(host+" "), ssh.MarshalAuthorizedKey(hostKey.PublicKey())...))
	config := write("config", []byte(fmt.Sprintf(`Host build
    HostName %s
    User agent
    StrictHostKeyChecking yes
    BatchMode yes
    IdentitiesOnly yes
    IdentityFile %s
    UserKnownHostsFile %s
    ProxyCommand websocat --binary --no-line %s/ssh
`, host, identity, known, "wss"+strings.TrimPrefix(front.URL, "https"))))
	run := func() (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ssh", "-F", config, "build", "whoami")
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+ca)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	check := func() {
		t.Helper()
		if out, err := run(); err != nil || strings.TrimSpace(out) != "agent" {
			t.Fatalf("ssh command: %s (%v)", out, err)
		}
	}
	check()
	if err := h.manager.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	restored, c := aliasGateway(t, target.Addr().String(), state)
	current.Store(restored)
	c.Restore(context.Background(), time.Second)
	check()
	write("known_hosts", append([]byte(host+" "), ssh.MarshalAuthorizedKey(userKey.PublicKey())...))
	if out, err := run(); err == nil || !strings.Contains(out, "Host key verification failed") {
		t.Fatalf("unexpected pin mismatch result: %s (%v)", out, err)
	}
}

func fixtureSSH(raw net.Conn, conf *ssh.ServerConfig) {
	defer raw.Close()
	conn, channels, requests, err := ssh.NewServerConn(raw, conf)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for ch := range channels {
		if ch.ChannelType() != "session" {
			ch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		session, reqs, err := ch.Accept()
		if err != nil {
			return
		}
		for req := range reqs {
			var payload struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &payload) != nil || payload.Command != "whoami" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			io.WriteString(session, conn.User()+"\n")
			session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			session.Close()
			break
		}
	}
}
