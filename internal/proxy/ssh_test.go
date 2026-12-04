package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/gorilla/websocket"
)

func aliasGateway(t *testing.T, addr, file string) (*Handler, *shares.AliasCatalog) {
	t.Helper()
	m := shares.New(fakeManager{addr}, "share.example.com", 4, 2, time.Hour, time.Hour)
	t.Cleanup(func() { m.Shutdown(context.Background()) })
	c, err := shares.OpenAliases(file, m)
	if err != nil {
		t.Fatal(err)
	}
	return New(m, "share.example.com", 1024, 8, time.Nanosecond, time.Second, slog.Default()), c
}

func TestBinaryTunnelAndLiveDisable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	h, c := aliasGateway(t, l.Addr().String(), filepath.Join(t.TempDir(), "aliases.json"))
	a := shares.Alias{Name: "build", ServiceID: "service-id", Port: 80}
	if err = c.Change(context.Background(), "create", a); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	dial := func(path, host string) (*websocket.Conn, *http.Response, error) {
		return websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+path, http.Header{"Host": {host}})
	}
	const host = "build.share.example.com"
	for _, r := range [][2]string{{"/", host}, {"/ssh?port=2222", host}, {"/ssh", "build.other.example"}} {
		_, resp, err := dial(r[0], r[1])
		if err == nil || resp == nil || resp.StatusCode != 404 {
			t.Fatalf("unexpected route %v: %v", r, resp)
		}
		resp.Body.Close()
	}
	ws, _, err := dial("/ssh", host)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte{0, 255, 13, 10, 42}, 30000)
	if err := ws.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for len(got) < len(payload) {
		kind, p, err := ws.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage {
			t.Fatalf("read: %v", err)
		}
		got = append(got, p...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("SSH bytes changed")
	}
	if err = c.Change(context.Background(), "disable", a); err != nil {
		t.Fatal(err)
	}
	if _, _, err = ws.ReadMessage(); err == nil {
		t.Fatal("active session survived disable")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("disable did not disconnect client")
	}
	_, resp, err := dial("/ssh", host)
	if err == nil || resp == nil || resp.StatusCode != 404 {
		t.Fatal("disabled alias accepted connection")
	}
	resp.Body.Close()
}
