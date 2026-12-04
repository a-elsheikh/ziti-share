package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/gorilla/websocket"
)

var sshUpgrade = websocket.Upgrader{HandshakeTimeout: 10 * time.Second}

func (h *Handler) ssh(w http.ResponseWriter, r *http.Request, s *shares.RuntimeShare) {
	if !websocket.IsWebSocketUpgrade(r) {
		w.Header().Set("Upgrade", "websocket")
		http.Error(w, "WebSocket connection required", http.StatusUpgradeRequired)
		return
	}
	if err := s.Acquire(r.Context()); err != nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.Release()
	ws, err := sshUpgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ctx, cancel := context.WithTimeout(s.Lifetime, h.sshDialTimeout)
	up, err := s.Dial(ctx)
	cancel()
	if err != nil {
		ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "target unavailable"), time.Now().Add(time.Second))
		return
	}
	relay(s.Lifetime, ws, up)
}

// Only the configured Ziti stream is reachable; there is no destination
// header or client-selected port. WebSocket message boundaries are discarded.
func relay(ctx context.Context, ws *websocket.Conn, up net.Conn) {
	ws.SetReadLimit(1 << 20)
	closeBoth := sync.OnceFunc(func() { ws.Close(); up.Close() })
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer closeBoth()
		for {
			kind, r, err := ws.NextReader()
			if err != nil || kind != websocket.BinaryMessage {
				return
			}
			if _, err := io.Copy(up, r); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := up.Read(buf)
		if n > 0 && ws.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
			break
		}
		if err != nil {
			break
		}
	}
	closeBoth()
	<-done
}
