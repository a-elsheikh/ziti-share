package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	loginBodyTimeout = 10 * time.Second
	loginWindow      = time.Minute
	loginAttempts    = 5
	parallelLogins   = 2
)

type attemptWindow struct {
	start time.Time
	count int
}

type LoginFunc func(context.Context, string, string) (*Handler, error)

type Bootstrap struct {
	csrf     string
	login    LoginFunc
	current  func() *Handler
	template *template.Template
	log      *slog.Logger
	mu       sync.Mutex
	attempts map[string]attemptWindow
	slots    chan struct{}
	proxies  TrustedProxies
	now      func() time.Time
}

// TrustedProxies may name the real client of a login attempt in Header.
type TrustedProxies struct {
	Header   string
	Networks []netip.Prefix
}

func NewBootstrap(login LoginFunc, current func() *Handler, proxies TrustedProxies, log *slog.Logger) (*Bootstrap, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	t, err := template.New("login").Parse(loginHTML)
	if err != nil {
		return nil, err
	}
	return &Bootstrap{csrf: base64.RawURLEncoding.EncodeToString(raw), login: login, current: current, template: t, log: log, attempts: map[string]attemptWindow{}, slots: make(chan struct{}, parallelLogins), proxies: proxies, now: time.Now}, nil
}

func (b *Bootstrap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/login" {
		securityHeaders(w)
		if r.Method == http.MethodGet {
			b.page(w, "")
			return
		}
		if r.Method == http.MethodPost {
			b.submit(w, r)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if handler := b.current(); handler != nil {
		handler.ServeHTTP(w, r)
		return
	}
	if r.URL.Path == "/" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.NotFound(w, r)
}

func (b *Bootstrap) submit(w http.ResponseWriter, r *http.Request) {
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		http.Error(w, "login service busy", http.StatusTooManyRequests)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(loginBodyTimeout))
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Form.Get("csrf")), []byte(b.csrf)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.Form.Get("username"))
	if !b.allow("source:"+b.proxies.client(r)) || !b.allow("user:"+strings.ToLower(username)) {
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	handler, err := b.login(ctx, username, r.Form.Get("password"))
	if err != nil {
		b.log.Warn("login failed", "error", err)
		select {
		case <-time.After(500 * time.Millisecond):
		case <-r.Context().Done():
		}
		b.page(w, "Login failed. Check your credentials and gateway permissions.")
		return
	}
	if err := handler.EstablishSession(w); err != nil {
		http.Error(w, "session initialization failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (b *Bootstrap) allow(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if len(b.attempts) >= 1024 {
		for candidate, window := range b.attempts {
			if now.Sub(window.start) >= loginWindow {
				delete(b.attempts, candidate)
			}
		}
	}
	if _, exists := b.attempts[key]; !exists && len(b.attempts) >= 4096 {
		return false
	}
	window := b.attempts[key]
	if window.start.IsZero() || now.Sub(window.start) >= loginWindow {
		b.attempts[key] = attemptWindow{start: now, count: 1}
		return true
	}
	if window.count >= loginAttempts {
		return false
	}
	window.count++
	b.attempts[key] = window
	return true
}

// client identifies who is signing in, for rate limiting. Proxies append to
// list headers such as X-Forwarded-For, so only the last entry is trustworthy.
func (t TrustedProxies) client(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil || !slices.ContainsFunc(t.Networks, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }) {
		return remote
	}
	entries := strings.Split(strings.Join(r.Header.Values(t.Header), ","), ",")
	forwarded, err := netip.ParseAddr(strings.TrimSpace(entries[len(entries)-1]))
	if err != nil {
		return remote
	}
	return forwarded.Unmap().String()
}

func (b *Bootstrap) page(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := b.template.Execute(w, struct{ CSRF, Error string }{b.csrf, message}); err != nil {
		b.log.Error("render login page", "error", err)
	}
}

//go:embed login.html
var loginHTML string
