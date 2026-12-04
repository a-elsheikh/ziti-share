package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/shares"
)

const clientCookieName = "__Host-ziti-share-client"

type aliasRequestKey struct{}

//go:embed claim.html
var claimHTML string

var claimPage = template.Must(template.New("claim").Parse(claimHTML))

type Handler struct {
	manager        *shares.Manager
	domain         string
	maxBody        int64
	connections    chan struct{}
	headerTimeout  time.Duration
	sshDialTimeout time.Duration
	log            *slog.Logger
}

func New(manager *shares.Manager, domain string, maxBody int64, maxConnections int, headerTimeout, sshDialTimeout time.Duration, log *slog.Logger) *Handler {
	return &Handler{manager: manager, domain: domain, maxBody: maxBody, connections: make(chan struct{}, maxConnections), headerTimeout: headerTimeout, sshDialTimeout: sshDialTimeout, log: log}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case h.connections <- struct{}{}:
		defer func() { <-h.connections }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	share, err := h.manager.ResolveHost(r.Host)
	if err != nil {
		notFound(w)
		return
	}
	if share.SSHName != "" {
		if r.Method == http.MethodGet && r.URL.Path == "/ssh" && r.URL.RawQuery == "" {
			h.ssh(w, r, share)
		} else {
			notFound(w)
		}
		return
	}
	clientCookie, _ := r.Cookie(clientCookieName)
	clientToken := ""
	if clientCookie != nil {
		clientToken = clientCookie.Value
	}
	switch h.manager.ClientAccess(share, clientToken) {
	case shares.ClientUnclaimed:
		h.handleClaim(w, r, share)
		return
	case shares.ClientDenied:
		notFound(w)
		return
	}
	removeCookies(r, clientCookieName)
	if err := share.Acquire(r.Context()); err != nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer share.Release()
	if h.manager.ClientAccess(share, clientToken) != shares.ClientAllowed {
		notFound(w)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBody)
	}
	p, err := h.proxyFor(share)
	if err != nil {
		h.log.Error("proxy initialization failed", "share_id", share.ID, "error", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	p.ServeHTTP(w, r)
}

func (h *Handler) handleClaim(w http.ResponseWriter, r *http.Request, share *shares.RuntimeShare) {
	claimHeaders(w)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		nonce := h.manager.ClaimNonce(share)
		if nonce == "" {
			notFound(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			_ = claimPage.Execute(w, nonce)
		}
		return
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		notFound(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil || r.FormValue("ziti_share_claim") != "1" {
		notFound(w)
		return
	}
	clientToken, err := h.manager.Claim(share, r.FormValue("claim_nonce"))
	if err != nil {
		notFound(w)
		return
	}
	maxAge := 0 // No-expiry exclusive shares use a host-only session cookie.
	if !share.ExpiresAt.IsZero() {
		remaining := time.Until(share.ExpiresAt)
		maxAge = int((remaining + time.Second - 1) / time.Second)
		if maxAge < 1 {
			maxAge = 1
		}
	}
	http.SetCookie(w, &http.Cookie{Name: clientCookieName, Value: clientToken, Path: "/", Expires: share.ExpiresAt, MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w.Header().Set("Location", r.URL.RequestURI())
	w.WriteHeader(http.StatusSeeOther)
}

func claimHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func removeCookies(r *http.Request, names ...string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		reserved := false
		for _, name := range names {
			if cookie.Name == name {
				reserved = true
				break
			}
		}
		if !reserved {
			r.AddCookie(cookie)
		}
	}
}

func (h *Handler) proxyFor(share *shares.RuntimeShare) (http.Handler, error) {
	share.ProxyMu.Lock()
	defer share.ProxyMu.Unlock()
	if share.Proxy != nil {
		return share.Proxy, nil
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if share.UpstreamScheme == "https" {
		host, _, err := net.SplitHostPort(share.UpstreamHost)
		if err != nil {
			host = share.UpstreamHost
		}
		tlsConfig.ServerName = host
		if share.CAFile != "" {
			pem, err := os.ReadFile(share.CAFile)
			if err != nil {
				return nil, err
			}
			pool, err := x509.SystemCertPool()
			if err != nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("upstream CA file contains no certificates")
			}
			tlsConfig.RootCAs = pool
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return share.Dial(ctx) },
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: h.headerTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
	}
	authority := upstreamAuthority(share.UpstreamHost, share.UpstreamPort, share.UpstreamScheme)
	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: share.UpstreamScheme, Host: authority})
			pr.Out.Host = authority
			upstreamOrigin := share.UpstreamScheme + "://" + authority
			incomingHost := pr.In.Host
			if host, _, err := net.SplitHostPort(incomingHost); err == nil {
				incomingHost = host
			}
			// ResolveHost has already validated and authorized this hostname.
			// Preserve aliases per request, not on the cached per-share proxy.
			// Only generated capabilities must be hidden from the application.
			isAlias := !strings.EqualFold(strings.TrimSuffix(incomingHost, "."), strings.TrimPrefix(share.URL, "https://"))
			// Carry the original host classification to ModifyResponse per request.
			pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), aliasRequestKey{}, isAlias))
			if isAlias {
				pr.Out.Host = pr.In.Host
				upstreamOrigin = ""
			}
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Real-IP")
			pr.Out.Header.Del("X-Ziti-Share-Client-IP")
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("Referer")
			rewriteOrigin(pr.Out.Header, pr.In.Host, upstreamOrigin)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			h.log.Warn("upstream proxy error", "share_id", share.ID, "error", err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			isAlias, _ := resp.Request.Context().Value(aliasRequestKey{}).(bool)
			// Public aliases retain application policies; secret capabilities do not.
			if !isAlias || len(resp.Header.Values("Referrer-Policy")) == 0 {
				resp.Header.Set("Referrer-Policy", "no-referrer")
			}
			cookies := resp.Cookies()
			resp.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				if cookie.Name == clientCookieName {
					continue
				}
				cookie.Domain = ""
				resp.Header.Add("Set-Cookie", cookie.String())
			}
			for _, value := range resp.Header.Values("Clear-Site-Data") {
				lower := strings.ToLower(value)
				if strings.Contains(lower, `"cookies"`) || strings.Contains(value, `"*"`) {
					resp.Header.Del("Clear-Site-Data")
					break
				}
			}
			return nil
		},
	}
	share.Transport = transport
	share.Proxy = rp
	return rp, nil
}

func rewriteOrigin(header http.Header, incomingHost, upstreamOrigin string) {
	origin := header.Get("Origin")
	if origin == "" {
		return
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		header.Del("Origin")
		return
	}
	if upstreamOrigin != "" && strings.EqualFold(u.Host, incomingHost) {
		header.Set("Origin", upstreamOrigin)
	}
}

func upstreamAuthority(host string, port int, scheme string) string {
	defaultPort := (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
	if defaultPort {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "not found", http.StatusNotFound)
}
