package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/auth"
	"github.com/a-elsheikh/ziti-share/internal/settings"
	"github.com/a-elsheikh/ziti-share/internal/shares"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

// Options are the gateway parts the portal works with.
type Options struct {
	Manager          *shares.Manager
	Aliases          *shares.AliasCatalog
	Ziti             ziti.Manager
	Sessions         *auth.Store
	Settings         *settings.Store
	Controller       ziti.ControllerInfo
	Facts            [][2]string // Read-only configuration shown under Settings.
	ProvisionTimeout time.Duration
	Log              *slog.Logger
}

type Handler struct {
	Options
	csrf     string
	template *template.Template
}

type usage struct{ HTTP, SSH int }

type pageData struct {
	Page, Title, Hint             string
	Error, Notice, CSRF           string
	Domain, Roles, Selected       string
	Controller                    ziti.ControllerInfo
	Services                      []ziti.Service
	NoServices                    bool
	Usage                         map[string]usage // By service ID.
	Shares                        []shares.View
	Aliases                       []shares.AliasView
	SharesFailing, AliasesFailing int
	Created                       *shares.Created
	DefaultTTL, MaxTTL            string
	MaxTTLSeconds                 int64
	Settings                      []settings.FieldView
	Facts                         [][2]string
}

// Portal pages by path: name, title and introduction.
var pages = map[string][3]string{
	"/":         {"shares", "HTTP shares", "public links to web services · links without expiry survive a restart"},
	"/ssh":      {"ssh", "SSH aliases", "stable SSH endpoints over WebSocket · restored after sign-in"},
	"/services": {"services", "Services", "OpenZiti services this gateway may share"},
	"/settings": {"settings", "Settings", "saved changes apply immediately"},
}

//go:embed portal
var portal embed.FS

func New(o Options) (*Handler, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	t, err := template.ParseFS(portal, "portal/*.html")
	if err != nil {
		return nil, err
	}
	return &Handler{Options: o, csrf: base64.RawURLEncoding.EncodeToString(raw), template: t}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	if !h.authenticate(w, r) {
		return
	}
	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/admin.js" || r.URL.Path == "/admin.css"):
		http.ServeFileFS(w, r, portal, "portal"+r.URL.Path)
	case r.Method == http.MethodGet && pages[r.URL.Path][0] != "":
		h.page(w, r, r.URL.Path, "")
	case r.Method == http.MethodPost && r.URL.Path == "/settings":
		h.settingsForm(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/shares":
		h.createForm(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/aliases":
		h.aliasForm(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/shares/") && strings.HasSuffix(r.URL.Path, "/revoke"):
		h.manageShare(w, r, "revoke")
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/shares/") && strings.HasSuffix(r.URL.Path, "/retry"):
		h.manageShare(w, r, "retry")
	case r.Method == http.MethodPost && r.URL.Path == "/logout":
		h.logout(w, r)
	case r.URL.Path == "/api/services" && r.Method == http.MethodGet:
		h.servicesAPI(w, r)
	case r.URL.Path == "/api/shares" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, h.Manager.List())
	case r.URL.Path == "/api/shares" && r.Method == http.MethodPost:
		h.createAPI(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/shares/") && r.Method == http.MethodDelete:
		h.revokeAPI(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(auth.AdminCookieName)
	if err != nil || !h.Sessions.Valid(cookie.Value) {
		apiRequest := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
		if !apiRequest && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return false
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return false
	}
	return true
}

func (h *Handler) EstablishSession(w http.ResponseWriter) error {
	token, err := h.Sessions.Create()
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: auth.AdminCookieName, Value: token, Path: "/", MaxAge: int(h.Settings.Get().SessionLifetime.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return nil
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if !h.validateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if cookie, err := r.Cookie(auth.AdminCookieName); err == nil {
		h.Sessions.Revoke(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: auth.AdminCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) validateCSRF(r *http.Request) bool {
	provided := r.Header.Get("X-CSRF-Token")
	if provided == "" {
		provided = r.FormValue("csrf")
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.csrf)) == 1
}

func (h *Handler) page(w http.ResponseWriter, r *http.Request, path, message string) {
	meta, values := pages[path], h.Settings.Get()
	data := pageData{
		Page: meta[0], Title: meta[1], Hint: meta[2], Error: message, CSRF: h.csrf,
		Domain: h.Aliases.Domain(), Roles: strings.Join(values.ServiceRoles, ", "), Selected: r.URL.Query().Get("service"),
		Controller: h.Controller, Shares: h.Manager.List(), Aliases: h.Aliases.List(),
		DefaultTTL: settings.Short(min(values.DefaultTTL, values.MaxTTL)), MaxTTL: settings.Short(values.MaxTTL), MaxTTLSeconds: int64(values.MaxTTL.Seconds()),
	}
	used := map[string]usage{}
	for _, s := range data.Shares {
		u := used[s.ServiceID]
		u.HTTP++
		used[s.ServiceID] = u
		if failing(s) {
			data.SharesFailing++
		}
	}
	for _, a := range data.Aliases {
		u := used[a.ServiceID]
		u.SSH++
		used[a.ServiceID] = u
		if a.Status == "Needs attention" {
			data.AliasesFailing++
		}
	}
	data.Usage = used
	if path == "/settings" {
		data.Settings, data.Facts = h.Settings.Fields(), h.Facts
		if r.URL.Query().Has("saved") && message == "" {
			data.Notice = "settings saved"
		}
	} else {
		services, err := h.Ziti.ListShareableServices(r.Context())
		if err != nil && message == "" {
			data.Error = "Unable to list services: " + err.Error()
		}
		data.Services, data.NoServices = services, err == nil && len(services) == 0
	}
	if path == "/" {
		data.Created = h.consumeCreated(w, r)
		// Problems first, otherwise newest first.
		slices.SortStableFunc(data.Shares, func(a, b shares.View) int {
			if failing(a) != failing(b) {
				if failing(a) {
					return -1
				}
				return 1
			}
			return b.CreatedAt.Compare(a.CreatedAt)
		})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.template.ExecuteTemplate(w, "layout.html", data); err != nil {
		h.Log.Error("render portal page", "page", data.Page, "error", err)
	}
}

func failing(s shares.View) bool { return s.State == shares.RestoreFailed }

func (h *Handler) settingsForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !h.validateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	err := h.Settings.Update(func(key string) (string, bool) { return r.PostForm.Get(key), r.PostForm.Has(key) })
	if err != nil {
		h.page(w, r, "/settings", err.Error())
		return
	}
	http.Redirect(w, r, "/settings?saved", http.StatusSeeOther)
}

func (h *Handler) aliasForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !h.validateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.ProvisionTimeout)
	defer cancel()
	port, _ := strconv.Atoi(r.PostForm.Get("port"))
	err := h.Aliases.Change(ctx, r.PostForm.Get("action"), shares.Alias{Name: r.PostForm.Get("name"), PublicHost: r.PostForm.Get("publicHost"), ServiceID: r.PostForm.Get("serviceId"), Port: port})
	if err != nil {
		h.page(w, r, "/ssh", err.Error())
		return
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

func (h *Handler) createForm(w http.ResponseWriter, r *http.Request) {
	if !h.validateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	noExpiry := r.FormValue("noExpiry") == "true"
	var ttl time.Duration
	if !noExpiry {
		var err error
		ttl, err = time.ParseDuration(r.FormValue("ttl"))
		if err != nil {
			h.page(w, r, "/", "Invalid TTL")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.ProvisionTimeout)
	defer cancel()
	// Blank upstream fields use the service's own target.
	port := 0
	if raw := strings.TrimSpace(r.FormValue("upstreamPort")); raw != "" {
		var err error
		if port, err = strconv.Atoi(raw); err != nil || port < 1 {
			h.page(w, r, "/", "Invalid upstream port")
			return
		}
	}
	created, err := h.Manager.Create(ctx, shares.CreateRequest{ServiceID: r.FormValue("serviceId"), TTL: ttl, NoExpiry: noExpiry, Aliases: strings.Fields(r.FormValue("aliases")), Description: r.FormValue("description"), UpstreamScheme: r.FormValue("upstreamScheme"), UpstreamHost: r.FormValue("upstreamHost"), UpstreamPort: port, Exclusive: r.FormValue("exclusive") == "true"})
	if err != nil {
		h.page(w, r, "/", err.Error())
		return
	}
	if err := h.setCreated(w, created); err != nil {
		h.Log.Warn("new share is listed without a confirmation", "error", err)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

const createdCookieName = "__Host-ziti-share-created"

func (h *Handler) setCreated(w http.ResponseWriter, created shares.Created) error {
	encoded, err := json.Marshal(created)
	if err != nil {
		return err
	}
	value := base64.RawURLEncoding.EncodeToString(encoded)
	if len(value) > 3800 {
		// Long alias lists remain visible in the active-share table. Omit them
		// from the flash rather than losing POST/Redirect/GET to cookie limits.
		created.Aliases = nil
		encoded, err = json.Marshal(created)
		if err != nil {
			return err
		}
		value = base64.RawURLEncoding.EncodeToString(encoded)
		if len(value) > 3800 {
			return errors.New("created share exceeds flash cookie size")
		}
	}
	http.SetCookie(w, &http.Cookie{Name: createdCookieName, Value: value, Path: "/", MaxAge: 60, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

func (h *Handler) consumeCreated(w http.ResponseWriter, r *http.Request) *shares.Created {
	cookie, err := r.Cookie(createdCookieName)
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: createdCookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	decoded, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return nil
	}
	var created shares.Created
	if json.Unmarshal(decoded, &created) != nil || created.URL == "" {
		return nil
	}
	return &created
}

func (h *Handler) manageShare(w http.ResponseWriter, r *http.Request, action string) {
	if !h.validateCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/shares/"), "/"+action)
	ctx, cancel := context.WithTimeout(r.Context(), h.ProvisionTimeout)
	defer cancel()
	var err error
	if action == "retry" {
		err = h.Manager.RetryHTTP(ctx, id)
	} else {
		err = h.Manager.Revoke(ctx, id)
	}
	if err != nil && !errors.Is(err, shares.ErrNotFound) {
		h.page(w, r, "/", err.Error())
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) servicesAPI(w http.ResponseWriter, r *http.Request) {
	services, err := h.Ziti.ListShareableServices(r.Context())
	if err != nil {
		apiError(w, err, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, services)
}

func (h *Handler) createAPI(w http.ResponseWriter, r *http.Request) {
	if !h.validateCSRF(r) {
		apiError(w, errors.New("invalid CSRF token"), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var input struct {
		ServiceID      string   `json:"serviceId"`
		TTLSeconds     int64    `json:"ttlSeconds"`
		Description    string   `json:"description"`
		UpstreamScheme string   `json:"upstreamScheme"`
		UpstreamHost   string   `json:"upstreamHost"`
		UpstreamPort   int      `json:"upstreamPort"`
		Exclusive      bool     `json:"exclusive"`
		NoExpiry       bool     `json:"noExpiry"`
		Aliases        []string `json:"aliases"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		apiError(w, err, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.ProvisionTimeout)
	defer cancel()
	if input.TTLSeconds < 0 || input.TTLSeconds > int64(h.Settings.Get().MaxTTL/time.Second) {
		apiError(w, errors.New("ttlSeconds is outside the allowed range"), http.StatusBadRequest)
		return
	}
	created, err := h.Manager.Create(ctx, shares.CreateRequest{ServiceID: input.ServiceID, TTL: time.Duration(input.TTLSeconds) * time.Second, NoExpiry: input.NoExpiry, Aliases: input.Aliases, Description: input.Description, UpstreamScheme: input.UpstreamScheme, UpstreamHost: input.UpstreamHost, UpstreamPort: input.UpstreamPort, Exclusive: input.Exclusive})
	if err != nil {
		apiError(w, err, http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) revokeAPI(w http.ResponseWriter, r *http.Request) {
	if !h.validateCSRF(r) {
		apiError(w, errors.New("invalid CSRF token"), http.StatusForbidden)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/shares/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.ProvisionTimeout)
	defer cancel()
	if err := h.Manager.Revoke(ctx, id); err != nil {
		if errors.Is(err, shares.ErrNotFound) {
			apiError(w, err, http.StatusNotFound)
		} else {
			apiError(w, err, http.StatusBadGateway)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func securityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func apiError(w http.ResponseWriter, err error, status int) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
