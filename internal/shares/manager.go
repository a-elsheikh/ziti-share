package shares

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/tokens"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

type State string

const (
	Creating      State = "creating"
	Active        State = "active"
	Expiring      State = "expiring"
	RestoreFailed State = "restore_failed"
)

var (
	ErrNotFound    = errors.New("share not found")
	ErrExpired     = errors.New("share expired")
	ErrUnavailable = errors.New("share manager unavailable")
	ErrCapacity    = errors.New("share connection capacity reached")
)

type RuntimeShare struct {
	SSHName                                           string
	SSHHost                                           string
	Lifetime                                          context.Context
	cancel                                            context.CancelFunc
	ID                                                string
	URL                                               string
	TokenHash                                         tokens.Hash
	ServiceID, ServiceName                            string
	IdentityID, ServicePolicyID                       string
	CreatedAt, ExpiresAt                              time.Time
	Description, UpstreamScheme, UpstreamHost, CAFile string
	UpstreamPort                                      int
	Destination                                       ziti.Destination
	Context                                           ziti.Context
	State                                             State
	restoreError                                      string
	Connections                                       chan struct{}
	Proxy                                             http.Handler
	Transport                                         *http.Transport
	ProxyMu                                           sync.Mutex
	closed                                            bool
	cleaning                                          bool
	Exclusive                                         bool
	Aliases                                           []string
	ClaimedAt                                         time.Time
	clientTokenHash                                   tokens.Hash
	claimNonce                                        [32]byte
}

type View struct {
	ID             string     `json:"id"`
	URL            string     `json:"url"`
	ServiceID      string     `json:"serviceId"`
	ServiceName    string     `json:"serviceName"`
	CreatedAt      time.Time  `json:"createdAt"`
	ExpiresAt      *time.Time `json:"expiresAt"`
	NoExpiry       bool       `json:"noExpiry"`
	Aliases        []string   `json:"aliases"`
	Description    string     `json:"description,omitempty"`
	UpstreamScheme string     `json:"upstreamScheme"`
	UpstreamHost   string     `json:"upstreamHost"`
	UpstreamPort   int        `json:"upstreamPort"`
	State          State      `json:"state"`
	RestoreError   string     `json:"restoreError,omitempty"`
	RemainingTTL   string     `json:"remainingTtl"`
	Exclusive      bool       `json:"exclusive"`
	Claimed        bool       `json:"claimed"`
	ClaimedAt      *time.Time `json:"claimedAt,omitempty"`
}

type CreateRequest struct {
	sshHost                                 string // Selected by the SSH catalog, not by public clients.
	ServiceID, UpstreamScheme, UpstreamHost string
	UpstreamPort                            int
	TTL                                     time.Duration
	Description                             string
	Exclusive                               bool
	NoExpiry                                bool
	Aliases                                 []string
}
type Created struct {
	View
}

type Manager struct {
	mu                        sync.RWMutex
	createMu                  sync.Mutex
	byToken                   map[tokens.Hash]*RuntimeShare
	byAlias                   map[string]*RuntimeShare
	sshHosts                  map[string]string // All saved SSH hostnames, including inactive ones.
	byID                      map[string]*RuntimeShare
	httpFile                  string
	ziti                      ziti.Manager
	domain                    string
	adminHost                 string // Reserved when it differs from domain.
	maxShares, maxConnections int
	maxTTL, interval          time.Duration
	stopping                  bool
	stop                      chan struct{}
	done                      chan struct{}
	now                       func() time.Time
}

func New(zm ziti.Manager, domain string, maxShares, maxConnections int, maxTTL, interval time.Duration) *Manager {
	m := &Manager{byToken: map[tokens.Hash]*RuntimeShare{}, byID: map[string]*RuntimeShare{}, ziti: zm, domain: domain, maxShares: maxShares, maxConnections: maxConnections, maxTTL: maxTTL, interval: interval, stop: make(chan struct{}), done: make(chan struct{}), now: time.Now}
	go m.expiryLoop()
	return m
}

// SetLimits applies to new shares; existing ones keep running.
func (m *Manager) SetLimits(maxShares int, maxTTL time.Duration) {
	m.mu.Lock()
	m.maxShares, m.maxTTL = maxShares, maxTTL
	m.mu.Unlock()
}

func (m *Manager) limits() (int, time.Duration) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.maxShares, m.maxTTL
}

// ReserveAdminHost keeps shares off the portal's hostname. Call it before
// loading saved shares.
func (m *Manager) ReserveAdminHost(host string) { m.adminHost = normalizeHost(host) }

func (m *Manager) Create(ctx context.Context, req CreateRequest) (_ Created, err error) {
	return m.create(ctx, req, "", nil)
}

func (m *Manager) create(ctx context.Context, req CreateRequest, alias string, pending *RuntimeShare) (_ Created, err error) {
	if req.NoExpiry && req.TTL != 0 {
		return Created{}, errors.New("noExpiry cannot be combined with a TTL")
	}
	maxShares, maxTTL := m.limits()
	if !req.NoExpiry && (req.TTL < time.Second || req.TTL > maxTTL) {
		return Created{}, fmt.Errorf("TTL must be between 1s and %s", maxTTL)
	}
	if len(req.Description) > 500 {
		return Created{}, errors.New("description exceeds 500 characters")
	}
	m.createMu.Lock()
	defer m.createMu.Unlock()
	aliases, err := m.validateAliases(req.Aliases, pending)
	if err != nil {
		return Created{}, err
	}
	m.mu.RLock()
	unavailable, count := m.stopping, len(m.byID)
	if pending != nil {
		count = 0
		for _, active := range m.byID {
			if active.Context != nil {
				count++
			}
		}
	}
	m.mu.RUnlock()
	if unavailable {
		return Created{}, ErrUnavailable
	}
	if count >= maxShares {
		return Created{}, errors.New("maximum active shares reached")
	}
	services, err := m.ziti.ListShareableServices(ctx)
	if err != nil {
		return Created{}, fmt.Errorf("list shareable services: %w", err)
	}
	idx := slices.IndexFunc(services, func(s ziti.Service) bool { return s.ID == req.ServiceID })
	if idx < 0 {
		return Created{}, errors.New("service is not shareable")
	}
	service := services[idx]
	if alias != "" && !service.Destination.ForwardPort && service.Destination.Port != req.UpstreamPort {
		return Created{}, fmt.Errorf("service has a fixed target port of %d", service.Destination.Port)
	}
	if req.UpstreamScheme != "" {
		service.UpstreamScheme = strings.ToLower(req.UpstreamScheme)
	}
	if req.UpstreamHost != "" {
		service.UpstreamHost = strings.TrimSpace(req.UpstreamHost)
		if service.Destination.ForwardAddress {
			service.Destination.Address = service.UpstreamHost
		}
	}
	if req.UpstreamPort != 0 {
		service.UpstreamPort = req.UpstreamPort
		if service.Destination.ForwardPort {
			service.Destination.Port = req.UpstreamPort
		}
	}
	if alias == "" {
		if service.UpstreamScheme != "http" && service.UpstreamScheme != "https" {
			return Created{}, errors.New("upstream scheme must be http or https")
		}
		if !validUpstreamHost(service.UpstreamHost) {
			return Created{}, errors.New("upstream host is invalid")
		}
	}
	if service.UpstreamPort < 1 || service.UpstreamPort > 65535 {
		return Created{}, errors.New("upstream port must be between 1 and 65535")
	}
	if err := ziti.ValidateDestination(service.Destination); err != nil {
		return Created{}, err
	}
	id, err := newID()
	if err != nil {
		return Created{}, err
	}
	if pending != nil {
		id = pending.ID
	}
	var hash tokens.Hash
	publicURL := "wss://" + req.sshHost + "/ssh"
	if alias == "" {
		var token string
		if pending != nil {
			publicURL, hash = pending.URL, pending.TokenHash
		} else {
			token, hash, err = tokens.Generate()
			if err != nil {
				return Created{}, err
			}
			publicURL = "https://" + token + "." + m.domain
		}
	}
	var claimNonce [32]byte
	if req.Exclusive {
		if _, err := rand.Read(claimNonce[:]); err != nil {
			return Created{}, err
		}
	}
	identity, err := m.ziti.CreateShareIdentity(ctx, id)
	if err != nil {
		return Created{}, fmt.Errorf("create identity: %w", err)
	}
	var policy *ziti.ProvisionedPolicy
	var zctx ziti.Context
	defer func() {
		if err == nil {
			return
		}
		if zctx != nil {
			zctx.Close()
		}
		if policy != nil {
			err = errors.Join(err, m.ziti.DeleteDialPolicy(context.WithoutCancel(ctx), policy.ID))
		}
		err = errors.Join(err, m.ziti.DeleteIdentity(context.WithoutCancel(ctx), identity.ID))
	}()
	policy, err = m.ziti.CreateDialPolicy(ctx, id, identity.ID, service.ID)
	if err != nil {
		return Created{}, fmt.Errorf("create Dial policy: %w", err)
	}
	zctx, err = m.ziti.EnrollIdentity(ctx, identity)
	if err != nil {
		return Created{}, fmt.Errorf("enroll identity: %w", err)
	}
	if err = verifyDial(ctx, zctx, service.Name, service.Destination); err != nil {
		return Created{}, fmt.Errorf("verify service Dial: %w", err)
	}
	now := m.now().UTC()
	share := &RuntimeShare{
		ID: id, SSHName: alias, SSHHost: req.sshHost, Aliases: aliases, URL: publicURL, TokenHash: hash, CreatedAt: now,
		ServiceID: service.ID, ServiceName: service.Name, Destination: service.Destination,
		IdentityID: identity.ID, ServicePolicyID: policy.ID, Context: zctx,
		Description: strings.TrimSpace(req.Description), UpstreamScheme: service.UpstreamScheme,
		UpstreamHost: service.UpstreamHost, UpstreamPort: service.UpstreamPort, CAFile: service.CAFile,
		State: Active, Connections: make(chan struct{}, m.maxConnections), Exclusive: req.Exclusive, claimNonce: claimNonce,
	}
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return Created{}, ErrUnavailable
	}
	if pending != nil {
		// Revocation may have won while controller provisioning was in flight.
		if m.byID[pending.ID] != pending {
			m.mu.Unlock()
			return Created{}, ErrNotFound
		}
		share.ID, share.CreatedAt = pending.ID, pending.CreatedAt
		share.ClaimedAt, share.clientTokenHash = pending.ClaimedAt, pending.clientTokenHash
	}
	if alias == "" {
		if !req.NoExpiry {
			share.ExpiresAt = now.Add(req.TTL)
		} else if pending == nil {
			rec := savedRecord(share)
			if err := m.saveHTTPLocked(share.ID, &rec); err != nil {
				m.mu.Unlock()
				return Created{}, err
			}
		}
		m.byToken[hash] = share
	} else {
		share.Lifetime, share.cancel = context.WithCancel(context.Background())
		if m.byAlias == nil {
			m.byAlias = make(map[string]*RuntimeShare)
		}
		m.byAlias[alias] = share
	}
	m.byID[share.ID] = share
	created := Created{View: view(share)}
	m.mu.Unlock()
	return created, nil
}

type ClientAccess int

const (
	ClientAllowed ClientAccess = iota
	ClientUnclaimed
	ClientDenied
)

func (m *Manager) ClientAccess(share *RuntimeShare, clientToken string) ClientAccess {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.byID[share.ID] != share || share.State != Active || share.expired(m.now()) {
		return ClientDenied
	}
	if !share.Exclusive {
		return ClientAllowed
	}
	if share.ClaimedAt.IsZero() {
		return ClientUnclaimed
	}
	if !tokens.Valid(clientToken) {
		return ClientDenied
	}
	hash := tokens.Sum(clientToken)
	if subtle.ConstantTimeCompare(hash[:], share.clientTokenHash[:]) == 1 {
		return ClientAllowed
	}
	return ClientDenied
}

func (m *Manager) ClaimNonce(share *RuntimeShare) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.byID[share.ID] != share || !share.Exclusive || !share.ClaimedAt.IsZero() {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(share.claimNonce[:])
}

func (m *Manager) Claim(share *RuntimeShare, nonce string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return "", ErrNotFound
	}
	clientToken, clientHash, err := tokens.Generate()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byID[share.ID] != share || share.State != Active || share.expired(m.now()) || !share.Exclusive || !share.ClaimedAt.IsZero() {
		return "", ErrNotFound
	}
	if subtle.ConstantTimeCompare(decoded, share.claimNonce[:]) != 1 {
		return "", ErrNotFound
	}
	claimed := m.now().UTC()
	if share.ExpiresAt.IsZero() {
		rec := savedRecord(share)
		rec.Claimed, rec.ClaimedAt, rec.OwnerHash = true, &claimed, hashString(clientHash)
		if err := m.saveHTTPLocked(share.ID, &rec); err != nil {
			return "", err
		}
	}
	share.clientTokenHash = clientHash
	share.ClaimedAt = claimed
	share.claimNonce = [32]byte{}
	return clientToken, nil
}

func verifyDial(ctx context.Context, zctx ziti.Context, service string, destination ziti.Destination) error {
	var last error
	for {
		// A dial through a router that is still starting can hang; retrying recovers.
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := zctx.DialContext(attempt, service, destination)
		cancel()
		if err == nil {
			return conn.Close()
		}
		last = err
		select {
		case <-ctx.Done():
			return errors.Join(last, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func validUpstreamHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "\r\n/\\@") {
		return false
	}
	u, err := url.Parse("//" + host)
	return err == nil && u.Host == host && u.Hostname() != "" && u.User == nil
}

func (m *Manager) Resolve(hash tokens.Hash) (*RuntimeShare, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	share := m.byToken[hash]
	return m.resolveLocked(share)
}

func (s *RuntimeShare) expired(now time.Time) bool {
	return !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt)
}

func (m *Manager) resolveLocked(share *RuntimeShare) (*RuntimeShare, error) {
	if share == nil || share.State != Active {
		return nil, ErrNotFound
	}
	if share.expired(m.now()) {
		delete(m.byToken, share.TokenHash)
		share.State = Expiring
		share.cleaning = true
		go m.cleanup(share)
		return nil, ErrExpired
	}
	return share, nil
}

func (m *Manager) List() []View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]View, 0, len(m.byID))
	for _, share := range m.byID {
		if share.State != Expiring && share.SSHName == "" {
			result = append(result, view(share))
		}
	}
	slices.SortFunc(result, func(a, b View) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return result
}

func (m *Manager) Revoke(ctx context.Context, id string) error {
	return m.revoke(ctx, id, "")
}

func (m *Manager) revoke(ctx context.Context, id, alias string) error {
	m.mu.Lock()
	share := m.byID[id]
	if m.stopping {
		m.mu.Unlock()
		return ErrUnavailable
	}
	if share == nil || share.SSHName != alias {
		m.mu.Unlock()
		return ErrNotFound
	}
	if alias == "" && share.ExpiresAt.IsZero() && share.State != Expiring {
		if err := m.saveHTTPLocked(id, nil); err != nil {
			m.mu.Unlock()
			return err
		}
		if share.Context == nil {
			delete(m.byID, id)
			m.mu.Unlock()
			return nil
		}
	}
	delete(m.byToken, share.TokenHash)
	if share.cancel != nil {
		delete(m.byAlias, alias)
		share.cancel()
	}
	if share.cleaning {
		m.mu.Unlock()
		return nil
	}
	share.State = Expiring
	share.cleaning = true
	m.mu.Unlock()
	return m.cleanupWithContext(ctx, share)
}

func (m *Manager) cleanup(share *RuntimeShare) { _ = m.cleanupWithContext(context.Background(), share) }
func (m *Manager) cleanupWithContext(ctx context.Context, share *RuntimeShare) error {
	m.mu.Lock()
	if !share.closed {
		share.ProxyMu.Lock()
		if share.Transport != nil {
			share.Transport.CloseIdleConnections()
		}
		share.ProxyMu.Unlock()
		share.Context.Close()
		share.closed = true
	}
	m.mu.Unlock()
	err := errors.Join(m.ziti.DeleteDialPolicy(ctx, share.ServicePolicyID), m.ziti.DeleteIdentity(ctx, share.IdentityID))
	m.mu.Lock()
	share.cleaning = false
	if err == nil {
		delete(m.byID, share.ID)
	}
	m.mu.Unlock()
	return err
}

func (m *Manager) expiryLoop() {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	defer close(m.done)
	for {
		select {
		case <-ticker.C:
			m.sweep()
		case <-m.stop:
			return
		}
	}
}
func (m *Manager) sweep() {
	now := m.now()
	var cleanup []*RuntimeShare
	m.mu.Lock()
	for _, share := range m.byID {
		if share.State == Active && share.expired(now) {
			delete(m.byToken, share.TokenHash)
			share.State = Expiring
			share.cleaning = true
			cleanup = append(cleanup, share)
		} else if share.State == Expiring && !share.cleaning {
			share.cleaning = true
			cleanup = append(cleanup, share)
		}
	}
	m.mu.Unlock()
	for _, share := range cleanup {
		go m.cleanup(share)
	}
}

func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if !m.stopping {
		m.stopping = true
		close(m.stop)
	}
	all := make([]*RuntimeShare, 0, len(m.byID))
	for _, s := range m.byID {
		if s.Context == nil {
			continue
		} // Unprovisioned, reserved HTTP record.
		if s.cancel != nil {
			delete(m.byAlias, s.SSHName)
			s.cancel()
		}
		delete(m.byToken, s.TokenHash)
		s.State = Expiring
		all = append(all, s)
	}
	m.mu.Unlock()
	select {
	case <-m.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	var result error
	for _, share := range all {
		if ctx.Err() != nil {
			return errors.Join(result, ctx.Err())
		}
		result = errors.Join(result, m.cleanupWithContext(ctx, share))
	}
	return result
}

func view(s *RuntimeShare) View {
	remaining := time.Until(s.ExpiresAt).Round(time.Second)
	if remaining < 0 {
		remaining = 0
	}
	var expiresAt *time.Time
	remainingTTL := "Never"
	if !s.ExpiresAt.IsZero() {
		value := s.ExpiresAt
		expiresAt = &value
		remainingTTL = remaining.String()
	}
	var claimedAt *time.Time
	if !s.ClaimedAt.IsZero() {
		value := s.ClaimedAt
		claimedAt = &value
	}
	return View{ID: s.ID, URL: s.URL, ServiceID: s.ServiceID, ServiceName: s.ServiceName, CreatedAt: s.CreatedAt, ExpiresAt: expiresAt, NoExpiry: expiresAt == nil, Aliases: slices.Clone(s.Aliases), Description: s.Description, UpstreamScheme: s.UpstreamScheme, UpstreamHost: s.UpstreamHost, UpstreamPort: s.UpstreamPort, State: s.State, RestoreError: s.restoreError, RemainingTTL: remainingTTL, Exclusive: s.Exclusive, Claimed: !s.ClaimedAt.IsZero(), ClaimedAt: claimedAt}
}
func newID() (string, error) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return fmt.Sprintf("%013d%s", time.Now().UnixMilli(), encoded), nil
}

func (s *RuntimeShare) Acquire(ctx context.Context) error {
	select {
	case s.Connections <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return ErrCapacity
	}
}
func (s *RuntimeShare) Release() { <-s.Connections }
func (s *RuntimeShare) Dial(ctx context.Context) (net.Conn, error) {
	return s.Context.DialContext(ctx, s.ServiceName, s.Destination)
}
