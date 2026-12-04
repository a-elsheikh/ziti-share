package shares

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/tokens"
)

// The URL is a bearer capability. This file is private, just like its backups.
// Persist the digest of an exclusive browser's cookie, never the cookie itself.
type savedHTTP struct {
	View
	OwnerHash string `json:"ownerHash,omitempty"`
}

type httpStore struct {
	Version int         `json:"version"`
	Shares  []savedHTTP `json:"shares"`
}

func hashString(h tokens.Hash) string { return hex.EncodeToString(h[:]) }

func savedRecord(s *RuntimeShare) savedHTTP {
	rec := savedHTTP{View: view(s)}
	rec.State, rec.RestoreError = Active, ""
	if rec.Claimed {
		rec.OwnerHash = hashString(s.clientTokenHash)
	}
	return rec
}

// The manager lock serializes disk changes with routing and ownership changes.
// A failed write must never publish a new route, revoke one, or hand out a cookie.
func (m *Manager) saveHTTPLocked(id string, replacement *savedHTTP) error {
	if m.httpFile == "" {
		return nil
	} // Managers constructed without storage (tests).
	file := httpStore{Version: 1, Shares: []savedHTTP{}}
	for _, s := range m.byID {
		if s.ID != id && s.SSHName == "" && s.ExpiresAt.IsZero() && s.State != Expiring {
			file.Shares = append(file.Shares, savedRecord(s))
		}
	}
	if replacement != nil {
		file.Shares = append(file.Shares, *replacement)
	}
	slices.SortFunc(file.Shares, func(a, b savedHTTP) int { return strings.Compare(a.ID, b.ID) })
	if err := writePrivateJSON(m.httpFile, file); err != nil {
		return fmt.Errorf("save non-expiring HTTP shares: %w", err)
	}
	return nil
}

var shareIDPattern = regexp.MustCompile(`^[0-9]{13}[A-Z2-7]{16}$`)

// ImportHTTP converts the previous gateway's authenticated share list. Install
// only after validating the entire export, without replacing an existing store.
func ImportHTTP(r io.Reader, domain, path string) (int, error) {
	var views []View
	dec := json.NewDecoder(r)
	if err := dec.Decode(&views); err != nil {
		return 0, err
	}
	if views == nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return 0, errors.New("expected a single /api/shares list")
	}
	file := httpStore{Version: 1, Shares: []savedHTTP{}}
	for _, v := range views {
		if !v.NoExpiry {
			if v.ExpiresAt == nil {
				return 0, errors.New("share export is missing an expiry setting")
			}
			continue
		}
		if v.Claimed || v.ClaimedAt != nil {
			return 0, fmt.Errorf("share %s already has an exclusive owner; the old API does not export its owner hash", v.ID)
		}
		file.Shares = append(file.Shares, savedHTTP{View: v})
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".http-import-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	stage := filepath.Join(dir, "shares.json")
	if err := writePrivateJSON(stage, file); err != nil {
		return 0, err
	}
	check := &Manager{domain: domain, byID: make(map[string]*RuntimeShare)}
	if err := check.OpenHTTP(stage); err != nil {
		return 0, err
	}
	if err := os.Link(stage, path); err != nil {
		return 0, err
	}
	return len(file.Shares), nil
}

// OpenHTTP runs once during bootstrap, before publishing the manager. Reserve
// every saved alias before provisioning any of them, including failed targets:
// an unavailable exact alias cannot fall through to a broader wildcard.
func (m *Manager) OpenHTTP(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		m.httpFile = path
		return nil
	}
	if err != nil {
		return err
	}
	var file httpStore
	if err := json.Unmarshal(data, &file); err != nil {
		return err
	}
	if file.Version != 1 || file.Shares == nil {
		return errors.New("invalid HTTP share store")
	}
	seen := map[tokens.Hash]bool{}
	// Validate into an unpublished registry. The real manager's expiry worker
	// already runs, and a malformed last record must not partially install it.
	registry := &Manager{domain: m.domain, adminHost: m.adminHost, byID: make(map[string]*RuntimeShare), sshHosts: m.sshHosts}
	for i, rec := range file.Shares {
		host, ok := strings.CutPrefix(rec.URL, "https://")
		token, err := tokens.FromHost(host, m.domain)
		hash := tokens.Sum(token)
		if !rec.NoExpiry || rec.ExpiresAt != nil || !shareIDPattern.MatchString(rec.ID) || rec.CreatedAt.IsZero() || rec.ServiceID == "" || !ok || err != nil || rec.URL != "https://"+token+"."+m.domain || seen[hash] || registry.byID[rec.ID] != nil {
			return fmt.Errorf("invalid or duplicate persistent HTTP share at index %d", i)
		}
		if (rec.UpstreamScheme != "http" && rec.UpstreamScheme != "https") || !validUpstreamHost(rec.UpstreamHost) || rec.UpstreamPort < 1 || rec.UpstreamPort > 65535 {
			return fmt.Errorf("invalid saved HTTP target for share %s", rec.ID)
		}
		names, err := registry.validateAliases(rec.Aliases, nil)
		if err != nil {
			return fmt.Errorf("saved HTTP share %s: %w", rec.ID, err)
		}
		s := &RuntimeShare{ID: rec.ID, URL: rec.URL, TokenHash: hash, CreatedAt: rec.CreatedAt, ServiceID: rec.ServiceID, ServiceName: rec.ServiceName, Aliases: names, Description: rec.Description, UpstreamPort: rec.UpstreamPort, UpstreamScheme: rec.UpstreamScheme, UpstreamHost: rec.UpstreamHost, Exclusive: rec.Exclusive, State: Creating}
		if rec.Claimed || rec.ClaimedAt != nil || rec.OwnerHash != "" {
			owner, err := hex.DecodeString(rec.OwnerHash)
			if !rec.Exclusive || !rec.Claimed || rec.ClaimedAt == nil || rec.ClaimedAt.IsZero() || err != nil || len(owner) != len(s.clientTokenHash) {
				return fmt.Errorf("invalid exclusive ownership for HTTP share %s", rec.ID)
			}
			s.ClaimedAt = *rec.ClaimedAt
			copy(s.clientTokenHash[:], owner)
		}
		registry.byID[s.ID] = s
		seen[hash] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.byID) != 0 {
		return errors.New("HTTP store must be opened before activating shares")
	}
	m.byID, m.httpFile = registry.byID, path
	return nil
}

func (m *Manager) RestoreHTTP(ctx context.Context, timeout time.Duration) {
	for _, v := range m.List() {
		if ctx.Err() != nil {
			return
		}
		if v.State == Creating {
			attempt, cancel := context.WithTimeout(ctx, timeout)
			_ = m.restoreHTTP(attempt, v.ID, Creating)
			cancel()
		}
	}
}

func (m *Manager) RetryHTTP(ctx context.Context, id string) error {
	return m.restoreHTTP(ctx, id, RestoreFailed)
}

func (m *Manager) restoreHTTP(ctx context.Context, id string, state State) error {
	m.mu.Lock()
	s := m.byID[id]
	if s == nil || s.State != state || s.Context != nil || m.stopping {
		m.mu.Unlock()
		return ErrNotFound
	}
	s.State, s.restoreError = Creating, ""
	req := CreateRequest{ServiceID: s.ServiceID, UpstreamScheme: s.UpstreamScheme, UpstreamHost: s.UpstreamHost, UpstreamPort: s.UpstreamPort, NoExpiry: true, Aliases: s.Aliases, Description: s.Description, Exclusive: s.Exclusive}
	m.mu.Unlock()
	_, err := m.create(ctx, req, "", s)
	if err != nil {
		m.mu.Lock()
		if m.byID[id] == s {
			s.State, s.restoreError = RestoreFailed, err.Error()
		}
		m.mu.Unlock()
	}
	return err
}
