package shares

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/tokens"
)

// Alias is the persisted SSH record. Identities, credentials and sessions
// are deliberately not part of the on-disk format.
type Alias struct {
	Name       string `json:"name"`
	PublicHost string `json:"publicHost,omitempty"`
	ServiceID  string `json:"serviceId"`
	Port       int    `json:"port"`
	Enabled    bool   `json:"enabled"`
}

type AliasView struct {
	Alias
	Status, Detail, Host, ServiceName string
}

type aliasFile struct {
	Version int     `json:"version"`
	Aliases []Alias `json:"aliases"`
}

var aliasLabel = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$`)

func (a *Alias) normalize(domain string) error {
	if !aliasLabel.MatchString(a.Name) {
		return errors.New("use a 1–32 character alias starting with a lowercase letter and ending with a letter or number")
	}
	if strings.TrimSpace(a.ServiceID) == "" || len(a.ServiceID) > 256 || a.Port < 1 || a.Port > 65535 {
		return errors.New("select a service and a target port between 1 and 65535")
	}
	if raw := strings.TrimSpace(a.PublicHost); raw != "" {
		host := normalizeHost(raw)
		if !validDNSName(host) {
			return errors.New("public hostname must be one exact DNS name without a scheme, port, path, or wildcard")
		}
		if _, err := tokens.FromHost(host, domain); host == domain || err == nil {
			return errors.New("public hostname is reserved by the gateway")
		}
		a.PublicHost = host
	} else {
		a.PublicHost = ""
	}
	return nil
}

func (a Alias) host(domain string) string {
	if a.PublicHost != "" {
		return a.PublicHost
	}
	return a.Name + "." + domain
}

// AliasCatalog serializes desired-state changes without blocking public routing
// or page rendering on controller calls.
type AliasCatalog struct {
	op      sync.Mutex
	mu      sync.RWMutex
	rows    map[string]AliasView
	path    string
	manager *Manager
}

func OpenAliases(path string, m *Manager) (*AliasCatalog, error) {
	c := &AliasCatalog{rows: make(map[string]AliasView), path: path, manager: m}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var file aliasFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file.Version != 1 && file.Version != 2 {
		return nil, errors.New("unsupported alias file version")
	}
	for _, a := range file.Aliases {
		if err := a.normalize(m.domain); err != nil {
			return nil, err
		}
		if _, exists := c.rows[a.Name]; exists {
			return nil, errors.New("duplicate name in alias file")
		}
		c.rows[a.Name] = c.initial(a)
	}
	if err := c.reserve(c.rows, false); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *AliasCatalog) initial(a Alias) AliasView {
	status := "Disabled"
	if a.Enabled {
		status = "Waiting"
	}
	return AliasView{Alias: a, Status: status, Host: a.host(c.manager.domain)}
}

func (c *AliasCatalog) List() []AliasView {
	c.mu.RLock()
	defer c.mu.RUnlock()
	list := slices.Collect(maps.Values(c.rows))
	slices.SortFunc(list, func(a, b AliasView) int { return strings.Compare(a.Name, b.Name) })
	return list
}

func (c *AliasCatalog) Domain() string { return c.manager.domain }

func (m *Manager) ResolveAlias(name string) *RuntimeShare {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.byAlias[name]
}

// Commit desired state before changing routes. A failed disk write leaves the
// previously published route alone. A failed dial leaves a retryable record.
func (c *AliasCatalog) Change(ctx context.Context, action string, input Alias) error {
	c.op.Lock()
	defer c.op.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.RLock()
	next := maps.Clone(c.rows)
	c.mu.RUnlock()
	old, exists := next[input.Name]
	if action == "create" {
		if exists {
			return errors.New("alias name is already in use")
		}
		if maxShares, _ := c.manager.limits(); len(next) >= maxShares {
			return errors.New("maximum saved aliases reached")
		}
		input.Enabled = true
	} else {
		if !exists {
			return ErrNotFound
		}
		switch action {
		case "edit":
			input.Enabled = old.Enabled
		case "disable", "enable", "delete", "retry":
			input = old.Alias
			if action == "enable" {
				input.Enabled = true
			}
			if action == "disable" {
				input.Enabled = false
			}
			if action == "retry" && (!input.Enabled || old.Status == "Ready") {
				return nil
			}
		default:
			return errors.New("unknown alias action")
		}
	}
	if err := input.normalize(c.manager.domain); err != nil {
		return err
	}
	if action == "delete" {
		delete(next, input.Name)
	} else {
		next[input.Name] = c.initial(input)
	}
	if action != "retry" {
		if err := c.reserve(next, true); err != nil {
			return fmt.Errorf("save aliases: %w", err)
		}
	}
	c.mu.Lock()
	c.rows = next
	c.mu.Unlock()
	if live := c.manager.ResolveAlias(input.Name); live != nil {
		if err := c.manager.revoke(ctx, live.ID, input.Name); err != nil {
			// The route is already detached. Manager retries resource cleanup.
			if input.Enabled && action != "delete" {
				c.failed(input.Name, err)
			}
			return err
		}
	}
	if input.Enabled && action != "delete" {
		c.activate(ctx, input)
	}
	return nil
}

// Serialize with HTTP provisioning from alias validation through publication.
// A conflict or failed write leaves both the previous reservations and live routes intact.
func (c *AliasCatalog) reserve(rows map[string]AliasView, persist bool) error {
	m := c.manager
	m.createMu.Lock()
	defer m.createMu.Unlock()
	hosts := make(map[string]string, len(rows))
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, row := range rows {
		if row.Host == m.adminHost {
			return fmt.Errorf("SSH hostname %q is reserved by the gateway", row.Host)
		}
		if _, exists := hosts[row.Host]; exists {
			return fmt.Errorf("SSH hostname %q is already in use", row.Host)
		}
		for _, s := range m.byID {
			for _, pattern := range s.Aliases {
				if httpCoversSSH(pattern, row.Host, m.domain) {
					return fmt.Errorf("SSH hostname %q overlaps HTTP alias %q", row.Host, pattern)
				}
			}
		}
		hosts[row.Host] = name
	}
	if persist {
		if err := c.save(rows); err != nil {
			return err
		}
	}
	m.sshHosts = hosts
	return nil
}

func (c *AliasCatalog) save(rows map[string]AliasView) error {
	file := aliasFile{Version: 1, Aliases: make([]Alias, 0, len(rows))}
	for _, name := range slices.Sorted(maps.Keys(rows)) {
		if rows[name].PublicHost != "" {
			file.Version = 2
		}
		file.Aliases = append(file.Aliases, rows[name].Alias)
	}
	return writePrivateJSON(c.path, file)
}

func writePrivateJSON(path string, file any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".shares-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(file); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (c *AliasCatalog) failed(name string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	row := c.rows[name]
	row.Status, row.Detail = "Needs attention", err.Error()
	c.rows[name] = row
}

func (c *AliasCatalog) activate(ctx context.Context, a Alias) {
	created, err := c.manager.create(ctx, CreateRequest{ServiceID: a.ServiceID, UpstreamPort: a.Port, NoExpiry: true, sshHost: a.host(c.manager.domain)}, a.Name, nil)
	if err != nil {
		c.failed(a.Name, err)
		return
	}
	c.mu.Lock()
	row := c.rows[a.Name]
	row.Status, row.Detail, row.ServiceName = "Ready", "", created.ServiceName
	c.rows[a.Name] = row
	c.mu.Unlock()
}

// Restore runs after bootstrap, outside the login request's deadline. Recheck
// each record under op so edits/deletes can safely interleave with restoration.
func (c *AliasCatalog) Restore(ctx context.Context, timeout time.Duration) {
	for _, candidate := range c.List() {
		c.op.Lock()
		if ctx.Err() != nil {
			c.op.Unlock()
			return
		}
		c.mu.RLock()
		row, exists := c.rows[candidate.Name]
		c.mu.RUnlock()
		if exists && row.Status == "Waiting" {
			attempt, cancel := context.WithTimeout(ctx, timeout)
			c.activate(attempt, row.Alias)
			cancel()
		}
		c.op.Unlock()
	}
}
