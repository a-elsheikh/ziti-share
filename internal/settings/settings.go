// Package settings holds preferences an operator can change while the gateway
// runs. Each one comes from its environment variable, which locks it, or from
// the portal, which saves it next to the other gateway state.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AllServices as a role offers every OpenZiti service the account can list.
const AllServices = "*"

type Values struct {
	ServiceRoles    []string
	DefaultTTL      time.Duration
	MaxTTL          time.Duration
	MaxShares       int
	SessionIdle     time.Duration
	SessionLifetime time.Duration
}

func Defaults() Values {
	return Values{
		ServiceRoles:    []string{"public-shareable"},
		DefaultTTL:      time.Hour,
		MaxTTL:          24 * time.Hour,
		MaxShares:       20,
		SessionIdle:     30 * time.Minute,
		SessionLifetime: 12 * time.Hour,
	}
}

// Field describes one setting for the environment, the portal and the file.
type Field struct {
	Key, Env, Label, Help string
	get                   func(*Values) string
	set                   func(*Values, string) error
}

const day = 24 * time.Hour

var fields = []Field{
	{
		Key: "serviceRoles", Env: "SHARE_GATEWAY_SERVICE_ROLE", Label: "Shareable service roles",
		Help: "Comma-separated role attributes. Services with any of them can be shared. Use * for every service.",
		get:  func(v *Values) string { return strings.Join(v.ServiceRoles, ", ") },
		set: func(v *Values, raw string) error {
			roles := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
			for i, role := range roles {
				roles[i] = strings.TrimPrefix(role, "#")
			}
			if len(roles) == 0 || slices.Contains(roles, "") {
				return errors.New("needs at least one role attribute, or *")
			}
			v.ServiceRoles = roles
			return nil
		},
	},
	duration("defaultTTL", "SHARE_GATEWAY_DEFAULT_TTL", "Default link lifetime", "Suggested when creating an HTTP share.", time.Second, 30*day, func(v *Values) *time.Duration { return &v.DefaultTTL }),
	duration("maxTTL", "SHARE_GATEWAY_MAX_TTL", "Maximum link lifetime", "Upper limit for timed HTTP shares. Shares without expiry are not affected.", time.Second, 30*day, func(v *Values) *time.Duration { return &v.MaxTTL }),
	{
		Key: "maxShares", Env: "SHARE_GATEWAY_MAX_SHARES", Label: "Maximum active shares",
		Help: "HTTP shares and SSH aliases together, from 1 to 1000.",
		get:  func(v *Values) string { return strconv.Itoa(v.MaxShares) },
		set: func(v *Values, raw string) error {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 1000 {
				return errors.New("must be a whole number from 1 to 1000")
			}
			v.MaxShares = n
			return nil
		},
	},
	duration("sessionIdle", "SHARE_GATEWAY_SESSION_IDLE_TIMEOUT", "Portal idle timeout", "Signs out a browser after this long without activity.", time.Minute, 30*day, func(v *Values) *time.Duration { return &v.SessionIdle }),
	duration("sessionLifetime", "SHARE_GATEWAY_SESSION_LIFETIME", "Portal session lifetime", "Signs out a browser after this long, even when active.", time.Minute, 30*day, func(v *Values) *time.Duration { return &v.SessionLifetime }),
}

func duration(key, env, label, help string, low, high time.Duration, at func(*Values) *time.Duration) Field {
	return Field{
		Key: key, Env: env, Label: label, Help: help,
		get: func(v *Values) string { return Short(*at(v)) },
		set: func(v *Values, raw string) error {
			d, err := time.ParseDuration(raw)
			if err != nil || d < low || d > high {
				return fmt.Errorf("must be a duration from %s to %s, such as 90m or 12h", Short(low), Short(high))
			}
			*at(v) = d
			return nil
		},
	}
}

// Short renders whole-unit durations compactly, e.g. 24h or 1h30m.
func Short(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

type Store struct {
	mu       sync.RWMutex
	path     string
	values   Values
	saved    map[string]string
	locked   map[string]bool
	onChange func(Values)
}

// Fixed returns a store that is not backed by the environment or a file.
func Fixed(v Values) *Store {
	return &Store{values: v, saved: map[string]string{}, locked: map[string]bool{}}
}

type savedFile struct {
	Version  int               `json:"version"`
	Settings map[string]string `json:"settings"`
}

// Open layers the saved file over the defaults, and the environment over both.
func Open(path string) (*Store, error) {
	s := Fixed(Defaults())
	s.path = path
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		var file savedFile
		if err := json.Unmarshal(data, &file); err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if file.Version != 1 {
			return nil, fmt.Errorf("read %s: unsupported version %d", path, file.Version)
		}
		for key, raw := range file.Settings {
			s.saved[key] = raw
		}
	}
	for _, f := range fields {
		if raw := strings.TrimSpace(os.Getenv(f.Env)); raw != "" {
			if err := f.set(&s.values, raw); err != nil {
				return nil, fmt.Errorf("%s %w", f.Env, err)
			}
			s.locked[f.Key] = true
		} else if raw, ok := s.saved[f.Key]; ok {
			if err := f.set(&s.values, raw); err != nil {
				return nil, fmt.Errorf("saved setting %s %w", f.Key, err)
			}
		}
	}
	return s, nil
}

func (s *Store) Get() Values {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.values
}

// OnChange applies the current values now and again after every update.
func (s *Store) OnChange(apply func(Values)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = apply
	apply(s.values)
}

// Update changes several settings together. Nothing changes if one is invalid
// or the file cannot be written. Locked settings are ignored.
func (s *Store) Update(input func(key string) (string, bool)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, saved := s.values, map[string]string{}
	for key, raw := range s.saved {
		saved[key] = raw
	}
	for _, f := range fields {
		raw, ok := input(f.Key)
		raw = strings.TrimSpace(raw)
		if !ok || s.locked[f.Key] {
			continue
		}
		if err := f.set(&next, raw); err != nil {
			return fmt.Errorf("%s %w", f.Label, err)
		}
		saved[f.Key] = raw
	}
	if s.path != "" {
		if err := write(s.path, savedFile{Version: 1, Settings: saved}); err != nil {
			return fmt.Errorf("save settings: %w", err)
		}
	}
	s.values, s.saved = next, saved
	if s.onChange != nil {
		s.onChange(next)
	}
	return nil
}

func write(path string, file savedFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(file)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type FieldView struct {
	Field
	Value  string
	Locked bool
}

func (s *Store) Fields() []FieldView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	views := make([]FieldView, len(fields))
	for i, f := range fields {
		views[i] = FieldView{Field: f, Value: f.get(&s.values), Locked: s.locked[f.Key]}
	}
	return views
}
