package settings

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func input(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) { v, ok := values[key]; return v, ok }
}

func TestPortalChangesPersistAndApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var applied Values
	s.OnChange(func(v Values) { applied = v })
	if err := s.Update(input(map[string]string{"serviceRoles": "#web, ssh", "maxTTL": "72h"})); err != nil {
		t.Fatal(err)
	}
	if applied.MaxTTL != 72*time.Hour || !slices.Equal(applied.ServiceRoles, []string{"web", "ssh"}) {
		t.Fatalf("applied = %+v", applied)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Get(); got.MaxTTL != 72*time.Hour || got.MaxShares != Defaults().MaxShares {
		t.Fatalf("reopened = %+v", got)
	}
}

func TestInvalidUpdateChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for key, raw := range map[string]string{"maxShares": "0", "maxTTL": "soon", "serviceRoles": " , ", "sessionIdle": "1s"} {
		if err := s.Update(input(map[string]string{"defaultTTL": "2h", key: raw})); err == nil {
			t.Errorf("%s=%q was accepted", key, raw)
		}
	}
	if s.Get().DefaultTTL != Defaults().DefaultTTL {
		t.Fatal("a rejected update was partly applied")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a rejected update was saved")
	}
}

func TestEnvironmentLocksSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	t.Setenv("SHARE_GATEWAY_MAX_SHARES", "5")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(input(map[string]string{"maxShares": "50"})); err != nil {
		t.Fatal(err)
	}
	if s.Get().MaxShares != 5 {
		t.Fatalf("portal overrode the environment: %d", s.Get().MaxShares)
	}
	for _, f := range s.Fields() {
		if f.Locked != (f.Key == "maxShares") {
			t.Errorf("%s locked = %v", f.Key, f.Locked)
		}
	}
	t.Setenv("SHARE_GATEWAY_MAX_SHARES", "lots")
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "SHARE_GATEWAY_MAX_SHARES") {
		t.Fatalf("malformed environment error = %v", err)
	}
}
