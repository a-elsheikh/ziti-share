package auth

import (
	"testing"
	"time"
)

func TestMultipleSessionsRemainValid(t *testing.T) {
	store := NewStore()
	first, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !store.Valid(first) || !store.Valid(second) {
		t.Fatal("independent sessions were not retained")
	}
	store.Clear()
	if store.Valid(first) || store.Valid(second) {
		t.Fatal("sessions survived clear")
	}
}

func TestSessionExpiresAfterIdleLifetime(t *testing.T) {
	now := time.Now()
	store := NewStore()
	store.now = func() time.Time { return now }
	token, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(store.idle)
	if store.Valid(token) {
		t.Fatal("idle session remained valid")
	}
}

func TestSessionCanBeRevoked(t *testing.T) {
	store := NewStore()
	token, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	store.Revoke(token)
	if store.Valid(token) {
		t.Fatal("revoked session remained valid")
	}
}

func TestSessionHasAbsoluteLifetime(t *testing.T) {
	now := time.Now()
	created := now
	store := NewStore()
	store.now = func() time.Time { return now }
	token, err := store.Create()
	if err != nil {
		t.Fatal(err)
	}
	for now = now.Add(store.idle / 2); now.Sub(created) < store.lifetime; now = now.Add(store.idle / 2) {
		if !store.Valid(token) {
			t.Fatal("session expired before its absolute lifetime")
		}
	}
	if store.Valid(token) {
		t.Fatal("session survived its absolute lifetime")
	}
}

func TestSessionStoreEvictsOldestSession(t *testing.T) {
	now := time.Now()
	store := NewStore()
	store.now = func() time.Time { return now }
	var oldest, newest string
	for i := 0; i <= maxSessions; i++ {
		token, err := store.Create()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			oldest = token
		}
		newest = token
		now = now.Add(time.Second)
	}
	if store.Valid(oldest) || !store.Valid(newest) {
		t.Fatal("session cap did not evict the oldest session")
	}
}
