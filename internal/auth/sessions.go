package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

const AdminCookieName = "__Host-ziti-share-admin"

const maxSessions = 16

type session struct {
	created, lastUsed time.Time
}

type Store struct {
	mu             sync.RWMutex
	tokens         map[[sha256.Size]byte]session
	idle, lifetime time.Duration
	now            func() time.Time
}

func NewStore() *Store {
	return &Store{tokens: map[[sha256.Size]byte]session{}, idle: 30 * time.Minute, lifetime: 12 * time.Hour, now: time.Now}
}

// SetLifetimes also applies to sessions that already exist.
func (s *Store) SetLifetimes(idle, lifetime time.Duration) {
	s.mu.Lock()
	s.idle, s.lifetime = idle, lifetime
	s.mu.Unlock()
}

func (s *Store) expired(record session, now time.Time) bool {
	return now.Sub(record.created) >= s.lifetime || now.Sub(record.lastUsed) >= s.idle
}

func (s *Store) Create() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	now := s.now()
	s.prune(now)
	if len(s.tokens) >= maxSessions {
		var oldestHash [sha256.Size]byte
		var oldest time.Time
		for candidate, record := range s.tokens {
			if oldest.IsZero() || record.created.Before(oldest) {
				oldestHash, oldest = candidate, record.created
			}
		}
		delete(s.tokens, oldestHash)
	}
	s.tokens[hash] = session{created: now, lastUsed: now}
	s.mu.Unlock()
	return token, nil
}

func (s *Store) Valid(token string) bool {
	if token == "" {
		return false
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	now := s.now()
	record, ok := s.tokens[hash]
	if ok && s.expired(record, now) {
		delete(s.tokens, hash)
		ok = false
	} else if ok {
		record.lastUsed = now
		s.tokens[hash] = record
	}
	s.mu.Unlock()
	return ok
}

func (s *Store) Revoke(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	delete(s.tokens, hash)
	s.mu.Unlock()
}

func (s *Store) prune(now time.Time) {
	for hash, record := range s.tokens {
		if s.expired(record, now) {
			delete(s.tokens, hash)
		}
	}
}

func (s *Store) Clear() { s.mu.Lock(); clear(s.tokens); s.mu.Unlock() }
