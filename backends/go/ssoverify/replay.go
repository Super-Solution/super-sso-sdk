package ssoverify

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ReplayStore atomically claims a proof identifier until expiresAt. Shared
// storage (Redis, a database, or another linearizable store) is required when
// a resource server has more than one replica.
type ReplayStore interface {
	Claim(ctx context.Context, key string, expiresAt time.Time) (claimed bool, err error)
}

var errReplayStoreFull = errors.New("ssoverify: in-memory replay store is full")

// MemoryReplayStore is safe for a single process and bounded against memory
// exhaustion. It is useful for local development and one-replica services;
// production HA deployments should implement ReplayStore over shared storage.
type MemoryReplayStore struct {
	mu      sync.Mutex
	max     int
	entries map[string]time.Time
}

func NewMemoryReplayStore(maxEntries int) *MemoryReplayStore {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &MemoryReplayStore{
		max:     maxEntries,
		entries: make(map[string]time.Time),
	}
}

func (s *MemoryReplayStore) Claim(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	for candidate, expiry := range s.entries {
		if !expiry.After(now) {
			delete(s.entries, candidate)
		}
	}
	if expiry, exists := s.entries[key]; exists && expiry.After(now) {
		return false, nil
	}
	if len(s.entries) >= s.max {
		return false, errReplayStoreFull
	}
	s.entries[key] = expiresAt
	return true, nil
}
