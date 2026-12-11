package issuer

import (
	"errors"
	"sync"
	"time"
)

// Storage keeps codes, tokens and nonces. RemoveToken must fail when the key
// is absent, which is what makes them single-use.
type Storage interface {
	StoreToken(key, value string) error
	RetrieveToken(key string) (string, error)
	RemoveToken(key string) error
}

var errNotFound = errors.New("not found")

// Anyone can ask for a nonce, so this caps the memory a flood of requests can take.
const maxStoredEntries = 100_000

// Expired entries are removed at most this often: a sweep scans them all under the lock.
const sweepInterval = time.Minute

// MemoryStorage keeps codes, tokens and nonces in memory.
// shortcut: in memory, so one instance only; add Redis before running more than one.
type MemoryStorage struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[string]memoryEntry
	lastSweep  time.Time
}

type memoryEntry struct {
	value   string
	expires time.Time
}

func NewMemoryStorage(ttl time.Duration) *MemoryStorage {
	return &MemoryStorage{ttl: ttl, maxEntries: maxStoredEntries, now: time.Now, entries: map[string]memoryEntry{}}
}

func (s *MemoryStorage) StoreToken(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.lastSweep) >= sweepInterval {
		s.lastSweep = now
		for k, e := range s.entries {
			if !now.Before(e.expires) {
				delete(s.entries, k)
			}
		}
	}
	if _, ok := s.entries[key]; !ok && len(s.entries) >= s.maxEntries {
		return errors.New("storage is full")
	}
	s.entries[key] = memoryEntry{value: value, expires: now.Add(s.ttl)}
	return nil
}

func (s *MemoryStorage) RetrieveToken(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok || !s.now().Before(e.expires) {
		return "", errNotFound
	}
	return e.value, nil
}

func (s *MemoryStorage) RemoveToken(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	delete(s.entries, key)
	if !ok || !s.now().Before(e.expires) {
		return errNotFound
	}
	return nil
}
