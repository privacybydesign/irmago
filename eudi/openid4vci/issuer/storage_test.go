package issuer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMemoryStorage(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	require.NoError(t, store.StoreToken("k", "v"))

	value, err := store.RetrieveToken("k")
	require.NoError(t, err)
	require.Equal(t, "v", value)

	require.NoError(t, store.RemoveToken("k"))
	require.Error(t, store.RemoveToken("k"), "a second remove must fail: that makes codes single-use")
	_, err = store.RetrieveToken("k")
	require.Error(t, err)
}

// A sweep scans every entry under the lock, so a flood of /nonce calls must not
// cause one per store.
func TestMemoryStorageSweepsAtMostOncePerInterval(t *testing.T) {
	now := time.Now()
	store := NewMemoryStorage(10 * time.Second)
	store.now = func() time.Time { return now }
	require.NoError(t, store.StoreToken("old", "v"))

	now = now.Add(11 * time.Second)
	require.NoError(t, store.StoreToken("a", "v"))
	require.Len(t, store.entries, 2, "old has expired, but the next sweep waits")
	_, err := store.RetrieveToken("old")
	require.Error(t, err, "an expired entry is gone for callers before the sweep")

	now = now.Add(sweepInterval)
	require.NoError(t, store.StoreToken("b", "v"))
	require.Len(t, store.entries, 1, "old and a are swept")
}

func TestMemoryStorageExpires(t *testing.T) {
	now := time.Now()
	store := NewMemoryStorage(time.Minute)
	store.now = func() time.Time { return now }
	require.NoError(t, store.StoreToken("k", "v"))

	now = now.Add(time.Minute + time.Second)
	_, err := store.RetrieveToken("k")
	require.Error(t, err)
	require.Error(t, store.RemoveToken("k"))
}

// Anyone can ask for a nonce, so a flood must not grow the memory without bound.
func TestMemoryStorageRefusesNewEntriesWhenFull(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	store.maxEntries = 2
	require.NoError(t, store.StoreToken("a", "v"))
	require.NoError(t, store.StoreToken("b", "v"))
	require.Error(t, store.StoreToken("c", "v"))

	require.NoError(t, store.RemoveToken("a"))
	require.NoError(t, store.StoreToken("c", "v"))
}
