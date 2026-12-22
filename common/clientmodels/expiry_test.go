package clientmodels

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExpiryStateAt(t *testing.T) {
	expiry := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	windowStart := expiry.Add(-ExpiringSoonWindow)
	longAgo := expiry.AddDate(-1, 0, 0).Unix()
	unix := expiry.Unix()
	cred := &Credential{ExpiryDate: &unix, IssuanceDate: &longAgo}

	cases := []struct {
		name  string
		now   time.Time
		state ExpiryState
		since time.Time
	}{
		{"well before", windowStart.Add(-time.Hour), ExpiryNone, time.Time{}},
		{"a second before the window", windowStart.Add(-time.Second), ExpiryNone, time.Time{}},
		{"the window opens", windowStart, ExpiryExpiringSoon, windowStart},
		{"a second before expiry", expiry.Add(-time.Second), ExpiryExpiringSoon, windowStart},
		{"the expiry date itself", expiry, ExpiryExpired, expiry},
		{"long after", expiry.AddDate(1, 0, 0), ExpiryExpired, expiry},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, since := cred.ExpiryStateAt(c.now)
			require.Equal(t, c.state, state)
			require.True(t, c.since.Equal(since), "since %v, want %v", since, c.since)
		})
	}
}

func TestExpiryStateAtWithoutExpiry(t *testing.T) {
	now := time.Now()
	zero := int64(0)
	for _, cred := range []*Credential{{}, {ExpiryDate: &zero}} {
		state, since := cred.ExpiryStateAt(now)
		require.Equal(t, ExpiryNone, state)
		require.True(t, since.IsZero())
	}
}

// A card valid for less than the window is expiring soon from the day it is
// issued, not from a moment before it existed.
func TestExpiryStateAtShortLivedCard(t *testing.T) {
	issued := time.Date(2026, 6, 29, 12, 0, 0, 0, time.UTC)
	expiry := issued.Add(24 * time.Hour)
	i, e := issued.Unix(), expiry.Unix()
	cred := &Credential{IssuanceDate: &i, ExpiryDate: &e}

	state, since := cred.ExpiryStateAt(issued.Add(time.Hour))
	require.Equal(t, ExpiryExpiringSoon, state)
	require.True(t, issued.Equal(since))
}

func TestMarkExpiry(t *testing.T) {
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour).Unix()
	soon := now.Add(48 * time.Hour).Unix()
	far := now.AddDate(1, 0, 0).Unix()
	creds := []*Credential{{ExpiryDate: &past}, {ExpiryDate: &soon}, {ExpiryDate: &far}, {}}

	MarkExpiry(creds, now)

	require.True(t, creds[0].Expired)
	require.False(t, creds[0].ExpiresSoon)
	require.False(t, creds[1].Expired)
	require.True(t, creds[1].ExpiresSoon)
	for _, c := range creds[2:] {
		require.False(t, c.Expired)
		require.False(t, c.ExpiresSoon)
	}

	// Marking again at a later moment moves a card on, and clears what no
	// longer holds.
	MarkExpiry(creds, now.Add(72*time.Hour))
	require.True(t, creds[1].Expired)
	require.False(t, creds[1].ExpiresSoon)
}
