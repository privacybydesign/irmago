package clientmodels

import "time"

// ExpiringSoonWindow is how long before its expiry date a credential counts as
// expiring soon. The wallet owns this line: the card's look and the
// notification about it both follow from it.
const ExpiringSoonWindow = 7 * 24 * time.Hour

// ExpiryState is where a credential stands against its expiry date.
type ExpiryState int

const (
	// ExpiryNone: the credential is valid for longer than the window, or it
	// never expires.
	ExpiryNone ExpiryState = iota
	ExpiryExpiringSoon
	ExpiryExpired
)

// ExpiryStateAt returns where the credential stands at the given moment, and
// the moment it got there: its expiry date when expired, and the start of the
// window (but never before it was issued) when expiring soon. The moment is
// the zero time for ExpiryNone.
func (c *Credential) ExpiryStateAt(now time.Time) (ExpiryState, time.Time) {
	// Nil and zero both mean the credential does not expire.
	if c.ExpiryDate == nil || *c.ExpiryDate == 0 {
		return ExpiryNone, time.Time{}
	}
	expiry := time.Unix(*c.ExpiryDate, 0)
	if !now.Before(expiry) {
		return ExpiryExpired, expiry
	}
	windowStart := expiry.Add(-ExpiringSoonWindow)
	if now.Before(windowStart) {
		return ExpiryNone, time.Time{}
	}
	if c.IssuanceDate != nil {
		if issued := time.Unix(*c.IssuanceDate, 0); issued.After(windowStart) && issued.Before(expiry) {
			windowStart = issued
		}
	}
	return ExpiryExpiringSoon, windowStart
}

// MarkExpiry sets Expired and ExpiresSoon on every credential as of now.
func MarkExpiry(creds []*Credential, now time.Time) {
	for _, c := range creds {
		state, _ := c.ExpiryStateAt(now)
		c.Expired = state == ExpiryExpired
		c.ExpiresSoon = state == ExpiryExpiringSoon
	}
}
