package models

import "gorm.io/datatypes"

// NotificationKind names what a notification is about.
type NotificationKind string

const (
	NotificationCredentialRevoked      NotificationKind = "credential_revoked"
	NotificationCredentialExpired      NotificationKind = "credential_expired"
	NotificationCredentialExpiringSoon NotificationKind = "credential_expiring_soon"
)

// Standing reports whether a notification of this kind mirrors a state of the
// wallet: it exists for as long as the state holds and is removed when it no
// longer does. The other sort, one-off, is about something that is gone by
// nature and stays until the user dismisses it. Every kind so far is standing.
func (k NotificationKind) Standing() bool {
	switch k {
	case NotificationCredentialRevoked, NotificationCredentialExpired, NotificationCredentialExpiringSoon:
		return true
	}
	return false
}

// Notification is something the wallet wants the user to know about a card.
//
// A standing notification is kept in step with the cards by
// services.ReconcileNotifications; the row holds what the user did with it
// (read, dismissed) and a reference to the card, never the card's name or
// logo: those are read from the card itself when the list is asked for.
//
// Times are UTC unix seconds rather than time.Time, which the sqlcipher driver
// stores as text with the local UTC offset, so it does not sort across a DST
// change (see EudiLogEntry.CreatedAtNs).
type Notification struct {
	ID   datatypes.UUID   `gorm:"type:uuid;primaryKey"`
	Kind NotificationKind `gorm:"not null;uniqueIndex:idx_notification_identity"`

	// CardHash is the hash of the card the notification is about: the one in
	// clientmodels.Credential.Hash, shared by every format of the card.
	CardHash string `gorm:"not null;uniqueIndex:idx_notification_identity"`

	// Occurrence tells two notifications of one kind about one card apart. The
	// card hash covers the type and the values but not the validity, so a
	// renewed card keeps its hash; for the expiry kinds this is the card's
	// expiry date in unix seconds, which makes the renewed card's notification
	// a new one. Empty for a revocation.
	Occurrence string `gorm:"not null;uniqueIndex:idx_notification_identity"`

	// OccurredAt is when it happened: for the expiry kinds the moment the card
	// crossed the line, for a revocation the moment the wallet found out.
	OccurredAt int64 `gorm:"not null;index"`

	// ReadAt and DismissedAt are nil until the user read or dismissed it. A
	// dismissed standing notification stays in the table for as long as its
	// cause holds, or the next reconcile pass would bring it back.
	ReadAt      *int64
	DismissedAt *int64

	// Payload is what a one-off kind needs to show itself once its subject is
	// gone. Empty for standing kinds.
	Payload datatypes.JSON `gorm:"type:json"`
}
