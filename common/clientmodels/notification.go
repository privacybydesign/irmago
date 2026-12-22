package clientmodels

// Notification is something the wallet wants the user to know, as the app
// shows it: what it is about, when it happened and whether the user has seen
// it. Dismissed notifications are never handed to the app.
type Notification struct {
	Id string `json:"id"`
	// One of "credential_revoked", "credential_expired" and
	// "credential_expiring_soon". The app owns the words for each.
	Kind string `json:"kind"`
	// When it happened, in unix seconds.
	OccurredAt int64 `json:"occurred_at"`
	Read       bool  `json:"read"`
	// The card it is about, as the wallet holds it now.
	Credential NotificationCredential `json:"credential"`
}

// NotificationCredential is what a notification shows of its card, read from
// the card at the moment the list is asked for and resolved to the current
// locale.
type NotificationCredential struct {
	// The credential type, as in Credential.CredentialId.
	CredentialId string `json:"credential_id"`
	// The card's hash, as in Credential.Hash.
	Hash       string `json:"hash"`
	Name       string `json:"name"`
	IssuerName string `json:"issuer_name"`
	Image      *Image `json:"image,omitempty"`
}
