package client

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/services"
	"github.com/privacybydesign/irmago/eudi/storage/db"
	"gorm.io/datatypes"
)

// reconcilingHandler is the app's handler with one thing added: after every
// CredentialsChanged the notifications are brought in step with the cards. It
// is what the whole wallet, IrmaClient included, calls, so nothing that
// changes a card can forget the notifications.
type reconcilingHandler struct {
	ClientHandler

	// client is nil until New has built the client the pass runs on.
	client atomic.Pointer[Client]
}

func (h *reconcilingHandler) CredentialsChanged() {
	h.ClientHandler.CredentialsChanged()
	if client := h.client.Load(); client != nil {
		// The app was just told to read its cards again, so a card that
		// crossed an expiry line needs no second signal.
		client.reconcileNotifications(false)
	}
}

func (client *Client) notificationStore() db.NotificationStore {
	return db.NewNotificationStore(client.eudiStorage.Db())
}

// ReconcileNotifications brings the notifications in step with the cards (see
// services.ReconcileNotifications) and signals what changed:
// ClientHandler.NotificationsChanged when a notification came or went, and
// ClientHandler.CredentialsChanged too when a card became expiring soon or
// expired, because the card the app shows changed with it.
//
// The wallet runs it itself after everything that changes a card and on a
// timer (see InitJobs). The app calls it when it returns to the foreground:
// time passed while nothing ran. A pass that cannot read the cards changes
// nothing and returns the error.
func (client *Client) ReconcileNotifications() error {
	return client.reconcileNotifications(true)
}

func (client *Client) reconcileNotifications(signalCredentials bool) error {
	changes, err := client.runNotificationPass()
	if err != nil {
		err = fmt.Errorf("failed to reconcile notifications: %w", err)
		client.appHandler.ReportError(err)
		return err
	}
	// The app's own handler, not client.handler: that one would start the
	// pass again.
	if signalCredentials && changes.CrossedExpiryLine {
		client.appHandler.CredentialsChanged()
	}
	if changes.Changed() {
		client.appHandler.NotificationsChanged()
	}
	return nil
}

func (client *Client) runNotificationPass() (services.NotificationChanges, error) {
	// One pass at a time: two that read the same rows would both insert the
	// notification that is missing.
	client.notificationsMutex.Lock()
	defer client.notificationsMutex.Unlock()

	creds, problematic, err := client.GetCredentials()
	if err != nil {
		return services.NotificationChanges{}, err
	}
	return services.ReconcileNotifications(client.notificationStore(), creds, len(problematic) > 0, client.now())
}

// GetNotifications returns the notifications to show, newest first: the ones
// the user has not dismissed, each with its card as the wallet holds it now,
// in the current locale. A notification whose card cannot be read at the
// moment is left out until it can.
func (client *Client) GetNotifications() ([]clientmodels.Notification, error) {
	rows, err := client.notificationStore().List()
	if err != nil {
		return nil, fmt.Errorf("failed to read notifications: %w", err)
	}
	result := []clientmodels.Notification{}
	if len(rows) == 0 {
		return result, nil
	}

	creds, _, err := client.GetCredentials()
	if err != nil {
		return nil, err
	}
	byHash := make(map[string]*clientmodels.Credential, len(creds))
	for _, cred := range creds {
		byHash[cred.Hash] = cred
	}

	for _, row := range rows {
		if row.DismissedAt != nil {
			continue
		}
		cred, ok := byHash[row.CardHash]
		if !ok {
			continue
		}
		result = append(result, clientmodels.Notification{
			Id:         uuid.UUID(row.ID).String(),
			Kind:       string(row.Kind),
			OccurredAt: row.OccurredAt,
			Read:       row.ReadAt != nil,
			Credential: clientmodels.NotificationCredential{
				CredentialId: cred.CredentialId,
				Hash:         cred.Hash,
				Name:         cred.Name,
				IssuerName:   cred.Issuer.Name,
				Image:        cred.Image,
			},
		})
	}
	return result, nil
}

// MarkNotificationsRead marks the given notifications as read. Unknown ids and
// ones that were read already are skipped. Signals
// ClientHandler.NotificationsChanged when anything changed.
func (client *Client) MarkNotificationsRead(ids []string) error {
	parsed := make([]datatypes.UUID, 0, len(ids))
	for _, id := range ids {
		u, err := uuid.Parse(id)
		if err != nil {
			return fmt.Errorf("invalid notification id %q: %w", id, err)
		}
		parsed = append(parsed, datatypes.UUID(u))
	}
	changed, err := client.notificationStore().MarkRead(parsed, client.now().Unix())
	if err != nil {
		return fmt.Errorf("failed to mark notifications read: %w", err)
	}
	if changed > 0 {
		client.appHandler.NotificationsChanged()
	}
	return nil
}

// DismissNotification takes a notification off the list for good. Its row is
// kept for as long as its cause holds, so the next pass does not bring it
// back. Signals ClientHandler.NotificationsChanged when anything changed.
func (client *Client) DismissNotification(id string) error {
	u, err := uuid.Parse(id)
	if err != nil {
		return fmt.Errorf("invalid notification id %q: %w", id, err)
	}
	changed, err := client.notificationStore().Dismiss(datatypes.UUID(u), client.now().Unix())
	if err != nil {
		return fmt.Errorf("failed to dismiss notification: %w", err)
	}
	if changed > 0 {
		client.appHandler.NotificationsChanged()
	}
	return nil
}

// now is the wallet's clock for expiry: time.Now, unless a test set another.
func (client *Client) now() time.Time {
	if client.clock != nil {
		return client.clock()
	}
	return time.Now()
}
