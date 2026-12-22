package services

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/storage/db"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"gorm.io/datatypes"
)

// NotificationChanges is what a reconcile pass did to the notifications.
type NotificationChanges struct {
	Inserted int
	Deleted  int
	// CrossedExpiryLine says a notification of an expiry kind was inserted: a
	// card became expiring soon or expired since the last pass, so the card
	// the app shows changed too.
	CrossedExpiryLine bool
}

// Changed reports whether the pass changed the table at all.
func (c NotificationChanges) Changed() bool { return c.Inserted > 0 || c.Deleted > 0 }

type notificationIdentity struct {
	kind       models.NotificationKind
	cardHash   string
	occurrence string
}

// wantedNotification returns the one notification a card should have at the
// given moment, if any. A card has at most one: revoked goes before expired,
// expired before expiring soon.
func wantedNotification(cred *clientmodels.Credential, now time.Time) (models.Notification, bool) {
	if cred.Revoked {
		return models.Notification{
			Kind:       models.NotificationCredentialRevoked,
			CardHash:   cred.Hash,
			OccurredAt: now.Unix(),
		}, true
	}
	state, since := cred.ExpiryStateAt(now)
	var kind models.NotificationKind
	switch state {
	case clientmodels.ExpiryExpired:
		kind = models.NotificationCredentialExpired
	case clientmodels.ExpiryExpiringSoon:
		kind = models.NotificationCredentialExpiringSoon
	default:
		return models.Notification{}, false
	}
	return models.Notification{
		Kind:       kind,
		CardHash:   cred.Hash,
		Occurrence: strconv.FormatInt(*cred.ExpiryDate, 10),
		OccurredAt: since.Unix(),
	}, true
}

// ReconcileNotifications brings the standing notifications in step with the
// cards: it inserts the ones a card should have and has not, and deletes the
// ones whose cause is gone (the card was removed or renewed, or a worse state
// took over, as when an expiring card expires). A row that still applies is
// left as it is, so what the user did with it (read, dismissed) is kept.
//
// It is idempotent: a second pass over the same cards at the same moment
// changes nothing. That is what lets every trigger simply run it.
//
// someUnreadable says the wallet holds cards it could not read into creds.
// Their rows cannot be told from rows of removed cards, so while it is set no
// row is deleted for want of its card: a card that is unreadable for a while
// keeps its dismissal.
func ReconcileNotifications(
	store db.NotificationStore,
	creds []*clientmodels.Credential,
	someUnreadable bool,
	now time.Time,
) (NotificationChanges, error) {
	rows, err := store.List()
	if err != nil {
		return NotificationChanges{}, err
	}

	wanted := map[notificationIdentity]models.Notification{}
	held := map[string]struct{}{}
	for _, cred := range creds {
		held[cred.Hash] = struct{}{}
		if n, ok := wantedNotification(cred, now); ok {
			wanted[notificationIdentity{n.Kind, n.CardHash, n.Occurrence}] = n
		}
	}

	var deleteIDs []datatypes.UUID
	for _, row := range rows {
		if !row.Kind.Standing() {
			continue
		}
		id := notificationIdentity{row.Kind, row.CardHash, row.Occurrence}
		if _, ok := wanted[id]; ok {
			delete(wanted, id)
			continue
		}
		if _, ok := held[row.CardHash]; !ok && someUnreadable {
			continue
		}
		deleteIDs = append(deleteIDs, row.ID)
	}

	changes := NotificationChanges{Deleted: len(deleteIDs)}
	insert := make([]models.Notification, 0, len(wanted))
	for _, n := range wanted {
		n.ID = datatypes.NewUUIDv4()
		insert = append(insert, n)
		if n.Kind != models.NotificationCredentialRevoked {
			changes.CrossedExpiryLine = true
		}
	}
	// A map has no order; keep what is written the same from run to run.
	slices.SortFunc(insert, func(a, b models.Notification) int {
		return cmp.Or(cmp.Compare(a.CardHash, b.CardHash), cmp.Compare(a.Kind, b.Kind))
	})
	changes.Inserted = len(insert)

	if err := store.Apply(insert, deleteIDs); err != nil {
		return NotificationChanges{}, err
	}
	return changes, nil
}
