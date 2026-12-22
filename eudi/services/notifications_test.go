package services

import (
	"testing"
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/storage/db"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/eudi/storage/db/sqlcipher"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

var notificationsNow = time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)

func newNotificationStoreForTest(t *testing.T) db.NotificationStore {
	t.Helper()
	d, err := gorm.Open(sqlcipher.Dialector{Connector: sqlcipher.NewConnector(":memory:", []byte("test-key-123"))}, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, d.AutoMigrate(&models.Notification{}))
	return db.NewNotificationStore(d)
}

// card returns a card that expires the given time after notificationsNow
// (before it when negative) and was issued a year before that.
func card(hash string, expiresIn time.Duration) *clientmodels.Credential {
	expiry := notificationsNow.Add(expiresIn)
	e, i := expiry.Unix(), expiry.AddDate(-1, 0, 0).Unix()
	return &clientmodels.Credential{Hash: hash, ExpiryDate: &e, IssuanceDate: &i}
}

func revoked(c *clientmodels.Credential) *clientmodels.Credential {
	c.Revoked = true
	return c
}

func reconcile(t *testing.T, store db.NotificationStore, now time.Time, creds ...*clientmodels.Credential) NotificationChanges {
	t.Helper()
	changes, err := ReconcileNotifications(store, creds, false, now)
	require.NoError(t, err)
	return changes
}

func listNotifications(t *testing.T, store db.NotificationStore) []models.Notification {
	t.Helper()
	rows, err := store.List()
	require.NoError(t, err)
	return rows
}

const day = 24 * time.Hour

func TestReconcileNotificationsEachKind(t *testing.T) {
	store := newNotificationStoreForTest(t)
	valid := card("valid", 100*day)
	soon := card("soon", 3*day)
	expired := card("expired", -2*day)
	gone := revoked(card("revoked", 100*day))

	changes := reconcile(t, store, notificationsNow, valid, soon, expired, gone)
	require.Equal(t, 3, changes.Inserted)
	require.Zero(t, changes.Deleted)
	require.True(t, changes.CrossedExpiryLine)

	byHash := map[string]models.Notification{}
	for _, row := range listNotifications(t, store) {
		byHash[row.CardHash] = row
		require.Nil(t, row.ReadAt, "a new notification is unread")
		require.Nil(t, row.DismissedAt)
	}
	require.Len(t, byHash, 3)
	require.NotContains(t, byHash, "valid")

	require.Equal(t, models.NotificationCredentialExpiringSoon, byHash["soon"].Kind)
	require.Equal(t, notificationsNow.Add(3*day-clientmodels.ExpiringSoonWindow).Unix(), byHash["soon"].OccurredAt,
		"expiring soon happened when the window opened, not when the pass ran")

	require.Equal(t, models.NotificationCredentialExpired, byHash["expired"].Kind)
	require.Equal(t, *expired.ExpiryDate, byHash["expired"].OccurredAt, "expired happened on the expiry date")

	require.Equal(t, models.NotificationCredentialRevoked, byHash["revoked"].Kind)
	require.Empty(t, byHash["revoked"].Occurrence)
	require.Equal(t, notificationsNow.Unix(), byHash["revoked"].OccurredAt)
}

func TestReconcileNotificationsRevokedWinsOverExpiry(t *testing.T) {
	for name, c := range map[string]*clientmodels.Credential{
		"expired":       revoked(card("a", -2*day)),
		"expiring soon": revoked(card("a", 3*day)),
	} {
		t.Run(name, func(t *testing.T) {
			store := newNotificationStoreForTest(t)
			changes := reconcile(t, store, notificationsNow, c)
			require.Equal(t, 1, changes.Inserted)
			require.False(t, changes.CrossedExpiryLine, "a revocation is not an expiry line")

			rows := listNotifications(t, store)
			require.Len(t, rows, 1, "one notification per card")
			require.Equal(t, models.NotificationCredentialRevoked, rows[0].Kind)
		})
	}
}

func TestReconcileNotificationsSecondPassIsSilent(t *testing.T) {
	store := newNotificationStoreForTest(t)
	creds := []*clientmodels.Credential{card("soon", 3*day), revoked(card("revoked", 100*day))}

	require.True(t, reconcile(t, store, notificationsNow, creds...).Changed())
	before := listNotifications(t, store)

	changes := reconcile(t, store, notificationsNow.Add(time.Minute), creds...)
	require.False(t, changes.Changed())
	require.False(t, changes.CrossedExpiryLine)
	require.Equal(t, before, listNotifications(t, store), "rows that still apply are not touched")
}

func TestReconcileNotificationsExpiredReplacesExpiringSoon(t *testing.T) {
	store := newNotificationStoreForTest(t)
	c := card("a", 3*day)
	reconcile(t, store, notificationsNow, c)

	soon := listNotifications(t, store)[0]
	_, err := store.Dismiss(soon.ID, notificationsNow.Unix())
	require.NoError(t, err)

	changes := reconcile(t, store, notificationsNow.Add(4*day), c)
	require.Equal(t, 1, changes.Inserted)
	require.Equal(t, 1, changes.Deleted)
	require.True(t, changes.CrossedExpiryLine)

	rows := listNotifications(t, store)
	require.Len(t, rows, 1)
	require.Equal(t, models.NotificationCredentialExpired, rows[0].Kind)
	require.Nil(t, rows[0].ReadAt, "the expiry is news, whatever was done with the warning")
	require.Nil(t, rows[0].DismissedAt)
}

func TestReconcileNotificationsRowGoesWithItsCause(t *testing.T) {
	t.Run("the card is removed", func(t *testing.T) {
		store := newNotificationStoreForTest(t)
		reconcile(t, store, notificationsNow, card("a", -2*day))

		changes := reconcile(t, store, notificationsNow)
		require.Equal(t, 1, changes.Deleted)
		require.Empty(t, listNotifications(t, store))
	})

	t.Run("the card is renewed", func(t *testing.T) {
		store := newNotificationStoreForTest(t)
		reconcile(t, store, notificationsNow, card("a", 3*day))

		// Same values, so the same hash, with a new expiry date.
		changes := reconcile(t, store, notificationsNow, card("a", 365*day))
		require.Equal(t, 1, changes.Deleted)
		require.Zero(t, changes.Inserted)
		require.Empty(t, listNotifications(t, store))
	})

	t.Run("the card is no longer revoked", func(t *testing.T) {
		store := newNotificationStoreForTest(t)
		reconcile(t, store, notificationsNow, revoked(card("a", 100*day)))

		changes := reconcile(t, store, notificationsNow, card("a", 100*day))
		require.Equal(t, 1, changes.Deleted)
		require.Empty(t, listNotifications(t, store))
	})
}

func TestReconcileNotificationsDismissedRowStays(t *testing.T) {
	store := newNotificationStoreForTest(t)
	c := card("a", -2*day)
	reconcile(t, store, notificationsNow, c)

	row := listNotifications(t, store)[0]
	_, err := store.Dismiss(row.ID, notificationsNow.Unix())
	require.NoError(t, err)

	for i := 1; i <= 3; i++ {
		changes := reconcile(t, store, notificationsNow.Add(time.Duration(i)*day), c)
		require.False(t, changes.Changed(), "a dismissed notification is not brought back")
	}
	rows := listNotifications(t, store)
	require.Len(t, rows, 1)
	require.Equal(t, row.ID, rows[0].ID)
	require.NotNil(t, rows[0].DismissedAt)
}

// The card hash does not cover the validity, so a renewed card keeps its hash.
// A dismissal of last year's warning must not swallow this year's, even when
// no pass ran while the renewed card was valid for long.
func TestReconcileNotificationsRenewedCardGetsAFreshOne(t *testing.T) {
	store := newNotificationStoreForTest(t)
	reconcile(t, store, notificationsNow, card("a", 3*day))
	old := listNotifications(t, store)[0]
	_, err := store.Dismiss(old.ID, notificationsNow.Unix())
	require.NoError(t, err)

	// A year on: the card was renewed in between and nears its new end. The
	// old row is still there.
	later := notificationsNow.AddDate(1, 0, 0)
	renewedExpiry := later.Add(2 * day).Unix()
	issued := later.AddDate(-1, 0, 0).Unix()
	renewed := &clientmodels.Credential{Hash: "a", ExpiryDate: &renewedExpiry, IssuanceDate: &issued}

	changes := reconcile(t, store, later, renewed)
	require.Equal(t, 1, changes.Inserted)
	require.Equal(t, 1, changes.Deleted)

	rows := listNotifications(t, store)
	require.Len(t, rows, 1)
	require.NotEqual(t, old.ID, rows[0].ID)
	require.Equal(t, models.NotificationCredentialExpiringSoon, rows[0].Kind)
	require.Nil(t, rows[0].DismissedAt)
	require.Nil(t, rows[0].ReadAt)
}

func TestReconcileNotificationsUnreadableCardsKeepTheirRows(t *testing.T) {
	store := newNotificationStoreForTest(t)
	reconcile(t, store, notificationsNow, card("a", -2*day), card("b", 3*day))
	for _, row := range listNotifications(t, store) {
		_, err := store.Dismiss(row.ID, notificationsNow.Unix())
		require.NoError(t, err)
	}

	// Card a cannot be read this time; card b can, and was renewed.
	changes, err := ReconcileNotifications(store, []*clientmodels.Credential{card("b", 365*day)}, true, notificationsNow)
	require.NoError(t, err)
	require.Equal(t, 1, changes.Deleted, "a readable card's row still follows its cause")

	rows := listNotifications(t, store)
	require.Len(t, rows, 1)
	require.Equal(t, "a", rows[0].CardHash)
	require.NotNil(t, rows[0].DismissedAt, "the dismissal outlives the card being unreadable")

	// Readable again: nothing to do, and nothing comes back.
	require.False(t, reconcile(t, store, notificationsNow, card("a", -2*day), card("b", 365*day)).Changed())
}

func TestReconcileNotificationsLeavesOneOffKindsAlone(t *testing.T) {
	store := newNotificationStoreForTest(t)
	oneOff := models.Notification{
		ID:         [16]byte{1},
		Kind:       "something_that_is_gone",
		CardHash:   "nowhere",
		OccurredAt: notificationsNow.Unix(),
	}
	require.NoError(t, store.Apply([]models.Notification{oneOff}, nil))

	require.False(t, reconcile(t, store, notificationsNow).Changed())
	require.Len(t, listNotifications(t, store), 1)
}

func TestReconcileNotificationsCardWithoutExpiry(t *testing.T) {
	store := newNotificationStoreForTest(t)
	zero := int64(0)
	require.False(t, reconcile(t, store, notificationsNow,
		&clientmodels.Credential{Hash: "nil"},
		&clientmodels.Credential{Hash: "zero", ExpiryDate: &zero},
	).Changed())
}
