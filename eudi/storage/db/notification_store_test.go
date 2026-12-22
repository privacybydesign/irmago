package db

import (
	"testing"

	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/eudi/storage/db/sqlcipher"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func newTestNotificationStore(t *testing.T) NotificationStore {
	t.Helper()
	d, err := gorm.Open(sqlcipher.Dialector{Connector: sqlcipher.NewConnector(":memory:", []byte("super-secret-key-123"))}, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, d.AutoMigrate(&models.Notification{}))
	return NewNotificationStore(d)
}

func testNotification(kind models.NotificationKind, hash, occurrence string, at int64) models.Notification {
	return models.Notification{
		ID:         datatypes.NewUUIDv4(),
		Kind:       kind,
		CardHash:   hash,
		Occurrence: occurrence,
		OccurredAt: at,
	}
}

func Test_NotificationStore_ListsNewestFirst(t *testing.T) {
	store := newTestNotificationStore(t)
	older := testNotification(models.NotificationCredentialRevoked, "a", "", 100)
	newer := testNotification(models.NotificationCredentialExpired, "b", "200", 200)
	require.NoError(t, store.Apply([]models.Notification{older, newer}, nil))

	rows, err := store.List()
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, newer.ID, rows[0].ID)
	require.Equal(t, older.ID, rows[1].ID)
	require.Nil(t, rows[0].ReadAt)
	require.Nil(t, rows[0].DismissedAt)
}

func Test_NotificationStore_OneRowPerIdentity(t *testing.T) {
	store := newTestNotificationStore(t)
	require.NoError(t, store.Apply([]models.Notification{
		testNotification(models.NotificationCredentialExpired, "a", "200", 200),
	}, nil))

	require.Error(t, store.Apply([]models.Notification{
		testNotification(models.NotificationCredentialExpired, "a", "200", 200),
	}, nil), "the same kind, card and occurrence is the same notification")

	require.NoError(t, store.Apply([]models.Notification{
		testNotification(models.NotificationCredentialExpired, "a", "900", 900),
	}, nil), "a new expiry date is a new notification")
}

func Test_NotificationStore_ApplyIsAllOrNothing(t *testing.T) {
	store := newTestNotificationStore(t)
	existing := testNotification(models.NotificationCredentialRevoked, "a", "", 100)
	require.NoError(t, store.Apply([]models.Notification{existing}, nil))

	// The insert clashes with a row that is not being deleted, so the delete
	// in the same call must not stick either.
	other := testNotification(models.NotificationCredentialRevoked, "b", "", 100)
	require.NoError(t, store.Apply([]models.Notification{other}, nil))
	require.Error(t, store.Apply(
		[]models.Notification{testNotification(models.NotificationCredentialRevoked, "b", "", 300)},
		[]datatypes.UUID{existing.ID},
	))

	rows, err := store.List()
	require.NoError(t, err)
	require.Len(t, rows, 2)
}

func Test_NotificationStore_ReplacesARowOfTheSameIdentity(t *testing.T) {
	store := newTestNotificationStore(t)
	old := testNotification(models.NotificationCredentialRevoked, "a", "", 100)
	require.NoError(t, store.Apply([]models.Notification{old}, nil))

	fresh := testNotification(models.NotificationCredentialRevoked, "a", "", 300)
	require.NoError(t, store.Apply([]models.Notification{fresh}, []datatypes.UUID{old.ID}))

	rows, err := store.List()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, fresh.ID, rows[0].ID)
}

func Test_NotificationStore_MarkReadKeepsTheFirstTime(t *testing.T) {
	store := newTestNotificationStore(t)
	a := testNotification(models.NotificationCredentialRevoked, "a", "", 100)
	b := testNotification(models.NotificationCredentialRevoked, "b", "", 100)
	require.NoError(t, store.Apply([]models.Notification{a, b}, nil))

	n, err := store.MarkRead([]datatypes.UUID{a.ID}, 500)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	n, err = store.MarkRead([]datatypes.UUID{a.ID, b.ID}, 900)
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "only the one that was still unread changes")

	rows, err := store.List()
	require.NoError(t, err)
	byID := map[datatypes.UUID]models.Notification{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	require.EqualValues(t, 500, *byID[a.ID].ReadAt)
	require.EqualValues(t, 900, *byID[b.ID].ReadAt)
}

func Test_NotificationStore_DismissAlsoReads(t *testing.T) {
	store := newTestNotificationStore(t)
	a := testNotification(models.NotificationCredentialRevoked, "a", "", 100)
	require.NoError(t, store.Apply([]models.Notification{a}, nil))

	n, err := store.Dismiss(a.ID, 700)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	n, err = store.Dismiss(a.ID, 800)
	require.NoError(t, err)
	require.Zero(t, n, "dismissing twice changes nothing")

	n, err = store.Dismiss(datatypes.NewUUIDv4(), 800)
	require.NoError(t, err)
	require.Zero(t, n)

	rows, err := store.List()
	require.NoError(t, err)
	require.Len(t, rows, 1, "a dismissed row stays in the table")
	require.EqualValues(t, 700, *rows[0].DismissedAt)
	require.EqualValues(t, 700, *rows[0].ReadAt)
}
