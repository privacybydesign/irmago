package models_test

import (
	"testing"

	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/stretchr/testify/require"
)

// TestNotificationSchema pins the table the app's notifications live in: its
// columns, and the unique index that makes "this notification already exists"
// a question the database answers.
func TestNotificationSchema(t *testing.T) {
	d := openHolderDB(t)
	require.NoError(t, d.AutoMigrate(&models.Notification{}))
	// A second run must find nothing to change.
	require.NoError(t, d.AutoMigrate(&models.Notification{}))

	columnTypes, err := d.Migrator().ColumnTypes(&models.Notification{})
	require.NoError(t, err)
	var columns []string
	for _, c := range columnTypes {
		columns = append(columns, c.Name())
	}
	require.ElementsMatch(t, []string{
		"id", "kind", "card_hash", "occurrence", "occurred_at", "read_at", "dismissed_at", "payload",
	}, columns)

	require.True(t, d.Migrator().HasIndex(&models.Notification{}, "idx_notification_identity"))
}

func TestEveryNotificationKindIsStanding(t *testing.T) {
	for _, kind := range []models.NotificationKind{
		models.NotificationCredentialRevoked,
		models.NotificationCredentialExpired,
		models.NotificationCredentialExpiringSoon,
	} {
		require.True(t, kind.Standing(), string(kind))
	}
	require.False(t, models.NotificationKind("something_else").Standing())
}
