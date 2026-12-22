package client

import (
	"context"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/credentials/statuslist"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/internal/testhelpers"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

// seedExpiringBatch stores a single-instance SD-JWT VC that expires at the
// given moment and has no status list.
func seedExpiringBatch(t *testing.T, c *Client, hash string, expires time.Time) {
	t.Helper()

	iss := "https://issuer.example.com"
	require.NoError(t, c.eudiStorage.Db().Create(&models.SdJwtVcBatch{
		IssuerIdentifier:           iss,
		CredentialIssuerIdentifier: iss,
		VerifiableCredentialType:   "https://vct.example/x",
		Format:                     models.CredentialFormatSdJwtVc,
		Hash:                       hash,
		ProcessedSdJwtPayload:      datatypes.JSON(`{"sub":"u"}`),
		IssuedAt:                   datatypes.NullTime{V: expires.AddDate(-1, 0, 0), Valid: true},
		ExpiresAt:                  datatypes.NullTime{V: expires, Valid: true},
		BatchSize:                  1,
		RemainingCount:             1,
		Instances:                  []models.SdJwtVcBatchInstance{{RawCredential: []byte("raw")}},
	}).Error)
}

func newClientForNotifications(t *testing.T) (*Client, *testhelpers.TestClientHandler, *time.Time) {
	t.Helper()
	c, handler := newClientForStatusRefresh(t, statuslist.NewTestStatusListSigner(t))
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	c.clock = func() time.Time { return now }
	return c, handler, &now
}

func notifications(t *testing.T, c *Client) []clientmodels.Notification {
	t.Helper()
	list, err := c.GetNotifications()
	require.NoError(t, err)
	return list
}

// TestCredentialsCarryExpiryFlags pins the two fields the card's look follows:
// worked out against the wallet's clock each time the cards are read.
func TestCredentialsCarryExpiryFlags(t *testing.T) {
	c, _, now := newClientForNotifications(t)
	seedExpiringBatch(t, c, "h1", now.Add(3*24*time.Hour))

	read := func() *clientmodels.Credential {
		creds, _, err := c.GetCredentials()
		require.NoError(t, err)
		require.Len(t, creds, 1)
		return creds[0]
	}

	*now = now.Add(-30 * 24 * time.Hour)
	require.False(t, read().ExpiresSoon)
	require.False(t, read().Expired)

	*now = now.Add(30 * 24 * time.Hour)
	require.True(t, read().ExpiresSoon)
	require.False(t, read().Expired)

	*now = now.Add(4 * 24 * time.Hour)
	require.False(t, read().ExpiresSoon)
	require.True(t, read().Expired)
}

// TestReconcileNotificationsSignalsOnlyOnChange pins what a pass tells the app:
// both signals when a card crosses an expiry line, nothing when it finds the
// table already right.
func TestReconcileNotificationsSignalsOnlyOnChange(t *testing.T) {
	c, handler, now := newClientForNotifications(t)
	seedExpiringBatch(t, c, "h1", now.Add(30*24*time.Hour))

	require.NoError(t, c.ReconcileNotifications())
	require.Zero(t, handler.NotificationsChangedCount(), "a valid card has nothing to say")
	require.Zero(t, handler.CredentialsChangedCount())
	require.Empty(t, notifications(t, c))

	// The card enters its last week while the wallet is open.
	*now = now.Add(25 * 24 * time.Hour)
	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 1, handler.NotificationsChangedCount())
	require.Equal(t, 1, handler.CredentialsChangedCount(), "the card's look changed with it")

	list := notifications(t, c)
	require.Len(t, list, 1)
	require.Equal(t, "credential_expiring_soon", list[0].Kind)
	require.False(t, list[0].Read)
	require.Equal(t, "h1", list[0].Credential.Hash)
	require.Equal(t, "https://vct.example/x", list[0].Credential.CredentialId)

	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 1, handler.NotificationsChangedCount(), "a second pass is silent")
	require.Equal(t, 1, handler.CredentialsChangedCount())

	// And it expires: the warning makes way for the news.
	*now = now.Add(10 * 24 * time.Hour)
	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 2, handler.NotificationsChangedCount())
	require.Equal(t, 2, handler.CredentialsChangedCount())

	list = notifications(t, c)
	require.Len(t, list, 1)
	require.Equal(t, "credential_expired", list[0].Kind)
}

// TestRevocationBecomesANotification pins the trigger the wallet pulls itself:
// the status sweep finds a revocation, tells the app its cards changed, and the
// notification is there without the app asking for a pass.
func TestRevocationBecomesANotification(t *testing.T) {
	signer := statuslist.NewTestStatusListSigner(t)
	srv := statuslist.NewTestStatusListServerWithToken(t, signer, statuslist.TestStatusListOpts{
		Issuer:   "https://issuer.example",
		Bits:     1,
		Statuses: map[uint64]uint8{7: 0},
	})
	c, handler := newClientForStatusRefresh(t, signer)
	seedStatusBearingBatch(t, c.eudiStorage.Db(), "h1", srv.URL(), 7)

	require.NoError(t, c.RefreshStatuses(context.Background()))
	require.Zero(t, handler.NotificationsChangedCount())

	srv.ServeJWT(t, signer, statuslist.TestStatusListOpts{
		Issuer:   "https://issuer.example",
		Bits:     1,
		Statuses: map[uint64]uint8{7: 1},
	})
	require.NoError(t, c.RefreshStatuses(context.Background()))
	require.Equal(t, 1, handler.CredentialsChangedCount(), "the pass adds no second cards signal")
	require.Equal(t, 1, handler.NotificationsChangedCount())

	list := notifications(t, c)
	require.Len(t, list, 1)
	require.Equal(t, "credential_revoked", list[0].Kind)

	// The sweep re-confirms; nothing more is said.
	require.NoError(t, c.RefreshStatuses(context.Background()))
	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 1, handler.NotificationsChangedCount())
}

func TestMarkReadAndDismiss(t *testing.T) {
	c, handler, now := newClientForNotifications(t)
	seedExpiringBatch(t, c, "h1", now.Add(-24*time.Hour))
	seedExpiringBatch(t, c, "h2", now.Add(-48*time.Hour))
	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 1, handler.NotificationsChangedCount())

	list := notifications(t, c)
	require.Len(t, list, 2)
	require.Equal(t, "h1", list[0].Credential.Hash, "newest first: h1 expired last")

	require.NoError(t, c.MarkNotificationsRead([]string{list[0].Id}))
	require.Equal(t, 2, handler.NotificationsChangedCount())
	require.NoError(t, c.MarkNotificationsRead([]string{list[0].Id}))
	require.Equal(t, 2, handler.NotificationsChangedCount(), "reading twice changes nothing")

	list = notifications(t, c)
	require.True(t, list[0].Read)
	require.False(t, list[1].Read)

	require.NoError(t, c.DismissNotification(list[1].Id))
	require.Equal(t, 3, handler.NotificationsChangedCount())

	list = notifications(t, c)
	require.Len(t, list, 1, "a dismissed notification is not handed to the app")
	require.Equal(t, "h1", list[0].Credential.Hash)

	// The cause still holds, so further passes leave the dismissal alone.
	*now = now.Add(24 * time.Hour)
	require.NoError(t, c.ReconcileNotifications())
	require.Equal(t, 3, handler.NotificationsChangedCount())
	require.Len(t, notifications(t, c), 1)

	require.Error(t, c.MarkNotificationsRead([]string{"not-an-id"}))
	require.Error(t, c.DismissNotification("not-an-id"))
}

// TestDeletingACardRemovesItsNotification pins the silent trigger: the app
// drives a deletion itself, so the wallet runs the pass without being asked.
func TestDeletingACardRemovesItsNotification(t *testing.T) {
	c, handler, now := newClientForNotifications(t)
	seedExpiringBatch(t, c, "h1", now.Add(-24*time.Hour))
	require.NoError(t, c.ReconcileNotifications())
	require.Len(t, notifications(t, c), 1)

	require.NoError(t, c.RemoveCredentialsByHash(map[clientmodels.CredentialFormat]string{
		clientmodels.Format_SdJwtVc: "h1",
	}))
	require.Empty(t, notifications(t, c))
	require.Equal(t, 2, handler.NotificationsChangedCount())
}

// TestRemoveStorageClearsNotifications pins that "delete all data" leaves no
// notification behind, dismissed ones included.
func TestRemoveStorageClearsNotifications(t *testing.T) {
	c, _, now := newClientForNotifications(t)
	seedExpiringBatch(t, c, "h1", now.Add(-24*time.Hour))
	require.NoError(t, c.ReconcileNotifications())
	require.Len(t, notifications(t, c), 1)

	require.NoError(t, c.eudiStorage.RemoveAll())

	rows, err := c.notificationStore().List()
	require.NoError(t, err)
	require.Empty(t, rows)
}
