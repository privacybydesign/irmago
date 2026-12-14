package sessiontest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/privacybydesign/irmago/client"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/stretchr/testify/require"
)

// After a key cutover, the wallet shows the cards that verifiers now refuse as revoked.
// It works this out from the scheme each time, so it also follows a scheme update that takes
// the cutover back.
func TestIssuerKeyCutoverShownAsRevoked(t *testing.T) {
	testdata := test.FindTestdataFolder(t)
	conf := irmaServerConfWithSdJwtEnabled(t)
	conf.SchemesPath, conf.IssuerPrivateKeysPath = copyServerSchemesAndKeys(t, testdata)
	irmaServer := StartIrmaServer(t, conf)
	defer irmaServer.Stop()

	c, handler := createClientWithoutKeyshareEnrollment(t, nil)
	defer c.Close()

	// The old student card comes with SD-JWT copies. The card of another issuer does not.
	oldCard := getIssuanceRequest(false)
	oldCard.Credentials[0].Attributes["studentID"] = "s0000001"
	oldCard.Credentials[0].SdJwtBatchSize = 5
	issueOverClient(t, irmaServer, c, handler, 1, oldCard)
	issueOverClient(t, irmaServer, c, handler, 2, getNameIssuanceRequest())
	fullName := "irma-demo.MijnOverheid.fullName"

	cards := credentialsByStudentID(t, c)
	require.Len(t, cards, 1)
	old := cards["s0000001"]
	require.NotNil(t, old)
	require.Contains(t, old.CredentialInstanceIds, clientmodels.Format_SdJwtVc)
	sdJwtCount := *old.BatchInstanceCountsRemaining[clientmodels.Format_SdJwtVc]
	requireNotRevoked(t, old)
	requireNotRevoked(t, credentialById(t, c, fullName))
	requireStudentCardOptions(t, irmaServer, c, handler, 3, map[string]bool{"s0000001": false})

	// The cutover reaches the wallet and the server.
	scheme := publishScheme(t, testdata, "irma-demo")
	newPrivateKey := scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, c.GetIrmaConfiguration(), irmaServer.conf.IrmaConfiguration)
	require.NoError(t, os.WriteFile(filepath.Join(conf.IssuerPrivateKeysPath, "irma-demo.RU.3.xml"), newPrivateKey, 0600))

	// The old card is now shown as revoked, in the list and as an option to disclose. Its
	// SD-JWT copies are still there: they do not depend on the idemix key.
	old = credentialsByStudentID(t, c)["s0000001"]
	require.True(t, old.Revoked)
	require.Equal(t, sdJwtCount, *old.BatchInstanceCountsRemaining[clientmodels.Format_SdJwtVc])
	requireNotRevoked(t, credentialById(t, c, fullName))
	requireStudentCardOptions(t, irmaServer, c, handler, 4, map[string]bool{"s0000001": true})

	// A new card, signed with the new key, is not.
	issueOverClient(t, irmaServer, c, handler, 5, getIssuanceRequest(false))
	cards = credentialsByStudentID(t, c)
	require.Len(t, cards, 2)
	require.True(t, cards["s0000001"].Revoked)
	requireNotRevoked(t, cards["s1234567"])
	requireStudentCardOptions(t, irmaServer, c, handler, 6, map[string]bool{"s0000001": true, "s1234567": false})

	// The issuer takes the cutover back. The old card is no longer shown as revoked.
	scheme.restoreKeys(t, testdata, "RU")
	scheme.sign(t)
	scheme.updateTo(t, c.GetIrmaConfiguration())
	cards = credentialsByStudentID(t, c)
	requireNotRevoked(t, cards["s0000001"])
	requireNotRevoked(t, cards["s1234567"])
}

// issueOverClient issues the request to the wallet and waits until it succeeded.
func issueOverClient(t *testing.T, irmaServer *IrmaServer, c *client.Client, handler *MockSessionHandler, sessionID int, request *irma.IssuanceRequest) {
	issue(t, irmaServer, c, handler, sessionID, request)
	session := awaitSessionState(t, handler)
	requireSessionState(t, session, sessionID, clientmodels.Type_Issuance, clientmodels.Status_Success)
}

func requireNotRevoked(t *testing.T, cred *clientmodels.Credential) {
	t.Helper()
	require.NotNil(t, cred)
	require.False(t, cred.Revoked)
}

func credentialById(t *testing.T, c *client.Client, id string) *clientmodels.Credential {
	creds, _, err := c.GetCredentials()
	require.NoError(t, err)
	return findCredentialById(creds, id)
}

// credentialsByStudentID returns the student cards in the credential list, by student ID.
func credentialsByStudentID(t *testing.T, c *client.Client) map[string]*clientmodels.Credential {
	creds, _, err := c.GetCredentials()
	require.NoError(t, err)
	result := map[string]*clientmodels.Credential{}
	for _, cred := range creds {
		if cred.CredentialId != cutoverCredID.String() {
			continue
		}
		id := findAttr(cred.Attributes, "studentID")
		require.NotNil(t, id)
		result[*id.Value.String] = cred
	}
	return result
}

// requireStudentCardOptions starts a disclosure session for the student ID, checks which
// student cards the wallet offers and whether each is marked as revoked,
// and then denies the session.
// The app gets the scheme configuration of the wallet as JSON. That must keep working now that
// the wallet listens for scheme updates.
func TestWalletConfigurationEncodesAsJSON(t *testing.T) {
	c, _ := createClientWithoutKeyshareEnrollment(t, nil)
	defer c.Close()

	conf := c.GetIrmaConfiguration()
	require.NotEmpty(t, conf.UpdateListeners)
	_, err := json.Marshal(*conf)
	require.NoError(t, err)
}

// The same, in two scheme updates, as the app sees it. The issuer first only adds a new key and
// issues a card with it. Only after that it withdraws the old keys. The wallet then shows the
// old card as revoked, and not the card that was issued in between.
func TestIssuerKeyCutoverInTwoStepsShownAsRevoked(t *testing.T) {
	testdata := test.FindTestdataFolder(t)
	conf := IrmaServerConfiguration()
	conf.SchemesPath, conf.IssuerPrivateKeysPath = copyServerSchemesAndKeys(t, testdata)
	irmaServer := StartIrmaServer(t, conf)
	defer irmaServer.Stop()

	c, handler := createClientWithoutKeyshareEnrollment(t, nil)
	defer c.Close()

	// A card under an old key.
	oldCard := getIssuanceRequest(false)
	oldCard.Credentials[0].Attributes["studentID"] = "s0000001"
	issueOverClient(t, irmaServer, c, handler, 1, oldCard)

	// Step one: the scheme gets a new key. Nothing is withdrawn.
	scheme := publishScheme(t, testdata, "irma-demo")
	newPrivateKey := scheme.addKey(t, "RU", cutoverNewCounter)
	scheme.sign(t)
	scheme.updateTo(t, c.GetIrmaConfiguration(), irmaServer.conf.IrmaConfiguration)
	require.NoError(t, os.WriteFile(filepath.Join(conf.IssuerPrivateKeysPath, "irma-demo.RU.3.xml"), newPrivateKey, 0600))

	// In between, the server issues a card with the new key. Both cards are fine.
	issueOverClient(t, irmaServer, c, handler, 2, getIssuanceRequest(false))
	cards := credentialsByStudentID(t, c)
	require.Len(t, cards, 2)
	requireNotRevoked(t, cards["s0000001"])
	requireNotRevoked(t, cards["s1234567"])
	requireStudentCardOptions(t, irmaServer, c, handler, 3, map[string]bool{"s0000001": false, "s1234567": false})

	// Step two: the old keys are withdrawn. Only the old card is shown as revoked.
	scheme.expireKeys(t, "RU", 0, 1, 2)
	scheme.sign(t)
	scheme.updateTo(t, c.GetIrmaConfiguration(), irmaServer.conf.IrmaConfiguration)
	requireCutOverKeys(t, c.GetIrmaConfiguration(), cutoverIssuerID, cutoverNewCounter)
	cards = credentialsByStudentID(t, c)
	require.Len(t, cards, 2)
	require.True(t, cards["s0000001"].Revoked)
	requireNotRevoked(t, cards["s1234567"])
	requireStudentCardOptions(t, irmaServer, c, handler, 4, map[string]bool{"s0000001": true, "s1234567": false})
}

func requireStudentCardOptions(t *testing.T, irmaServer *IrmaServer, c *client.Client, handler *MockSessionHandler, sessionID int, expected map[string]bool) {
	t.Helper()
	c.NewSession(sessionID, startSameDeviceIrmaSessionAtServer(t, irmaServer, getDisclosureRequest(cutoverStudentID)))
	session := awaitSessionState(t, handler)
	requireSessionState(t, session, sessionID, clientmodels.Type_Disclosure, clientmodels.Status_RequestPermission)
	require.NotNil(t, session.DisclosurePlan)
	require.Len(t, session.DisclosurePlan.DisclosureChoicesOverview, 1)

	offered := map[string]bool{}
	for _, bundle := range session.DisclosurePlan.DisclosureChoicesOverview[0].OwnedOptions {
		require.Len(t, bundle.Credentials, 1)
		option := bundle.Credentials[0]
		require.Equal(t, clientmodels.Format_Idemix, option.Format)
		id := findAttr(option.Attributes, "studentID")
		require.NotNil(t, id)
		offered[*id.Value.String] = option.Revoked
	}
	require.Equal(t, expected, offered)

	denyPermission(t, c, sessionID)
	session = awaitSessionState(t, handler)
	require.Equal(t, sessionID, session.Id)
	require.NotEqual(t, clientmodels.Status_Success, session.Status)
}

// A scheme update tells the app to read its credentials again, because the update can change
// what the app shows for them, such as whether the issuer withdrew the key that signed them.
// Checking for updates when nothing changed stays silent.
func TestSchemeUpdateSignalsCredentialsChanged(t *testing.T) {
	testdata := test.FindTestdataFolder(t)
	c, clientHandler, _ := instantiateClient(t, nil, "en")
	defer c.Close()

	scheme := publishScheme(t, testdata, "irma-demo")
	scheme.cutOver(t, "RU", cutoverNewCounter)
	before := clientHandler.CredentialsChangedCount()
	scheme.updateTo(t, c.GetIrmaConfiguration())
	require.Equal(t, before+1, clientHandler.CredentialsChangedCount())

	// The wallet already has this version of the scheme.
	scheme.updateTo(t, c.GetIrmaConfiguration())
	require.Equal(t, before+1, clientHandler.CredentialsChangedCount())
}
