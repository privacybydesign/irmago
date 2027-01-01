package sessiontest

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/client/clientsettings"
	"github.com/privacybydesign/irmago/internal/testkeyshare"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/irmaclient"
	"github.com/privacybydesign/irmago/irma/server/irmaserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManualKeyshareSession(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()
	request := irma.NewSignatureRequest("I owe you everything", irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"))
	ms := createManualSessionHandler(t, nil)

	_, status := manualSessionHelper(t, nil, ms, request, request, false)
	require.Equal(t, irma.ProofStatusValid, status)
	_, status = manualSessionHelper(t, nil, ms, request, nil, false)
	require.Equal(t, irma.ProofStatusValid, status)
}

func TestIssuanceKeyshareSession(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()
	doIssuanceSession(t, true, nil, nil)
}

func TestKeyshareRegister(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()
	storage, client, handler := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	require.NoError(t, client.KeyshareRemoveAll())
	require.NoError(t, client.RemoveStorage())

	client.SetPreferences(clientsettings.Preferences{DeveloperMode: true})
	client.KeyshareEnroll(irma.NewSchemeManagerIdentifier("test"), nil, "12345", "en")
	require.NoError(t, <-handler.C)

	require.Len(t, client.CredentialInfoList(), 1)

	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()

	doSession(t, getIssuanceRequest(true), client, irmaServer, nil, nil, nil, nil)
	keyshareSessions(t, client, irmaServer)
}

func TestKeyshareAttributeRenewal(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()

	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()

	irmaserver.AllowIssuingExpiredCredentials = true
	defer func() {
		irmaserver.AllowIssuingExpiredCredentials = false
	}()

	// Make keyshare attribute invalid.
	invalidValidity := irma.Timestamp(time.Now())
	issuanceRequest := irma.NewIssuanceRequest([]*irma.CredentialRequest{
		{
			Validity:         &invalidValidity,
			CredentialTypeID: irma.NewCredentialTypeIdentifier("test.test.mijnirma"),
			Attributes:       map[string]string{"email": "testusername"},
		},
	})
	doSession(t, issuanceRequest, client, irmaServer, nil, nil, nil, nil)

	// Validate that keyshare attribute is invalid.
	disclosureRequest := getDisclosureRequest(irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"))
	result := doSession(t, disclosureRequest, client, irmaServer, nil, nil, nil, nil, optionUnsatisfiableRequest)
	// Session remains active when being unsatisfiable, so we have to close it manually.
	result.Dismisser.Dismiss()

	// Do a PIN verification. This should detect the invalid keyshare attribute and renew it.
	valid, _, _, err := client.KeyshareVerifyPin("12345", irma.NewSchemeManagerIdentifier("test"))
	require.NoError(t, err)
	require.True(t, valid)

	// Keyshare attribute should be valid again.
	doSession(t, disclosureRequest, client, irmaServer, nil, nil, nil, nil)
}

func TestKeyshareLinkedEmails(t *testing.T) {
	schemeID := irma.NewSchemeManagerIdentifier("test")
	keyshareServer := testkeyshare.StartKeyshareServerWithDB(t, logger, schemeID, 0)
	defer keyshareServer.Stop()
	c, _ := createClient(t)
	defer c.Close()

	expected := []irma.KeyshareLinkedEmail{{Email: "a@example.com"}, {Email: "b@example.com", DeleteInProgress: true}}
	other := []irma.KeyshareLinkedEmail{{Email: "other@example.com"}}
	linkedEmails := map[string][]irma.KeyshareLinkedEmail{"": other, "legacyuser": other, "testusername": other}
	// The remaining account is that of our client, with a username that the server chose
	for _, user := range keyshareServer.DB.DumpUsers() {
		if linkedEmails[user.Username] == nil {
			linkedEmails[user.Username] = expected
		}
	}
	keyshareServer.DB.Lock()
	keyshareServer.DB.LinkedEmails = linkedEmails
	keyshareServer.DB.Unlock()

	t.Run("WithToken", func(t *testing.T) {
		c.DeleteKeyshareTokens() // enrolling left one
		success, _, _, err := c.KeyshareVerifyPin("12345", schemeID)
		require.NoError(t, err)
		require.True(t, success)

		emails, err := c.KeyshareLinkedEmails(schemeID)
		require.NoError(t, err)
		require.Equal(t, expected, emails)
	})

	t.Run("WithoutToken", func(t *testing.T) {
		c.DeleteKeyshareTokens()
		emails, err := c.KeyshareLinkedEmails(schemeID)
		require.ErrorIs(t, err, irmaclient.ErrKeysharePinRequired)
		require.Empty(t, emails)

		// A wrong PIN gives no token
		success, _, _, err := c.KeyshareVerifyPin("54321", schemeID)
		require.NoError(t, err)
		require.False(t, success)
		emails, err = c.KeyshareLinkedEmails(schemeID)
		require.ErrorIs(t, err, irmaclient.ErrKeysharePinRequired)
		require.Empty(t, emails)
	})
}

// Use the existing keyshare enrollment and credentials
// in a keyshare session of each session type.
func TestKeyshareSessions(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()
	keyshareSessions(t, client, irmaServer)
}

func keyshareSessions(t *testing.T, client *irmaclient.IrmaClient, irmaServer *IrmaServer, options ...option) {
	id := irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")
	expiry := irma.Timestamp(irma.NewMetadataAttribute(0).Expiry())
	issuanceRequest := getCombinedIssuanceRequest(id)
	issuanceRequest.Credentials = append(issuanceRequest.Credentials,
		&irma.CredentialRequest{
			Validity:         &expiry,
			CredentialTypeID: irma.NewCredentialTypeIdentifier("test.test.mijnirma"),
			Attributes:       map[string]string{"email": "testusername"},
		},
	)
	doSession(t, issuanceRequest, client, irmaServer, nil, nil, nil, nil, options...)
	disclosureRequest := getDisclosureRequest(id)
	disclosureRequest.AddSingle(irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"), nil, nil)
	doSession(t, disclosureRequest, client, irmaServer, nil, nil, nil, nil, options...)

	sigRequest := getSigningRequest(id)
	sigRequest.AddSingle(irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"), nil, nil)
	doSession(t, sigRequest, client, irmaServer, nil, nil, nil, nil, options...)
}

func TestIssuanceCombinedMultiSchemeSession(t *testing.T) {
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()

	id := irma.NewAttributeTypeIdentifier("test.test.mijnirma.email")
	request := getCombinedIssuanceRequest(id)
	doSession(t, request, nil, irmaServer, nil, nil, nil, nil)

	id = irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")
	request = irma.NewIssuanceRequest([]*irma.CredentialRequest{
		{
			CredentialTypeID: irma.NewCredentialTypeIdentifier("test.test.mijnirma"),
			Attributes: map[string]string{
				"email": "example@example.com",
			},
		},
	}, id)
	doSession(t, request, nil, irmaServer, nil, nil, nil, nil)
}

func TestMultipleKeyshareServers(t *testing.T) {
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()
	keyshareServerTest := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServerTest.Stop()
	keyshareServerTest2 := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test2"), 0)
	defer keyshareServerTest2.Stop()

	storage, client, handler := parseStorage(t, optionNoSchemeAssets)
	defer client.Close()
	defer storage.Close()

	logs, err := client.LoadNewestLogs(20)
	require.NoError(t, err)
	logsAmount := len(logs)

	test2SchemeID := irma.NewSchemeManagerIdentifier("test2")
	client.KeyshareEnroll(test2SchemeID, nil, "12345", "en")
	require.NoError(t, <-handler.C)

	request := irma.NewDisclosureRequest(
		irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"),
		irma.NewAttributeTypeIdentifier("test2.test.mijnirma.email"),
	)
	doSession(t, request, client, irmaServer, nil, nil, nil, nil)

	logs, err = client.LoadNewestLogs(20)
	require.NoError(t, err)
	require.Len(t, logs, logsAmount+2)

	err = client.RemoveScheme(test2SchemeID)
	require.NoError(t, err)
	require.NotContains(t, client.Configuration.Snapshot().SchemeManagers, test2SchemeID)

	// Check whether all credentials and log entries being related to test2 are removed.
	logs, err = client.LoadNewestLogs(20)
	require.NoError(t, err)
	require.Len(t, logs, logsAmount)
	creds := client.CredentialInfoList()
	for _, cred := range creds {
		require.NotEqual(t, cred.SchemeManagerID, "test2")
	}
}

func TestKeyshareEnrollIncorrectPin(t *testing.T) {
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()
	keyshareServerTest := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServerTest.Stop()
	keyshareServerTest2 := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test2"), 0)
	defer keyshareServerTest2.Stop()

	storage, client, handler := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	test2SchemeID := irma.NewSchemeManagerIdentifier("test2")
	client.KeyshareEnroll(test2SchemeID, nil, "54321", "en")
	require.ErrorContains(t, <-handler.C, "incorrect pin")
	require.NotContains(t, client.EnrolledSchemeManagers(), test2SchemeID)
}

func TestKeyshareChainedSessions(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()

	t.Run("BothKeyshare", func(t *testing.T) {
		doNonRequestorChainedSessions(t, IrmaServerConfiguration,
			irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"),
			irma.NewCredentialTypeIdentifier("test.test2.email"),
			optionIgnoreError,
		)
	})
	t.Run("WithWithoutKeyshare", func(t *testing.T) {
		doNonRequestorChainedSessions(t, IrmaServerConfiguration,
			irma.NewAttributeTypeIdentifier("test.test.mijnirma.email"),
			irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard"),
			optionIgnoreError,
		)
	})
	t.Run("WithoutWith", func(t *testing.T) {
		doNonRequestorChainedSessions(t, IrmaServerConfiguration,
			irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.level"),
			irma.NewCredentialTypeIdentifier("test.test.mijnirma"),
			optionIgnoreError,
		)
	})
}

func TestNewKeyshareJWTKey(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 1)
	defer keyshareServer.Stop()
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()
	keyshareSessions(t, client, irmaServer)
}

func TestKeyshareServerRestart(t *testing.T) {
	handler1, host := testkeyshare.KeyshareServerHandler(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	handler2, _ := testkeyshare.KeyshareServerHandler(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)

	handlerToUse := handler1
	handlerToUseForProves := handler1
	httpServer := &http.Server{
		Addr: host,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "pin_challengeresponse") {
				handlerToUse = handler2
			} else if strings.Contains(r.URL.Path, "getResponse") {
				handlerToUseForProves = handler2
			}

			if strings.Contains(r.URL.Path, "/prove/") {
				handlerToUseForProves.ServeHTTP(w, r)
			} else {
				handlerToUse.ServeHTTP(w, r)
			}
		}),
	}

	go func() {
		err := httpServer.ListenAndServe()
		if err == http.ErrServerClosed {
			err = nil
		}
		assert.NoError(t, err)
	}()
	defer func() {
		err := httpServer.Shutdown(context.Background())
		assert.NoError(t, err)
	}()

	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()
	irmaServer := StartIrmaServer(t, nil)
	defer irmaServer.Stop()

	keyshareSessions(t, client, irmaServer)
}
