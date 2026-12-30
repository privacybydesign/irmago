package client

import (
	"testing"
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/irma"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A credential type the scheme no longer issues can keep the issue URL of an
// issuer that is gone, as iDIN's did. The app must neither offer that URL nor
// list the type as something to add, but it should know the credentials the
// user still holds are no longer issued.

var (
	deprecationTestFullName = irma.NewCredentialTypeIdentifier("irma-demo.MijnOverheid.fullName")
	deprecationTestStudent  = irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")
	deprecationTestIssueURL = irma.TranslatedString{"en": "https://issuer.example.com", "nl": "https://issuer.example.com"}
)

func deprecationTestPast() irma.Timestamp {
	return irma.Timestamp(time.Now().Add(-24 * time.Hour))
}

func TestCredentialInfoListToSchemaless_Deprecated(t *testing.T) {
	conf := loadTestIrmaConfiguration(t)
	credType := conf.Snapshot().CredentialTypes[deprecationTestFullName]
	issuer := conf.Snapshot().Issuers[credType.IssuerIdentifier()]
	credType.IssueURL = &deprecationTestIssueURL
	info := idemixCredentialInfo(t, conf, fullNameRequest(map[string]string{
		"firstnames": "Barry",
		"firstname":  "Bar",
		"familyname": "Batsbak",
		"prefix":     "Sir",
	}))

	convert := func(t *testing.T) *clientmodels.Credential {
		creds, problematic := credentialInfoListToSchemaless(conf, irma.CredentialInfoList{info}, "en")
		require.Empty(t, problematic)
		require.Len(t, creds, 1)
		return creds[0]
	}

	t.Run("still issued", func(t *testing.T) {
		credType.DeprecatedSince, issuer.DeprecatedSince = irma.Timestamp{}, irma.Timestamp{}
		cred := convert(t)
		assert.False(t, cred.Deprecated)
		require.NotNil(t, cred.IssueURL)
		assert.Equal(t, "https://issuer.example.com", *cred.IssueURL)
	})

	t.Run("credential type deprecated", func(t *testing.T) {
		credType.DeprecatedSince, issuer.DeprecatedSince = deprecationTestPast(), irma.Timestamp{}
		cred := convert(t)
		assert.True(t, cred.Deprecated)
		assert.Nil(t, cred.IssueURL)
	})

	t.Run("issuer deprecated", func(t *testing.T) {
		credType.DeprecatedSince, issuer.DeprecatedSince = irma.Timestamp{}, deprecationTestPast()
		cred := convert(t)
		assert.True(t, cred.Deprecated)
		assert.Nil(t, cred.IssueURL)
	})
}

func TestGetCredentialDescriptor_DeprecatedHasNoIssueURL(t *testing.T) {
	conf := loadTestIrmaConfiguration(t)
	credType := conf.Snapshot().CredentialTypes[deprecationTestFullName]
	credType.IssueURL = &deprecationTestIssueURL

	desc, err := getCredentialDescriptor(conf, deprecationTestFullName, "en")
	require.NoError(t, err)
	require.NotNil(t, desc.IssueURL)

	credType.DeprecatedSince = deprecationTestPast()
	desc, err = getCredentialDescriptor(conf, deprecationTestFullName, "en")
	require.NoError(t, err)
	assert.Nil(t, desc.IssueURL)
}

func TestGetCredentialStore_LeavesOutDeprecatedTypes(t *testing.T) {
	client := newClientOnFreshStorage(t)()
	defer client.Close()

	conf := client.irmaClient.Configuration
	for _, id := range []irma.CredentialTypeIdentifier{deprecationTestFullName, deprecationTestStudent} {
		conf.Snapshot().CredentialTypes[id].IsInCredentialStore = true
		conf.Snapshot().CredentialTypes[id].IssueURL = &deprecationTestIssueURL
	}

	storeIds := func(t *testing.T) []string {
		items, err := client.GetCredentialStore()
		require.NoError(t, err)
		ids := []string{}
		for _, item := range items {
			ids = append(ids, item.Credential.CredentialId)
		}
		return ids
	}

	require.ElementsMatch(t, []string{deprecationTestFullName.String(), deprecationTestStudent.String()}, storeIds(t))

	conf.Snapshot().CredentialTypes[deprecationTestStudent].DeprecatedSince = deprecationTestPast()
	require.ElementsMatch(t, []string{deprecationTestFullName.String()}, storeIds(t))

	conf.Snapshot().Issuers[conf.Snapshot().CredentialTypes[deprecationTestFullName].IssuerIdentifier()].DeprecatedSince = deprecationTestPast()
	require.Empty(t, storeIds(t))
}

// The options to disclose an IRMA credential are built from the wallet's
// credentials, so they must carry over whether it is still issued.
func TestFindCredential_KeepsDeprecated(t *testing.T) {
	creds := []*clientmodels.Credential{{
		CredentialId:          deprecationTestFullName.String(),
		CredentialInstanceIds: map[clientmodels.CredentialFormat]string{clientmodels.Format_Idemix: "hash"},
		Deprecated:            true,
	}}

	instance := findCredential(creds, "hash")
	require.NotNil(t, instance)
	assert.True(t, instance.Deprecated)
	assert.Nil(t, instance.IssueURL)
}
