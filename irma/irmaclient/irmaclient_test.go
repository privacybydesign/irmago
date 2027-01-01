package irmaclient

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/privacybydesign/gabi"
	"github.com/privacybydesign/gabi/gabikeys"
	"github.com/privacybydesign/gabi/revocation"
	"github.com/privacybydesign/gabi/signed"
	"github.com/privacybydesign/irmago/client/clientsettings"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc"
	eudi_jwt "github.com/privacybydesign/irmago/eudi/jwt"
	"github.com/privacybydesign/irmago/eudi/sdjwt"
	"github.com/privacybydesign/irmago/eudi/utils"
	"github.com/privacybydesign/irmago/internal/clientstorage"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/internal/concmap"
	"github.com/privacybydesign/irmago/internal/crypto/encryption"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/testdata"
	"github.com/sirupsen/logrus"

	"github.com/go-errors/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	irma.Logger.SetLevel(logrus.FatalLevel)
	common.ForceHTTPS.Store(false) // globally disable https enforcement

	// Create HTTP server for scheme managers
	test.StartSchemeManagerHttpServer()

	retval := m.Run()

	test.StopSchemeManagerHttpServer()

	os.Exit(retval)
}

func parseStorage(t *testing.T) (*clientstorage.Storage, *IrmaClient, *TestClientHandler) {
	storage := test.SetupTestStorage(t)
	return parseExistingStorage(t, storage)
}

func parseExistingStorage(t *testing.T, storageFolder string) (*clientstorage.Storage, *IrmaClient, *TestClientHandler) {
	handler := &TestClientHandler{t: t, c: make(chan error), storage: storageFolder}
	path := test.FindTestdataFolder(t)

	var signer Signer
	bts, err := os.ReadFile(filepath.Join(storageFolder, "client", "ecdsa_sk.pem"))
	if os.IsNotExist(err) {
		signer = test.NewSigner(t)
	} else {
		require.NoError(t, err)
		sk, err := signed.UnmarshalPemPrivateKey(bts)
		require.NoError(t, err)
		signer = test.LoadSigner(t, sk)
	}

	var aesKey [32]byte
	copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")

	storagePath := filepath.Join(storageFolder, "client")
	irmaConfigurationPath := filepath.Join(path, "irma_configuration")

	if err = common.AssertPathExists(storagePath); err != nil {
		require.NoError(t, err)
	}
	if err = common.AssertPathExists(irmaConfigurationPath); err != nil {
		require.NoError(t, err)
	}

	conf, err := irma.NewConfiguration(
		filepath.Join(storagePath, "irma_configuration"),
		irma.ConfigurationOptions{Assets: irmaConfigurationPath, IgnorePrivateKeys: true},
	)
	require.NoError(t, err)

	storage := clientstorage.NewStorage(storagePath, encryption.NewAESEncryptionMiddleware(aesKey))
	require.NoError(t, storage.Open())

	irmaStorage := NewIrmaStorage(storage, conf)
	sdjwtStorage, err := NewInMemorySdJwtVcStorage()
	require.NoError(t, err)

	keyBinder := sdjwt.NewDefaultKeyBinderWithInMemoryStorage()

	x509Options, err := utils.CreateX509VerifyOptionsFromCertChain(testdata.IssuerCert_openid4vc_staging_yivi_app_Bytes)

	require.NoError(t, err)

	context := sdjwtvc.SdJwtVcVerificationContext{
		X509VerificationContext: &eudi_jwt.StaticVerificationContext{
			VerifyOpts: *x509Options,
		},
		Clock:       eudi_jwt.NewSystemClock(),
		JwtVerifier: sdjwt.NewJwxJwtVerifier(),
	}

	client, _ := NewIrmaClient(
		conf,
		handler,
		signer,
		irmaStorage,
		context,
		sdjwtStorage,
		keyBinder,
	)
	require.NoError(t, err)

	client.SetPreferences(clientsettings.Preferences{DeveloperMode: true})
	return storage, client, handler
}

func verifyClientIsUnmarshaled(t *testing.T, client *IrmaClient) {
	cred, err := client.credential(irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard"), 0)
	require.NoError(t, err, "could not fetch credential")
	require.NotNil(t, cred, "Credential should exist")
	require.NotNil(t, cred.Attributes[0], "Metadata attribute of irma-demo.RU.studentCard should not be nil")

	cred, err = client.credential(irma.NewCredentialTypeIdentifier("test.test.mijnirma"), 0)
	require.NoError(t, err, "could not fetch credential")
	require.NotNil(t, cred, "Credential should exist")
	require.NotNil(t, cred.Signature.KeyshareP)

	require.NotEmpty(t, client.CredentialInfoList())

	pk, err := cred.PublicKey()
	require.NoError(t, err)
	require.True(t,
		cred.Signature.Verify(pk, cred.Attributes),
		"Credential should be valid",
	)
}

func verifyCredentials(t *testing.T, client *IrmaClient) {
	var pk *gabikeys.PublicKey
	for credtype, credsmap := range client.attributes {
		for index, attrs := range credsmap {
			cred, err := client.credential(attrs.CredentialType().Identifier(), index)
			require.NoError(t, err)
			pk, err = cred.PublicKey()
			require.NoError(t, err)
			require.True(t,
				cred.Credential.Signature.Verify(pk, cred.Attributes),
				"Credential %s-%d was invalid", credtype.String(), index,
			)
			require.Equal(t, cred.Attributes[0], client.secretkey.Key,
				"Secret key of credential %s-%d unequal to main secret key",
				cred.CredentialType().Identifier().String(), index,
			)
		}
	}
}

func verifyKeyshareIsUnmarshaled(t *testing.T, client *IrmaClient) {
	require.NotNil(t, client.keyshareServers)
	testManager := irma.NewSchemeManagerIdentifier("test")
	require.Contains(t, client.keyshareServers, testManager)
	kss := client.keyshareServers[testManager]
	require.NotEmpty(t, kss.Nonce)
}

func TestStorageDeserialization(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	verifyClientIsUnmarshaled(t, client)
	verifyCredentials(t, client)
	verifyKeyshareIsUnmarshaled(t, client)
}

// TestCandidates tests the correctness of the function of the client that, given a disjunction of attributes
// requested by the verifier, calculates a list of candidate attributes contained by the client that would
// satisfy the attribute disjunction.
func TestCandidates(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	// client contains one instance of the studentCard credential, whose studentID attribute is 456.
	attrtype := irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")

	// If the disjunction contains no required values at all, then our attribute is a candidate
	// but we should also get the option to get another value
	request := irma.NewDisclosureRequest(attrtype)
	disjunction := request.Disclose[0]
	request.ProtocolVersion = &irma.ProtocolVersion{Major: 2, Minor: 8}
	attrs, satisfiable, err := client.candidatesDisCon(request, disjunction)
	require.NoError(t, err)
	require.True(t, satisfiable)
	require.NotNil(t, attrs)
	require.Len(t, attrs, 2)
	require.NotNil(t, attrs[0])
	require.Equal(t, attrs[0][0].Type, attrtype)
	require.True(t, attrs[0][0].Present())
	require.Empty(t, attrs[0][0].Value)
	require.Equal(t, attrs[1][0].Type, attrtype)
	require.False(t, attrs[1][0].Present())
	require.Empty(t, attrs[1][0].Value)

	// If the disjunction requires our attribute to have 456 as value, which it does,
	// then our attribute is a candidate. studentCard is non-singleton and its scheme entry
	// has a known IssueURL, so we also get the option to obtain a fresh credential of that
	// type even though the request pins a fixed value.
	reqval := "456"
	disjunction[0][0].Value = &reqval
	attrs, satisfiable, err = client.candidatesDisCon(request, disjunction)
	require.NoError(t, err)
	require.True(t, satisfiable)
	require.NotNil(t, attrs)
	require.Len(t, attrs, 2)
	require.NotNil(t, attrs[0])
	require.Equal(t, attrs[0][0].Type, attrtype)
	require.True(t, attrs[0][0].Present())
	require.NotNil(t, attrs[0][0].Value)
	require.Equal(t, reqval, attrs[0][0].Value[""])
	// The second candidate is the issuance suggestion: not present, carrying the requested value.
	require.NotNil(t, attrs[1])
	require.Equal(t, attrs[1][0].Type, attrtype)
	require.False(t, attrs[1][0].Present())
	require.NotNil(t, attrs[1][0].Value)
	require.Equal(t, reqval, attrs[1][0].Value[""])

	// If the disjunction requires our attribute to have a different value than it does,
	// then it is NOT a match.
	reqval = "foobarbaz"
	disjunction[0][0].Value = &reqval
	attrs, satisfiable, err = client.candidatesDisCon(request, disjunction)
	require.NoError(t, err)
	require.False(t, satisfiable)
	require.NotNil(t, attrs)
	require.Len(t, attrs, 1)
	require.NotNil(t, attrs[0])
	require.False(t, attrs[0][0].Present())
	require.NotNil(t, attrs[0][0].Value)
	require.Equal(t, reqval, attrs[0][0].Value[""])

	// A required value of nil counts as no requirement on the value, so our attribute is a candidate
	// and we should also get the option to get another value
	disjunction[0][0].Value = nil
	attrs, satisfiable, err = client.candidatesDisCon(request, disjunction)
	require.NoError(t, err)
	require.True(t, satisfiable)
	require.NotNil(t, attrs)
	require.Len(t, attrs, 2)
	require.NotNil(t, attrs[0])
	require.Equal(t, attrs[0][0].Type, attrtype)
	require.True(t, attrs[0][0].Present())
	require.Empty(t, attrs[0][0].Value)
	require.Equal(t, attrs[1][0].Type, attrtype)
	require.False(t, attrs[1][0].Present())
	require.Empty(t, attrs[1][0].Value)

	// Require an attribute we do not have: a "non-present" credential (i.e. without hash)
	// is included with the candidates as suggestion to the user
	disjunction[0][0] = irma.NewAttributeRequest("irma-demo.MijnOverheid.fullName.familyname")
	attrs, satisfiable, err = client.candidatesDisCon(request, disjunction)
	require.NoError(t, err)
	require.False(t, satisfiable)
	require.Len(t, attrs, 1)
	require.NotNil(t, attrs[0])
	require.False(t, attrs[0][0].Present())
	require.Empty(t, attrs[0][0].Value)

	// When the nonpresent attribute comes from a credential type that is being issued,
	// that credential type is not included with the candidates as suggestion
	isreq := irma.NewIssuanceRequest([]*irma.CredentialRequest{{
		CredentialTypeID: irma.NewCredentialTypeIdentifier("irma-demo.MijnOverheid.root"),
		Attributes:       map[string]string{"BSN": "12345"},
	}})
	isreq.Disclose = irma.AttributeConDisCon{{
		{},
		{irma.NewAttributeRequest("irma-demo.MijnOverheid.root.BSN")},
	}}
	attrs, satisfiable, err = client.candidatesDisCon(isreq, isreq.Disclose[0])
	require.NoError(t, err)
	require.True(t, satisfiable)
	// we don't have irma-demo.MijnOverheid.root, the empty conjunction gives the only candidate
	require.Len(t, attrs, 1)
}

// TestCandidatesFixedValueOffersIssuance locks in the guarantee that, when a disclosure request
// pins a fixed attribute value and the user already holds a matching credential, an issuance
// suggestion is still offered for non-singleton credential types that publish an IssueURL.
func TestCandidatesFixedValueOffersIssuance(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	// The seeded client holds one studentCard whose studentID attribute is 456.
	attrtype := irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")
	credType := attrtype.CredentialTypeIdentifier()

	// Sanity-check the fixture: the type must be non-singleton with a known IssueURL for the
	// suggestion to be offered.
	require.False(t, client.Configuration.Snapshot().CredentialTypes[credType].IsSingleton)
	require.NotNil(t, client.Configuration.Snapshot().CredentialTypes[credType].IssueURL)
	require.NotEmpty(t, *client.Configuration.Snapshot().CredentialTypes[credType].IssueURL)

	reqval := "456"
	request := irma.NewDisclosureRequest(attrtype)
	request.ProtocolVersion = &irma.ProtocolVersion{Major: 2, Minor: 8}
	request.Disclose[0][0][0].Value = &reqval

	attrs, satisfiable, err := client.candidatesDisCon(request, request.Disclose[0])
	require.NoError(t, err)
	require.True(t, satisfiable)
	require.Len(t, attrs, 2)

	// The held credential is a present candidate carrying the requested value.
	require.True(t, attrs[0][0].Present())
	require.Equal(t, attrtype, attrs[0][0].Type)
	require.Equal(t, reqval, attrs[0][0].Value[""])

	// The issuance suggestion is a non-present candidate that also carries the requested value.
	require.False(t, attrs[1][0].Present())
	require.Equal(t, attrtype, attrs[1][0].Type)
	require.Equal(t, reqval, attrs[1][0].Value[""])

	// Sibling case: a singleton credential type in the same fixed-value situation gets no
	// issuance suggestion. The test scheme has no singleton type with an IssueURL, so flip the
	// flag on the in-memory config for this type to exercise the !IsSingleton guard directly.
	client.Configuration.Snapshot().CredentialTypes[credType].IsSingleton = true
	defer func() { client.Configuration.Snapshot().CredentialTypes[credType].IsSingleton = false }()

	attrs, satisfiable, err = client.candidatesDisCon(request, request.Disclose[0])
	require.NoError(t, err)
	require.True(t, satisfiable)
	require.Len(t, attrs, 1)
	require.True(t, attrs[0][0].Present())
	require.Equal(t, reqval, attrs[0][0].Value[""])
}

func TestCandidateConjunctionOrder(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer client.Close()
	defer storage.Close()

	j := `[
	  [
	    [
	      "irma-demo.RU.studentCard.level",
	      "test.test.mijnirma.email"
	    ]
	  ]
	]`

	cdc := irma.AttributeConDisCon{}
	require.NoError(t, json.Unmarshal([]byte(j), &cdc))
	assert.Equal(t,
		"irma-demo.RU.studentCard.level",
		cdc[0][0][0].Type.String(),
	)

	req := &irma.DisclosureRequest{
		ProtocolVersion: client.maxVersion,
		Disclose:        cdc,
	}

	for i := 1; i < 20; i++ {
		candidates, satisfiable, err := client.Candidates(req)
		require.NoError(t, err)
		require.True(t, satisfiable)
		require.Equal(t, "irma-demo.RU.studentCard.level", candidates[0][0][0].Type.String())
	}
}

func TestCredentialRemoval(t *testing.T) {
	storage, client, handler := parseStorage(t)

	id := irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")
	id2 := irma.NewCredentialTypeIdentifier("test.test.mijnirma")

	cred, err := client.credential(id, 0)
	require.NoError(t, err)
	require.NotNil(t, cred)
	err = client.RemoveCredentialByHash(cred.attrs.Hash())
	require.NoError(t, err)
	cred, err = client.credential(id, 0)
	require.NoError(t, err)
	require.Nil(t, cred)

	cred, err = client.credential(id2, 0)
	require.NoError(t, err)
	require.NotNil(t, cred)
	err = client.RemoveCredential(id2, 0)
	require.NoError(t, err)
	cred, err = client.credential(id2, 0)
	require.NoError(t, err)
	require.Nil(t, cred)

	// Also check whether credential is removed after reloading the storage
	client.Close()
	err = storage.Close()
	require.NoError(t, err)

	storage, client, _ = parseExistingStorage(t, handler.storage)
	defer storage.Close()
	defer client.Close()

	cred, err = client.credential(id2, 0)
	require.NoError(t, err)
	require.Nil(t, cred)
}

func TestRemoveSchemes(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	// Unset configuration assets to enable removal of schemes
	var err error
	client.Configuration, err = irma.NewConfiguration(
		client.Configuration.Path,
		irma.ConfigurationOptions{IgnorePrivateKeys: true},
	)
	require.NoError(t, err)
	err = client.Configuration.ParseFolder()
	require.NoError(t, err)

	// Remove demo scheme
	irmaDemoSchemeID := irma.NewSchemeManagerIdentifier("irma-demo")
	err = client.RemoveScheme(irmaDemoSchemeID)
	require.NoError(t, err)
	require.NotContains(t, client.Configuration.Snapshot().SchemeManagers, irmaDemoSchemeID)

	// Remove test scheme
	testSchemeID := irma.NewSchemeManagerIdentifier("test")
	err = client.RemoveScheme(testSchemeID)
	require.NoError(t, err)
	require.NotContains(t, client.Configuration.Snapshot().SchemeManagers, testSchemeID)

	// Remove nonexistent scheme
	err = client.RemoveScheme(irma.NewSchemeManagerIdentifier("nonexistent"))
	require.Error(t, err)

	// Remove requestor scheme
	testRequestorsSchemeID := irma.NewRequestorSchemeIdentifier("test-requestors")
	err = client.RemoveRequestorScheme(testRequestorsSchemeID)
	require.NoError(t, err)
	require.NotContains(t, client.Configuration.Snapshot().RequestorSchemes, testRequestorsSchemeID)
	require.NotContains(t, client.Configuration.Snapshot().Requestors, testRequestorsSchemeID)
	for wizardID := range client.Configuration.Snapshot().IssueWizards {
		require.False(t, strings.HasPrefix(wizardID.String(), testRequestorsSchemeID.String()))
	}

	// Remove nonexistent requestor scheme
	err = client.RemoveRequestorScheme(irma.NewRequestorSchemeIdentifier("nonexistent"))
	require.Error(t, err)
}

func TestWrongSchemeManager(t *testing.T) {
	storage, client, handler := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	irmademo := irma.NewSchemeManagerIdentifier("irma-demo")
	require.Contains(t, client.Configuration.Snapshot().SchemeManagers, irmademo)
	path := filepath.Join(handler.storage, "client", "irma_configuration", "irma-demo", "MijnOverheid", "description.xml")
	require.NoError(t, os.WriteFile(path, []byte("overwrite to invalidate file signature"), 0600))

	err := client.Configuration.ParseFolder()
	_, ok := err.(*irma.SchemeManagerError)
	require.True(t, ok)
	require.Contains(t, client.Configuration.Snapshot().DisabledSchemeManagers, irmademo)
	require.Contains(t, client.Configuration.Snapshot().SchemeManagers, irmademo)
	require.NotEqual(t,
		client.Configuration.Snapshot().SchemeManagers[irmademo].Status,
		irma.SchemeManagerStatusValid,
	)
}

func TestCredentialInfoListNewAttribute(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	schemeid := irma.NewSchemeManagerIdentifier("irma-demo")
	credid := irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")
	attrid := irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.newAttribute")

	scheme := client.Configuration.Snapshot().SchemeManagers[schemeid]
	scheme.URL = "http://localhost:48681/irma_configuration_updated/irma-demo"
	require.NoError(t, client.Configuration.UpdateScheme(scheme, nil))
	require.NoError(t, client.Configuration.ParseFolder())
	require.NotNil(t, client.Configuration.Snapshot().CredentialTypes[credid].AttributeType(attrid))

	// irma-demo.RU.studentCard.newAttribute now exists in the scheme but not in the instance in the testdata folder
	for _, credinfo := range client.CredentialInfoList() {
		if credinfo.ID == "studentCard" {
			require.Nil(t, credinfo.Attributes[attrid])
			require.NotEmpty(t, credinfo.Attributes[irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.level")])
			return
		}
	}
	require.Fail(t, "studentCard credential not found")
}

func TestFreshStorage(t *testing.T) {
	s := test.CreateTestStorage(t)
	storage, client, _ := parseExistingStorage(t, s)
	defer storage.Close()
	defer client.Close()
	require.NotNil(t, client)
}

func TestKeyshareEnrollmentRemoval(t *testing.T) {
	storage, client, handler := parseStorage(t)

	err := client.KeyshareRemove(irma.NewSchemeManagerIdentifier("test"))
	require.NoError(t, err)

	client.Close()
	err = storage.Close()
	require.NoError(t, err)

	storage, client, _ = parseExistingStorage(t, handler.storage)

	require.NotContains(t, client.keyshareServers, "test")

	client.Close()
	err = storage.Close()
	require.NoError(t, err)
}

func TestUpdatingStorage(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()
	require.NotNil(t, client)

	// Check whether all update functions succeeded
	for _, u := range client.updates {
		require.Equal(t, true, u.Success)
	}
}

func TestRemoveStorage(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	// Check whether we have logs in storage to know whether the logs bucket is there
	logs, err := client.LoadNewestLogs(1)
	require.NoError(t, err)

	bucketsBefore := map[string]bool{"attrs": true, "sigs": true, "userdata": true, "logs": len(logs) > 0}
	bucketsAfter := map[string]bool{"attrs": false, "sigs": false, "userdata": true, "logs": false} // Userdata should hold a new secret key

	old_sk := *client.secretkey

	// Check that buckets exist
	for name, exists := range bucketsBefore {
		require.Equal(t, exists, client.storage.BucketExists([]byte(name)), fmt.Sprintf("Bucket \"%s\" exists should be %t", name, exists))
	}

	require.NoError(t, client.RemoveStorage())

	for name, exists := range bucketsAfter {
		require.Equal(t, exists, client.storage.BucketExists([]byte(name)), fmt.Sprintf("Bucket \"%s\" exists should be %t", name, exists))
	}

	// Check that the client has a new secret key
	new_sk := *client.secretkey
	require.NotEqual(t, old_sk, new_sk)
}

// Jobs are paused when a session starts and resumed when the last one ends. That has to work
// while the job runner is still busy with the job that it had when it was paused.
func TestJobsResumeWhileRunnerBusy(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	busy, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	client.jobs <- func() { close(busy); <-release }
	<-busy

	client.PauseJobs()
	client.StartJobs()
	close(release)
	time.Sleep(100 * time.Millisecond) // let the paused runner finish and stop first

	client.jobs <- func() { close(done) }
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("jobs were not resumed")
	}
}

// The periodic revocation job and the app read the credentials while a session replaces one.
func TestAttributesConcurrency(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()
	id := irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")

	var grp sync.WaitGroup
	grp.Go(func() {
		for range 50 {
			cred, err := client.credential(id, 0)
			if !assert.NoError(t, err) {
				return
			}
			assert.NoError(t, client.addCredential(cred)) // removes the old one first
		}
	})
	grp.Go(func() {
		for range 50 {
			assert.NotEmpty(t, client.CredentialInfoList())
		}
	})
	grp.Wait()
	require.Len(t, client.attrs(id), 1)
}

// A session looks for the credentials that it can disclose while another session replaces one.
func TestCandidatesWhileCredentialIsReplaced(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()
	id := irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")
	request := irma.NewDisclosureRequest(irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID"))
	request.ProtocolVersion = &irma.ProtocolVersion{Major: 2, Minor: 8}

	var grp sync.WaitGroup
	grp.Go(func() {
		for range 50 {
			cred, err := client.credential(id, 0)
			if !assert.NoError(t, err) {
				return
			}
			assert.NoError(t, client.addCredential(cred)) // removes the old one first
		}
	})
	grp.Go(func() {
		for range 50 {
			_, _, err := client.Candidates(request)
			assert.NoError(t, err)
		}
	})
	grp.Wait()
	require.Len(t, client.attrs(id), 1)
}

func TestCredentialsConcurrency(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()
	grp := sync.WaitGroup{}

	for range 1000 {
		// Clear map for next iteration
		client.credentialsCache = concmap.New[credLookup, *credential]()

		for range 10 {
			grp.Go(func() {
				_, err := client.credential(irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard"), 0)
				require.NoError(t, err)
			})
		}

		grp.Wait()
	}
}

func TestVerifyAndStoreSdJwtVc_GivenValidSdJwt_Succeeds(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	chain := testdata.IssuerCert_openid4vc_staging_yivi_app_Bytes
	certChain, err := utils.ParsePemCertificateChainToX5cFormat(chain)
	if err != nil {
		panic(err)
	}

	keyBinder := sdjwt.NewDefaultKeyBinderWithInMemoryStorage()
	sdjwt, _ := CreateTestSdJwtVc(keyBinder, "test.test.mobilephone", "https://openid4vc.staging.yivi.app",
		map[string]string{
			"mobilephone": "+31612345678",
		}, certChain,
	)

	cred := irma.CredentialRequest{}

	// Convert to SdJwtVcKb since we need to assume the holder doesn't know if a Key Binding JWT is present
	err = client.verifyAndStoreSdJwts([]sdjwtvc.SdJwtVcKb{sdjwtvc.SdJwtVcKb(sdjwt)}, []*irma.CredentialRequest{&cred})

	require.NoError(t, err)
}

func TestVerifyAndStoreSdJwtVc_ValidSdJwts_GivenDuplicateHolderKey_Fails(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	_, sdjwts := createMultipleSdJwtVcs(t, "test.test.mobilephone", "https://openid4vc.staging.yivi.app", map[string]string{
		"mobilephone": "+31612345678",
	}, 3, true)

	cred := irma.CredentialRequest{}

	// Convert to SdJwtVcKb since we need to assume the holder doesn't know if a Key Binding JWT is present
	sdjwtKbs := make([]sdjwtvc.SdJwtVcKb, len(sdjwts))
	for i, sdjwt := range sdjwts {
		sdjwtKbs[i] = sdjwtvc.SdJwtVcKb(sdjwt)
	}

	err := client.verifyAndStoreSdJwts(sdjwtKbs, []*irma.CredentialRequest{&cred})
	require.ErrorContains(t, err, "duplicate cryptographic key binding confirmation found for SD-JWT with vct \"test.test.mobilephone\"")
}

func TestVerifyAndStoreSdJwtVc_GivenInvalidSdJwt_Fails(t *testing.T) {
	storage, client, _ := parseStorage(t)
	defer storage.Close()
	defer client.Close()

	chain := testdata.IssuerCert_openid4vc_staging_yivi_app_Bytes
	certChain, err := utils.ParsePemCertificateChainToX5cFormat(chain)
	if err != nil {
		panic(err)
	}

	keyBinder := sdjwt.NewDefaultKeyBinderWithInMemoryStorage()
	sdjwt, _ := CreateTestSdJwtVc(
		keyBinder,
		"test.test.mobilephone",
		"http://openid4vc.staging.yivi.app", // issuer is invalid (no HTTPS)
		map[string]string{
			"mobilephone": "+31612345678",
		},
		certChain,
	)

	cred := irma.CredentialRequest{}

	// Convert to SdJwtVcKb since we need to assume the holder doesn't know if a Key Binding JWT is present
	err = client.verifyAndStoreSdJwts([]sdjwtvc.SdJwtVcKb{sdjwtvc.SdJwtVcKb(sdjwt)}, []*irma.CredentialRequest{&cred})

	require.Error(t, err)
}

// ------

type TestClientHandler struct {
	t       *testing.T
	c       chan error
	storage string
}

func (i *TestClientHandler) UpdateConfiguration(new *irma.IrmaIdentifierSet) {}
func (i *TestClientHandler) UpdateAttributes()                               {}
func (i *TestClientHandler) Revoked(cred *irma.CredentialIdentifier)         {}
func (i *TestClientHandler) EnrollmentSuccess(manager irma.SchemeManagerIdentifier) {
	select {
	case i.c <- nil: // nop
	default: // nop
	}
}
func (i *TestClientHandler) EnrollmentFailure(manager irma.SchemeManagerIdentifier, err error) {
	select {
	case i.c <- err: // nop
	default:
		i.t.Fatal(err)
	}
}
func (i *TestClientHandler) ChangePinSuccess() {
	select {
	case i.c <- nil: // nop
	default: // nop
	}
}
func (i *TestClientHandler) ChangePinFailure(manager irma.SchemeManagerIdentifier, err error) {
	select {
	case i.c <- err: // nop
	default:
		i.t.Fatal(err)
	}
}
func (i *TestClientHandler) ChangePinIncorrect(manager irma.SchemeManagerIdentifier, attempts int) {
	err := errors.New("incorrect pin")
	select {
	case i.c <- err: // nop
	default:
		i.t.Fatal(err)
	}
}
func (i *TestClientHandler) ChangePinBlocked(manager irma.SchemeManagerIdentifier, timeout int) {
	err := errors.New("blocked account")
	select {
	case i.c <- err: // nop
	default:
		i.t.Fatal(err)
	}
}
func (i *TestClientHandler) ReportError(err error) {
	select {
	case i.c <- err: // nop
	default:
		i.t.Fatal(err)
	}
}

func TestCopySignedAccumulators(t *testing.T) {
	shared := &revocation.SignedAccumulator{PKCounter: 1}
	proofs := gabi.ProofList{
		&gabi.ProofD{NonRevocationProof: &revocation.Proof{SignedAccumulator: shared}},
		&gabi.ProofD{},
	}
	(&IrmaClient{}).copySignedAccumulators(proofs)

	// gabi's Witness.Update does this when the accumulator is signed again without new revocations
	*shared = revocation.SignedAccumulator{PKCounter: 2}
	require.Equal(t, uint(1), proofs[0].(*gabi.ProofD).NonRevocationProof.SignedAccumulator.PKCounter)
}
