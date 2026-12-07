package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/common/clientmodels"
	stdmdoc "github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/privacybydesign/irmago/eudi/credentials/proofs"
	"github.com/privacybydesign/irmago/eudi/credentials/statuslist"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/storage/db"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/eudi/storage/filesystem"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const (
	testMdocDocType   = "eu.europa.ec.av.1"
	testMdocIssuerURL = "https://av-issuer.example.com"
)

type mdocTestEnv struct {
	db       *gorm.DB
	store    db.MdocStore
	keys     db.MdocDeviceKeyStore
	service  *mdocCredentialService
	keyMint  *MdocKeyService
	issuer   *stdmdoc.TestIssuer
	parser   CredentialFormatParser
	metadata metadata.CredentialIssuerMetadata
}

func newMdocTestEnv(t *testing.T) *mdocTestEnv {
	t.Helper()
	d := newTestHolderDB(t)
	store := db.NewMdocStore(d)
	keys := db.NewMdocDeviceKeyStore(d)
	issuer, err := stdmdoc.NewTestIssuer()
	require.NoError(t, err)

	en := "en"
	return &mdocTestEnv{
		db:      d,
		store:   store,
		keys:    keys,
		service: NewMdocCredentialService(store, keys, filesystem.NewFileSystemStorage([32]byte{}, t.TempDir()), NewRevocationService(nil, nil, store), clientmodels.NewCurrentLocale("en")),
		keyMint: NewMdocKeyService(keys),
		issuer:  issuer,
		parser:  NewMdocCredentialFormatParser(stdmdoc.NewVerifier([]*x509.Certificate{issuer.IACACert()})),
		metadata: metadata.CredentialIssuerMetadata{
			CredentialIssuer: testMdocIssuerURL,
			Display:          metadata.CredentialIssuerDisplays{{Name: "AV Issuer", Locale: &en}},
			CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
				"proof_of_age": {
					Format:  metadata.CredentialFormatIdentifier_MsoMdoc,
					Doctype: testMdocDocType,
					CredentialMetadata: &metadata.CredentialMetadata{
						Display: metadata.CredentialDisplays{{Name: "Proof of Age", Locale: &en}},
						Claims: []metadata.ClaimsDescription{{
							Path:    metadata.ClaimsPathPointer{testMdocDocType, "age_over_18"},
							Display: []metadata.Display{{Name: "Older than 18", Locale: &en}},
						}},
					},
				},
			},
		},
	}
}

// issueBoundTo issues one mdoc with the given elements, bound to the device key
// stored under thumbprint, and runs it through the production parser.
func (e *mdocTestEnv) issueBoundTo(t *testing.T, thumbprint string, elements map[string]any) *ParsedCredential {
	t.Helper()
	return e.issueBoundToWithStatus(t, thumbprint, elements, nil)
}

func (e *mdocTestEnv) issueFor(t *testing.T, devicePub *ecdsa.PublicKey, elements map[string]any) *ParsedCredential {
	t.Helper()
	return e.issueForWithStatus(t, devicePub, elements, nil)
}

// issueForWithStatus is issueFor plus a Token Status List reference embedded
// in the MSO, run through the same production parser.
func (e *mdocTestEnv) issueForWithStatus(t *testing.T, devicePub *ecdsa.PublicKey, elements map[string]any, status *statuslist.StatusClaim) *ParsedCredential {
	t.Helper()
	issued, err := e.issuer.IssueWithStatus(testMdocDocType, testMdocDocType, elements, devicePub, status)
	require.NoError(t, err)
	raw, err := cbor.Marshal(issued)
	require.NoError(t, err)
	parsed, err := e.parser.ParseAndVerify(base64.RawURLEncoding.EncodeToString(raw), testMdocIssuerURL, true)
	require.NoError(t, err)
	return parsed
}

// issueBoundToWithStatus is issueBoundTo plus a Token Status List reference
// embedded in the MSO.
func (e *mdocTestEnv) issueBoundToWithStatus(t *testing.T, thumbprint string, elements map[string]any, status *statuslist.StatusClaim) *ParsedCredential {
	t.Helper()
	stored, err := e.keys.GetByThumbprint(thumbprint)
	require.NoError(t, err)
	priv, err := decodePKCS8PrivateKey(stored.PrivateKey)
	require.NoError(t, err)
	return e.issueForWithStatus(t, &priv.PublicKey, elements, status)
}

// The mdoc store matches issued documents to minted device keys by the thumbprint
// of the device public key in the MSO, whatever binding method the proof used —
// including the DID methods that used to make the shared key table fail with
// "no matching holder binding key found".
func TestMdocCredentialService_StoreLinksDeviceKeysByThumbprint(t *testing.T) {
	for _, method := range []proofs.CryptographicBindingMethod{
		proofs.CryptographicBindingMethod_JWK,
		proofs.CryptographicBindingMethod_DID_KEY,
		proofs.CryptographicBindingMethod_DID_JWK,
	} {
		t.Run(string(method), func(t *testing.T) {
			env := newMdocTestEnv(t)
			identifiers, _, err := env.keyMint.CreateKeyPairsWithProofs(2, testProofBuilder(method))
			require.NoError(t, err)

			parsed := []*ParsedCredential{
				env.issueBoundTo(t, *identifiers[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
				env.issueBoundTo(t, *identifiers[1].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
			}

			require.NoError(t, env.service.Store(parsed, "proof_of_age", env.metadata, true, identifiers))

			batches, err := env.store.ListBatches()
			require.NoError(t, err)
			require.Len(t, batches, 1)
			batch := batches[0]
			require.Equal(t, testMdocDocType, batch.DocType)
			require.Equal(t, testMdocIssuerURL, batch.CredentialIssuer)
			require.Equal(t, uint(2), batch.BatchSize)
			require.Equal(t, uint(2), batch.RemainingCount)
			require.True(t, batch.IssuerVerified)
			require.Equal(t, true, batch.Namespaces[testMdocDocType]["age_over_18"])
			require.WithinDuration(t, parsed[0].Mdoc.ValidityInfo.ValidUntil, batch.ValidUntil, time.Second)

			// Every minted key is now bound to the instance whose MSO carries it.
			for _, id := range identifiers {
				key, err := env.keys.GetByThumbprint(*id.PublicKeyThumbprint)
				require.NoError(t, err)
				require.NotNil(t, key.MdocBatchInstanceID, "the device key must be linked to its instance")
			}
			inst, err := env.store.GetUnusedInstance(batch.ID)
			require.NoError(t, err)
			require.NotNil(t, inst.DeviceKey)
		})
	}
}

// A credential bound to a key the wallet did not mint aborts the issuance, and
// the keys that were minted for it are removed rather than left orphaned.
func TestMdocCredentialService_StoreRefusesUnmatchedDeviceKeyAndCleansUp(t *testing.T) {
	env := newMdocTestEnv(t)
	identifiers, _, err := env.keyMint.CreateKeyPairsWithProofs(1, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	parsed := []*ParsedCredential{env.issueFor(t, &stranger.PublicKey, map[string]any{"age_over_18": true})}

	err = env.service.Store(parsed, "proof_of_age", env.metadata, true, identifiers)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no matching device key")

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.Empty(t, batches, "nothing is stored on a key mismatch")
	_, err = env.keys.GetByThumbprint(*identifiers[0].PublicKeyThumbprint)
	require.ErrorIs(t, err, db.ErrNotFound, "the minted keys are cleaned up")
}

func TestMdocCredentialService_StoreRejectsOtherFormats(t *testing.T) {
	env := newMdocTestEnv(t)
	err := env.service.Store([]*ParsedCredential{{Format: models.CredentialFormatSdJwtVc}}, "x", env.metadata, false, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not an mdoc")
	require.NoError(t, env.service.Store(nil, "x", env.metadata, false, nil), "nothing to store is not an error")
}

// The display metadata is snapshotted as the issuer published it, and read back
// into the credential list: name, issuer name, claim labels.
func TestMdocCredentialService_StoreSnapshotsDisplayMetadataAndListRendersIt(t *testing.T) {
	env := newMdocTestEnv(t)
	identifiers, _, err := env.keyMint.CreateKeyPairsWithProofs(1, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)
	parsed := []*ParsedCredential{env.issueBoundTo(t, *identifiers[0].PublicKeyThumbprint, map[string]any{"age_over_18": true, "age_over_21": false})}
	require.NoError(t, env.service.Store(parsed, "proof_of_age", env.metadata, true, identifiers))

	batch, err := env.store.ListBatches()
	require.NoError(t, err)
	require.JSONEq(t, `[{"name":"AV Issuer","locale":"en"}]`, string(batch[0].IssuerDisplay))
	cm := MdocCredentialMetadata(batch[0])
	require.NotNil(t, cm)
	require.Equal(t, "Proof of Age", cm.Display[0].Name)

	creds, err := env.service.List()
	require.NoError(t, err)
	require.Len(t, creds, 1)
	c := creds[0]
	require.Equal(t, testMdocDocType, c.CredentialId)
	require.Equal(t, batch[0].Hash, c.Hash)
	require.Equal(t, "Proof of Age", c.Name)
	require.Equal(t, "AV Issuer", c.Issuer.Name)
	require.Equal(t, testMdocIssuerURL, c.Issuer.Id)
	require.True(t, c.Issuer.Verified)
	require.Equal(t, map[clientmodels.CredentialFormat]string{clientmodels.Format_MsoMdoc: batch[0].Hash}, c.CredentialInstanceIds)
	require.Nil(t, c.BatchInstanceCountsRemaining[clientmodels.Format_MsoMdoc], "a batch of one is reusable")
	require.NotNil(t, c.IssuanceDate)
	require.NotNil(t, c.ExpiryDate)
	require.False(t, c.Revoked)
	require.False(t, c.RevocationSupported)

	labels := map[string]string{}
	for _, attr := range c.Attributes {
		require.Len(t, attr.ClaimPath, 2)
		require.NotNil(t, attr.DisplayName)
		labels[attr.ClaimPath[1].(string)] = *attr.DisplayName
	}
	require.Equal(t, map[string]string{"age_over_18": "Older than 18", "age_over_21": "Age Over 21"}, labels)
}

// Two disclosures running at once are handed different instances.
//
// "Unused" stays true for the whole of a disclosure — Spend runs last, so that a
// presentation failing partway costs nothing — which means a second disclosure
// reading the same column while the first is still building gets the same row.
// Both then present it, and the second to reach Spend is refused, failing a
// disclosure the user had already approved on a wallet with instances to spare.
func TestMdocInstanceSelector_ConcurrentDisclosuresGetDifferentInstances(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(2, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)
	parsed := []*ParsedCredential{
		env.issueBoundTo(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
		env.issueBoundTo(t, *ids[1].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
	}
	require.NoError(t, env.service.Store(parsed, "proof_of_age", env.metadata, true, ids))

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.Len(t, batches, 1)
	hash := batches[0].Hash

	// Two selectors, as the two transports build: mdoc_dcql and client.Proximity
	// each construct their own over their own store.
	online := NewMdocInstanceSelector(env.store)
	inPerson := NewMdocInstanceSelector(env.store)

	firstReservation, err := online.Reserve(hash)
	require.NoError(t, err)
	secondReservation, err := inPerson.Reserve(hash)
	require.NoError(t, err, "the batch holds two instances, so the second disclosure has one to take")

	require.NotEqual(t, firstReservation.Instance.ID, secondReservation.Instance.ID,
		"two disclosures in flight must not be building on the same single-use instance")

	// A third finds nothing left rather than reusing one of the two in flight.
	_, err = NewMdocInstanceSelector(env.store).Reserve(hash)
	require.Error(t, err, "both instances are claimed, so there is nothing to hand out")

	// Giving one back makes it available again, which is what keeps an abandoned
	// disclosure from costing the wallet an instance until it restarts.
	inPerson.Release(secondReservation)
	returned, err := NewMdocInstanceSelector(env.store).Reserve(hash)
	require.NoError(t, err, "a released instance is reservable again")
	require.Equal(t, secondReservation.Instance.ID, returned.Instance.ID)

	online.Release(firstReservation)
	NewMdocInstanceSelector(env.store).Release(returned)
}

// Spending ends the claim as well as marking the row, so a spent instance does
// not stay reserved for the life of the process.
func TestMdocInstanceSelector_SpendEndsTheClaim(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(2, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)
	parsed := []*ParsedCredential{
		env.issueBoundTo(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
		env.issueBoundTo(t, *ids[1].PublicKeyThumbprint, map[string]any{"age_over_18": true}),
	}
	require.NoError(t, env.service.Store(parsed, "proof_of_age", env.metadata, true, ids))

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	hash := batches[0].Hash

	selector := NewMdocInstanceSelector(env.store)
	reserved, err := selector.Reserve(hash)
	require.NoError(t, err)
	require.NoError(t, selector.Spend(reserved))

	// The spent one is now used, so the remaining instance is the only candidate
	// — and it is offered, which it would not be if the spent claim still stood.
	next, err := NewMdocInstanceSelector(env.store).Reserve(hash)
	require.NoError(t, err)
	require.NotEqual(t, reserved.Instance.ID, next.Instance.ID)
	NewMdocInstanceSelector(env.store).Release(next)
}

func TestMdocCredentialService_DeleteByHash(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(1, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)
	require.NoError(t, env.service.Store([]*ParsedCredential{env.issueBoundTo(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true})}, "proof_of_age", env.metadata, true, ids))

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.NoError(t, env.service.DeleteByHash(batches[0].Hash))
	require.ErrorIs(t, env.service.DeleteByHash(batches[0].Hash), db.ErrNotFound)

	var keys int64
	require.NoError(t, env.db.Model(&models.MdocDeviceKey{}).Count(&keys).Error)
	require.Zero(t, keys, "deleting the batch cascades to its device keys")
}

// --- Token Status List ---

func TestMdocCredentialService_StorePersistsStatusReferenceAndListReportsRevocable(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(1, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)

	ref := &statuslist.Reference{URI: "https://issuer.example/statuslists/1", Index: 9}
	parsed := env.issueBoundToWithStatus(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}, &statuslist.StatusClaim{StatusList: ref})
	require.NoError(t, env.service.Store([]*ParsedCredential{parsed}, "proof_of_age", env.metadata, true, ids))

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.Len(t, batches, 1)
	inst, err := env.store.GetUnusedInstance(batches[0].ID)
	require.NoError(t, err)
	require.NotNil(t, inst.StatusListURI)
	require.Equal(t, ref.URI, *inst.StatusListURI)
	require.NotNil(t, inst.StatusListIdx)
	require.Equal(t, ref.Index, *inst.StatusListIdx)
	// Seeded optimistically: the parser already accepted the document, so it
	// reads Valid until the next RefreshStatuses sweep says otherwise.
	require.Equal(t, uint8(statuslist.StatusValid), inst.LastKnownStatus)

	creds, err := env.service.List()
	require.NoError(t, err)
	require.Len(t, creds, 1)
	require.True(t, creds[0].RevocationSupported, "a batch carrying a status reference must report revocation support")
	require.False(t, creds[0].Revoked, "seeded as Valid, so not (yet) revoked")
}

func TestMdocCredentialService_StoreRejectsPartialStatusReferences(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(2, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)

	withStatus := env.issueBoundToWithStatus(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}, &statuslist.StatusClaim{
		StatusList: &statuslist.Reference{URI: "https://issuer.example/statuslists/1", Index: 0},
	})
	withoutStatus := env.issueBoundTo(t, *ids[1].PublicKeyThumbprint, map[string]any{"age_over_18": true})

	err = env.service.Store([]*ParsedCredential{withStatus, withoutStatus}, "proof_of_age", env.metadata, true, ids)
	require.Error(t, err)
	require.Contains(t, err.Error(), "partial status_list reference")

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.Empty(t, batches, "a rejected batch must not be stored")
}

func TestMdocCredentialService_StoreRejectsDuplicateStatusReferences(t *testing.T) {
	env := newMdocTestEnv(t)
	ids, _, err := env.keyMint.CreateKeyPairsWithProofs(2, testProofBuilder(proofs.CryptographicBindingMethod_JWK))
	require.NoError(t, err)

	sameRef := &statuslist.StatusClaim{StatusList: &statuslist.Reference{URI: "https://issuer.example/statuslists/1", Index: 3}}
	first := env.issueBoundToWithStatus(t, *ids[0].PublicKeyThumbprint, map[string]any{"age_over_18": true}, sameRef)
	second := env.issueBoundToWithStatus(t, *ids[1].PublicKeyThumbprint, map[string]any{"age_over_18": true}, sameRef)

	err = env.service.Store([]*ParsedCredential{first, second}, "proof_of_age", env.metadata, true, ids)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate status_list reference")
}

// --- the credential list's labelling, ported from the shared-table days ---

// storedMdoc writes an mdoc batch with the given namespace values and claim
// metadata straight into the store, bypassing issuance.
func storedMdoc(t *testing.T, env *mdocTestEnv, elements map[string]any, claims []metadata.ClaimsDescription) {
	t.Helper()
	en := "en"
	cm, err := json.Marshal(&metadata.CredentialMetadata{
		Display: metadata.CredentialDisplays{{Name: "Proof of Age", Locale: &en}},
		Claims:  claims,
	})
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, env.store.StoreBatch(&models.MdocBatch{
		DocType:            testMdocDocType,
		CredentialIssuer:   testMdocIssuerURL,
		Hash:               "seeded",
		Namespaces:         models.MdocNamespaces{testMdocDocType: elements},
		SignedAt:           now,
		ValidFrom:          now,
		ValidUntil:         now.Add(24 * time.Hour),
		BatchSize:          1,
		RemainingCount:     1,
		CredentialMetadata: datatypes.JSON(cm),
		Instances:          []models.MdocBatchInstance{{IssuerSigned: []byte{0xa0}}},
	}))
}

func claim(name string, path ...any) metadata.ClaimsDescription {
	en := "en"
	return metadata.ClaimsDescription{Path: metadata.ClaimsPathPointer(path), Display: []metadata.Display{{Name: name, Locale: &en}}}
}

func listedLabels(t *testing.T, env *mdocTestEnv) map[string]*string {
	t.Helper()
	result, err := env.service.List()
	require.NoError(t, err)
	require.Len(t, result, 1)
	labels := map[string]*string{}
	for _, attr := range result[0].Attributes {
		require.Len(t, attr.ClaimPath, 2, "an mdoc attribute path is [namespace, elementIdentifier]")
		require.Equal(t, testMdocDocType, attr.ClaimPath[0])
		require.NotNil(t, attr.Value, "the value has to be shown alongside the label")
		labels[attr.ClaimPath[1].(string)] = attr.DisplayName
	}
	return labels
}

// Both elements are listed at their real mdoc claim path and both carry a label,
// whichever form the issuer published.
func TestMdocList_LabelsBareElementClaims(t *testing.T) {
	env := newMdocTestEnv(t)
	storedMdoc(t, env, map[string]any{"age_over_18": true, "age_over_21": true}, []metadata.ClaimsDescription{
		claim("Older than 18", "age_over_18"),
		claim("Older than 21", testMdocDocType, "age_over_21"),
	})

	labels := listedLabels(t, env)
	require.NotNil(t, labels["age_over_18"])
	require.NotNil(t, labels["age_over_21"])
	require.Equal(t, "Older than 18", *labels["age_over_18"])
	require.Equal(t, "Older than 21", *labels["age_over_21"])
}

// The credential list labels a threshold the issuer never advertised the same
// way the disclosure screen does, and does not disturb the ones it did. An
// element nothing names falls back to its own identifier rather than nothing.
func TestMdocList_LabelsUnadvertisedAgeOver(t *testing.T) {
	env := newMdocTestEnv(t)
	storedMdoc(t, env, map[string]any{"age_over_18": true, "age_over_35": true, "issuing_country": "NL"}, []metadata.ClaimsDescription{
		claim("Older than 18", testMdocDocType, "age_over_18"),
	})

	labels := listedLabels(t, env)
	require.NotNil(t, labels["age_over_18"])
	require.Equal(t, "Older than 18", *labels["age_over_18"], "published text is not displaced by the derived name")
	require.NotNil(t, labels["age_over_35"], "an unadvertised threshold must still be labelled")
	require.Equal(t, "Age Over 35", *labels["age_over_35"])
	require.NotNil(t, labels["issuing_country"], "an element no metadata names must not render without a label")
	require.Equal(t, "issuing_country", *labels["issuing_country"])
}

// An element the issuer signed into the namespace but never declared in its
// metadata is stored and disclosable, so it has to appear in the list, named
// after itself.
func TestMdocList_NamesUndeclaredElement(t *testing.T) {
	env := newMdocTestEnv(t)
	storedMdoc(t, env, map[string]any{"age_over_18": true, "email": "holder@example.com"}, []metadata.ClaimsDescription{
		claim("Older than 18", testMdocDocType, "age_over_18"),
	})

	labels := listedLabels(t, env)
	require.Contains(t, labels, "email")
	require.NotNil(t, labels["email"])
	require.Equal(t, "email", *labels["email"])
	require.NotNil(t, labels["age_over_18"])
	require.Equal(t, "Older than 18", *labels["age_over_18"])
}

// The read side the activity log and logo backfill use: displays per docType,
// preferring a batch with metadata, and logo URIs per batch.
func TestMdocDisplaySource(t *testing.T) {
	env := newMdocTestEnv(t)
	storedMdoc(t, env, map[string]any{"age_over_18": true}, nil)

	displays := newMdocDisplaySource(env.store).LiveDisplaysByType("en")
	require.Contains(t, displays, testMdocDocType)
	require.Equal(t, "Proof of Age", displays[testMdocDocType].CredentialName)
	require.Equal(t, testMdocIssuerURL, displays[testMdocDocType].IssuerId)

	issuer, credential := newMdocDisplaySource(env.store).LogoURIs("en")
	require.Equal(t, []string{""}, issuer, "one entry per batch, empty when no logo is published")
	require.Equal(t, []string{""}, credential)
}

// failingMdocStoreBatch is an MdocStore whose StoreBatch fails, as a write can.
type failingMdocStoreBatch struct {
	db.MdocStore
}

func (failingMdocStoreBatch) StoreBatch(*models.MdocBatch) error {
	return errors.New("disk full")
}

// A re-issuance replaces the stored batch with the same content. When storing
// the new batch fails, the old one must still be there.
func TestMdocCredentialService_FailedReissuanceKeepsTheStoredCredential(t *testing.T) {
	env := newMdocTestEnv(t)
	elements := map[string]any{"age_over_18": true}
	devicePub := func() *ecdsa.PublicKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return &key.PublicKey
	}
	require.NoError(t, env.service.Store([]*ParsedCredential{env.issueFor(t, devicePub(), elements)}, "proof_of_age", env.metadata, false, nil))

	failing := NewMdocCredentialService(failingMdocStoreBatch{env.store}, env.keys, filesystem.NewFileSystemStorage([32]byte{}, t.TempDir()), nil, clientmodels.NewCurrentLocale("en"))
	err := failing.Store([]*ParsedCredential{env.issueFor(t, devicePub(), elements)}, "proof_of_age", env.metadata, false, nil)
	require.ErrorContains(t, err, "disk full")

	batches, err := env.store.ListBatches()
	require.NoError(t, err)
	require.Len(t, batches, 1, "the stored credential must survive a re-issuance that failed to store")
}
