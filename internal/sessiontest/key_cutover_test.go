package sessiontest

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/privacybydesign/gabi/signed"
	"github.com/privacybydesign/irmago/internal/clientstorage"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/internal/testkeyshare"
	irma "github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/irmaclient"
	"github.com/stretchr/testify/require"
)

// These tests show how to stop all credentials that an issuer signed before some moment
// from being accepted, without breaking wallets that are already installed.
//
// The scheme gets one update that does two things for the issuer:
//   - every existing public key gets <ExpiryDate>-1</ExpiryDate>;
//   - a new keypair is added under the next counter.
//
// A verifier treats a credential as expired when its signing date lies after the expiry date of
// the key that signed it. A signing date is never below 0, so with expiry -1 this holds for every
// credential under that key, whatever its metadata says.
//
// Both the wallet and the server here are existing installations: they start with the old scheme
// and receive the change through a normal scheme update.

var (
	cutoverSchemeID  = irma.NewSchemeManagerIdentifier("irma-demo")
	cutoverIssuerID  = irma.NewIssuerIdentifier("irma-demo.RU")
	cutoverCredID    = irma.NewCredentialTypeIdentifier("irma-demo.RU.studentCard")
	cutoverStudentID = irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")
)

// The issuer irma-demo.RU has keys 0, 1 and 2; the card in the test storage is signed with 2.
const cutoverNewCounter = 3

func TestIssuerKeyCutover(t *testing.T) {
	s := newCutoverSetup(t)

	// The wallet already holds a student card, signed with one of the old keys.
	oldCard := s.studentCards()
	require.Len(t, oldCard, 1, "test storage should hold a student card")
	oldCardHash := oldCard[0].Hash
	oldCardAttributes := map[string]string{}
	for id, value := range oldCard[0].Attributes {
		oldCardAttributes[id.Name()] = value[""]
	}
	oldStudentID := oldCardAttributes[cutoverStudentID.Name()]
	require.NotEmpty(t, oldStudentID)

	// Before the cutover the old card is accepted.
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, ""))

	// Publish the updated scheme. Wallet and server both pick it up as an ordinary scheme update.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	newPrivateKey := scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	requireCutOverKeys(t, s.client.Configuration, cutoverIssuerID, cutoverNewCounter)
	requireCutOverKeys(t, s.serverConf(), cutoverIssuerID, cutoverNewCounter)

	// The old card is still in the wallet, but the wallet now shows it as revoked and no longer
	// uses it: it stops the session itself, before anything is sent to the server.
	require.Equal(t, map[string]bool{oldStudentID: true}, s.studentCardsRevoked())
	s.requireWalletStops(t, getDisclosureRequest(cutoverStudentID))

	// It also survives a restart of the wallet: the new key is still there, and the old card
	// is still shown as revoked.
	s.restartWallet(t)
	require.Equal(t, map[string]bool{oldStudentID: true}, s.studentCardsRevoked())
	s.client.Configuration.Snapshot().SchemeManagers[cutoverSchemeID].URL = scheme.url
	requireCutOverKeys(t, s.client.Configuration, cutoverIssuerID, cutoverNewCounter)

	// As long as the issuer only has an old private key, its server refuses to issue.
	_, _, _, err := s.server.irma.StartSession(getIssuanceRequest(false), nil, "")
	require.ErrorContains(t, err, "cannot issue using expired public key")

	// The issuer installs the new private key.
	s.installPrivateKey(t, "irma-demo.RU", cutoverNewCounter, newPrivateKey)

	// The user keeps the old card and gets a card with other data. The server signs it with the new
	// key. The wallet now holds both. It uses the new one, which is accepted, and still refuses
	// to use the old one.
	doSession(t, getIssuanceRequest(false), s.client, s.server, nil, nil, nil, nil)
	require.Contains(t, s.studentCardHashes(), oldCardHash)
	require.Equal(t, map[string]bool{oldStudentID: true, "s1234567": false}, s.studentCardsRevoked())
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, ""))
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, "s1234567"))
	oldOnly := getDisclosureRequest(cutoverStudentID)
	oldOnly.Disclose[0][0][0].Value = &oldStudentID
	s.requireWalletStops(t, oldOnly)

	// The user gets the old card again, with the same data. The wallet replaces the old card
	// with the new one by itself, and the server accepts it again.
	reissue := getIssuanceRequest(false)
	reissue.Credentials[0].Attributes = oldCardAttributes
	doSession(t, reissue, s.client, s.server, nil, nil, nil, nil)
	require.NotContains(t, s.studentCardHashes(), oldCardHash)
	require.Equal(t, map[string]bool{oldStudentID: false, "s1234567": false}, s.studentCardsRevoked())
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, oldStudentID))
}

// A signature made with an old card after the cutover is refused by the server. A signature that was made
// before the cutover, and that was accepted then, is also refused when it is verified again
// after the cutover: SignedMessage.Verify applies the same key rule, at the time of the
// signature's timestamp, and that rule does not depend on the time.
func TestIssuerKeyCutoverSignatures(t *testing.T) {
	s := newCutoverSetup(t)

	before := doSession(t, getSigningRequest(cutoverStudentID), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, before.ProofStatus)
	require.NotNil(t, before.Signature)
	_, status, err := before.Signature.Verify(s.serverConf(), nil)
	require.NoError(t, err)
	require.Equal(t, irma.ProofStatusValid, status)

	// Only the server has the cutover yet, so the wallet still signs with the old card.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.serverConf())

	after := doSession(t, getSigningRequest(cutoverStudentID), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.Equal(t, irma.ProofStatusExpired, after.ProofStatus)
	requireRejectedAsExpired(t, after)

	// The old signature, verified again, now with the updated scheme.
	_, status, err = before.Signature.Verify(s.serverConf(), nil)
	require.NoError(t, err)
	require.Equal(t, irma.ProofStatusExpired, status)

	// Once the wallet has the cutover too, it no longer signs with the old card.
	scheme.updateTo(t, s.client.Configuration)
	s.requireWalletStops(t, getSigningRequest(cutoverStudentID))
}

// An issuance session that asks for a disclosure of an old card fails at the server, and the
// wallet gets no new card. The issuer has the new private key, so only the disclosure is the
// problem.
func TestIssuerKeyCutoverIssuanceWithDisclosure(t *testing.T) {
	s := newCutoverSetup(t)

	// The issuer first adds its new key, and withdraws the old keys in a later scheme update.
	// The wallet has only the first update: it knows the new key, and does not know yet that
	// the old card is refused. The server has both.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	newPrivateKey := scheme.addKey(t, "RU", cutoverNewCounter)
	scheme.sign(t)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	s.installPrivateKey(t, "irma-demo.RU", cutoverNewCounter, newPrivateKey)
	scheme.expireKeys(t, "RU", 0, 1, 2)
	scheme.sign(t)
	scheme.updateTo(t, s.serverConf())

	cardsBefore := len(s.client.CredentialInfoList())
	result := doSession(t, getCombinedIssuanceRequest(cutoverStudentID), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)

	// Unlike in a disclosure session, the server does not answer with a proof status here. It
	// stops the session with the error ATTRIBUTES_EXPIRED, and the wallet gets that error.
	require.Equal(t, irma.ServerStatusCancelled, result.Status)
	require.NotNil(t, result.Err)
	require.Equal(t, "ATTRIBUTES_EXPIRED", result.Err.ErrorName)
	require.NotNil(t, result.clientResult)
	var sessionErr *irma.SessionError
	require.ErrorAs(t, result.clientResult.Err, &sessionErr)
	require.NotNil(t, sessionErr.RemoteError)
	require.Equal(t, "ATTRIBUTES_EXPIRED", sessionErr.RemoteError.ErrorName)

	// Nothing was issued.
	require.Len(t, s.client.CredentialInfoList(), cardsBefore)
	require.Len(t, s.studentCards(), 1)

	// Once the wallet has the second update too, it stops such a session itself.
	scheme.updateTo(t, s.client.Configuration)
	s.requireWalletStops(t, getCombinedIssuanceRequest(cutoverStudentID))
	require.Len(t, s.client.CredentialInfoList(), cardsBefore)
}

// SkipExpiryCheck lets a verifier accept cards that are past their own expiry date. It does not
// let old cards through after a cutover.
func TestIssuerKeyCutoverSkipExpiryCheck(t *testing.T) {
	s := newCutoverSetup(t)

	// Only the server has the cutover yet, so the wallet still discloses the old card.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.serverConf())

	request := func() *irma.DisclosureRequest {
		r := getDisclosureRequest(cutoverStudentID)
		r.SkipExpiryCheck = []irma.CredentialTypeIdentifier{cutoverCredID}
		return r
	}
	result := doSession(t, request(), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.Equal(t, irma.ProofStatusExpired, result.ProofStatus)
	requireRejectedAsExpired(t, result)

	// The wallet does not use the old card for such a request either, once it has the cutover.
	scheme.updateTo(t, s.client.Configuration)
	s.requireWalletStops(t, request())
}

// Only the issuer that was cut over is affected: a card of another issuer in the same scheme
// is still accepted, also together with an old card in one session that is refused as a whole.
func TestIssuerKeyCutoverOtherIssuer(t *testing.T) {
	s := newCutoverSetup(t)
	familyname := irma.NewAttributeTypeIdentifier("irma-demo.MijnOverheid.fullName.familyname")
	doSession(t, getNameIssuanceRequest(), s.client, s.server, nil, nil, nil, nil)

	both := func() *irma.DisclosureRequest {
		r := getDisclosureRequest(familyname)
		r.AddSingle(cutoverStudentID, nil, nil)
		return r
	}

	// Only the server has the cutover yet, so the wallet still discloses the old card.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.serverConf())

	result := doSession(t, getDisclosureRequest(familyname), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, result.ProofStatus)
	result = doSession(t, both(), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.Equal(t, irma.ProofStatusExpired, result.ProofStatus)

	// The same once the wallet has the cutover too: it uses the card of the other issuer, and
	// stops a session that also needs the old card.
	scheme.updateTo(t, s.client.Configuration)
	result = doSession(t, getDisclosureRequest(familyname), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, result.ProofStatus)
	s.requireWalletStops(t, both())
}

// The issuer can also do it in two scheme updates. First it only adds a new key, and issues
// with it while the old cards still work. Later it withdraws the old keys. The card that was
// issued with the new key in between is not affected by that.
func TestIssuerKeyCutoverInTwoSteps(t *testing.T) {
	s := newCutoverSetup(t)
	oldCards := s.studentCards()
	require.Len(t, oldCards, 1)
	oldStudentID := oldCards[0].Attributes[cutoverStudentID][""]
	const newStudentID = "s1234567"

	// Step one: the new key. Nothing is withdrawn yet.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	newPrivateKey := scheme.addKey(t, "RU", cutoverNewCounter)
	scheme.sign(t)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	s.installPrivateKey(t, "irma-demo.RU", cutoverNewCounter, newPrivateKey)

	// The server now issues with the new key. Both cards are accepted.
	doSession(t, getIssuanceRequest(false), s.client, s.server, nil, nil, nil, nil)
	newCard := s.client.Attributes(cutoverCredID, 1)
	require.NotNil(t, newCard)
	require.Equal(t, uint(cutoverNewCounter), newCard.KeyCounter())
	require.Equal(t, map[string]bool{oldStudentID: false, newStudentID: false}, s.studentCardsRevoked())
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, oldStudentID))
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, newStudentID))

	// Step two: the old keys are withdrawn. Only the server has that update at first: it
	// refuses the old card and still accepts the new one.
	scheme.expireKeys(t, "RU", 0, 1, 2)
	scheme.sign(t)
	scheme.updateTo(t, s.serverConf())
	require.Equal(t, irma.ProofStatusExpired, s.discloseStudentID(t, oldStudentID))
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, newStudentID))

	// Then the wallet has it too. It shows only the old card as revoked and stops using it.
	scheme.updateTo(t, s.client.Configuration)
	requireCutOverKeys(t, s.client.Configuration, cutoverIssuerID, cutoverNewCounter)
	require.Equal(t, map[string]bool{oldStudentID: true, newStudentID: false}, s.studentCardsRevoked())
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, ""))
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, newStudentID))
	oldOnly := getDisclosureRequest(cutoverStudentID)
	oldOnly.Disclose[0][0][0].Value = &oldStudentID
	s.requireWalletStops(t, oldOnly)

	// The server keeps issuing with the new key.
	doSession(t, getIssuanceRequest(false), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, map[string]bool{oldStudentID: true, newStudentID: false}, s.studentCardsRevoked())
}

// An issuer can also cut over only some of its keys. Cards under the other keys stay valid.
func TestIssuerKeyCutoverPartial(t *testing.T) {
	s := newCutoverSetup(t)

	// The card in the wallet is signed with key 2. Only keys 0 and 1 get expiry -1.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	scheme.expireKeys(t, "RU", 0, 1)
	scheme.sign(t)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	for _, conf := range []*irma.Configuration{s.client.Configuration, s.serverConf()} {
		for counter, expiry := range map[uint]int64{0: -1, 1: -1, 2: 1893456000} {
			pk, err := conf.PublicKey(cutoverIssuerID, counter)
			require.NoError(t, err)
			require.Equal(t, expiry, pk.ExpiryDate, "key %d", counter)
		}
	}

	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, ""))

	// Key 2 is still valid, so the issuer can still issue with it.
	doSession(t, getIssuanceRequest(false), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, "s1234567"))
}

// The server updated the scheme, but the wallet did not yet. The wallet does not know that the
// old card is refused, and still discloses it. The server refuses it.
func TestIssuerKeyCutoverWalletNotUpdated(t *testing.T) {
	s := newCutoverSetup(t)

	scheme := publishScheme(t, s.testdata, "irma-demo")
	scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.serverConf())

	pk, err := s.client.Configuration.PublicKey(cutoverIssuerID, 2)
	require.NoError(t, err)
	require.Equal(t, int64(1893456000), pk.ExpiryDate, "wallet should still have the old scheme")

	result := doSession(t, getDisclosureRequest(cutoverStudentID), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.Equal(t, irma.ProofStatusExpired, result.ProofStatus)
	requireRejectedAsExpired(t, result)
}

// The same cutover on the issuer of a scheme with a keyshare server. The keyshare server keeps
// the old scheme; it takes part in making the proof, but does not judge the key's expiry date.
func TestIssuerKeyCutoverKeyshare(t *testing.T) {
	keyshareServer := testkeyshare.StartKeyshareServer(t, logger, irma.NewSchemeManagerIdentifier("test"), 0)
	defer keyshareServer.Stop()
	s := newCutoverSetup(t)
	email := irma.NewAttributeTypeIdentifier("test.test.mijnirma.email")

	result := doSession(t, getDisclosureRequest(email), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, result.ProofStatus)

	// Expire all keys of test.test. No new key is needed to show that the old card is refused.
	scheme := publishScheme(t, s.testdata, "test")
	scheme.expireKeys(t, "test")
	scheme.sign(t)
	scheme.updateTo(t, s.serverConf())
	pk, err := s.serverConf().PublicKey(irma.NewIssuerIdentifier("test.test"), 3)
	require.NoError(t, err)
	require.Equal(t, int64(-1), pk.ExpiryDate)

	// Only the server has the cutover yet, so the wallet still discloses the old card.
	result = doSession(t, getDisclosureRequest(email), s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.Equal(t, irma.ProofStatusExpired, result.ProofStatus)
	requireRejectedAsExpired(t, result)

	// Once the wallet has it too, it stops the session itself.
	scheme.updateTo(t, s.client.Configuration)
	s.requireWalletStops(t, getDisclosureRequest(email))

	// A card of another scheme is still accepted.
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, ""))
}

// cutoverSetup is an IRMA server and an existing wallet, both with the normal test schemes.
// The server has its own copy of the schemes and of its private keys, so that it can update
// the schemes in place and receive a new private key without touching testdata.
// The cutover can be taken back. When the old keys get their real expiry date again in a later
// scheme update, the cards that were refused are usable and accepted again: nothing about the
// refusal is stored, not in the wallet and not at the server. Cards issued under the new key in the
// meantime stay valid.
func TestIssuerKeyCutoverTakenBack(t *testing.T) {
	s := newCutoverSetup(t)
	const oldStudentID, newStudentID = "456", "s1234567"
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, oldStudentID))
	oldCardHashes := s.studentCardHashes()

	// The cutover: the old card is refused, and the user gets a second card under the new key.
	scheme := publishScheme(t, s.testdata, "irma-demo")
	newPrivateKey := scheme.cutOver(t, "RU", cutoverNewCounter)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	s.installPrivateKey(t, "irma-demo.RU", cutoverNewCounter, newPrivateKey)
	s.requireWalletStops(t, getDisclosureRequest(cutoverStudentID))
	doSession(t, getIssuanceRequest(false), s.client, s.server, nil, nil, nil, nil)
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, newStudentID))
	require.Equal(t, map[string]bool{oldStudentID: true, newStudentID: false}, s.studentCardsRevoked())

	// The old keys get their real expiry date back. The new key stays.
	scheme.restoreKeys(t, s.testdata, "RU")
	scheme.sign(t)
	scheme.updateTo(t, s.client.Configuration, s.serverConf())
	for counter := range uint(cutoverNewCounter) {
		pk, err := s.serverConf().PublicKey(cutoverIssuerID, counter)
		require.NoError(t, err)
		require.Positive(t, pk.ExpiryDate)
	}

	// The old card is the same card as before. The wallet no longer shows it as revoked, and it
	// is accepted again. So is the new one.
	require.Subset(t, s.studentCardHashes(), oldCardHashes)
	require.Equal(t, map[string]bool{oldStudentID: false, newStudentID: false}, s.studentCardsRevoked())
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, oldStudentID))
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, newStudentID))

	// Also after a restart of the wallet.
	s.restartWallet(t)
	require.Equal(t, irma.ProofStatusValid, s.discloseStudentID(t, oldStudentID))

	// The issuer keeps issuing with the newest key.
	latest, err := s.serverConf().PrivateKeys.Latest(cutoverIssuerID)
	require.NoError(t, err)
	require.Equal(t, uint(cutoverNewCounter), latest.Counter)
}

type cutoverSetup struct {
	testdata      string
	serverKeys    string
	server        *IrmaServer
	storageFolder string
	storage       *clientstorage.Storage
	client        *irmaclient.IrmaClient
}

func newCutoverSetup(t *testing.T) *cutoverSetup {
	s := &cutoverSetup{testdata: test.FindTestdataFolder(t)}
	conf := IrmaServerConfiguration()
	conf.SchemesPath, conf.IssuerPrivateKeysPath = copyServerSchemesAndKeys(t, s.testdata)
	s.serverKeys = conf.IssuerPrivateKeysPath
	s.server = StartIrmaServer(t, conf)

	s.storageFolder = test.SetupTestStorage(t)
	s.storage, s.client, _ = parseExistingStorage(t, s.storageFolder)
	t.Cleanup(func() {
		s.client.Close()
		_ = s.storage.Close()
		s.server.Stop()
	})
	return s
}

// copyServerSchemesAndKeys copies the test schemes and the issuer private keys into temporary
// folders, and returns their paths.
func copyServerSchemesAndKeys(t *testing.T, testdata string) (schemesPath, privateKeysPath string) {
	schemesPath = filepath.Join(t.TempDir(), "irma_configuration")
	require.NoError(t, common.CopyDirectory(filepath.Join(testdata, "irma_configuration"), schemesPath))
	privateKeysPath = filepath.Join(t.TempDir(), "privatekeys")
	require.NoError(t, common.CopyDirectory(filepath.Join(testdata, "privatekeys"), privateKeysPath))
	return schemesPath, privateKeysPath
}

func (s *cutoverSetup) serverConf() *irma.Configuration {
	return s.server.conf.IrmaConfiguration
}

func (s *cutoverSetup) restartWallet(t *testing.T) {
	s.client.Close()
	require.NoError(t, s.storage.Close())
	s.storage, s.client, _ = parseExistingStorage(t, s.storageFolder)
}

func (s *cutoverSetup) installPrivateKey(t *testing.T, issuer string, counter uint, key []byte) {
	name := issuer + "." + strconv.FormatUint(uint64(counter), 10) + ".xml"
	require.NoError(t, os.WriteFile(filepath.Join(s.serverKeys, name), key, 0600))
}

func (s *cutoverSetup) studentCards() (cards []*irma.CredentialInfo) {
	for _, card := range s.client.CredentialInfoList() {
		if card.Identifier() == cutoverCredID {
			cards = append(cards, card)
		}
	}
	return cards
}

func (s *cutoverSetup) studentCardHashes() (hashes []string) {
	for _, card := range s.studentCards() {
		hashes = append(hashes, card.Hash)
	}
	return hashes
}

// studentCardsRevoked tells for each student card in the wallet, by its student ID, whether the
// wallet shows it as revoked.
func (s *cutoverSetup) studentCardsRevoked() map[string]bool {
	revoked := map[string]bool{}
	for _, card := range s.studentCards() {
		revoked[card.Attributes[cutoverStudentID][""]] = card.Revoked
	}
	return revoked
}

// requireWalletStops starts a session and checks that the wallet stops it itself, because it
// has no usable card for the request. The server gets no proof.
func (s *cutoverSetup) requireWalletStops(t *testing.T, request irma.SessionRequest) {
	result := doSession(t, request, s.client, s.server, nil, nil, nil, nil, optionIgnoreError)
	require.NotNil(t, result.clientResult)
	var sessionErr *irma.SessionError
	require.ErrorAs(t, result.clientResult.Err, &sessionErr)
	require.Equal(t, irma.ErrorType("UnsatisfiableRequest"), sessionErr.ErrorType)
	require.Empty(t, result.ProofStatus)
	require.Empty(t, result.Disclosed)
}

// discloseStudentID does a disclosure session for the student card that has the given student
// ID, or for any student card if value is empty.
func (s *cutoverSetup) discloseStudentID(t *testing.T, value string) irma.ProofStatus {
	request := getDisclosureRequest(cutoverStudentID)
	if value != "" {
		request.Disclose[0][0][0].Value = &value
	}
	return doSession(t, request, s.client, s.server, nil, nil, nil, nil, optionIgnoreError).ProofStatus
}

// requireRejectedAsExpired checks that the wallet was told that the server rejected the
// session because a credential was expired.
func requireRejectedAsExpired(t *testing.T, result *requestorSessionResult) {
	require.NotNil(t, result.clientResult)
	var sessionErr *irma.SessionError
	require.ErrorAs(t, result.clientResult.Err, &sessionErr)
	require.Equal(t, irma.ErrorRejected, sessionErr.ErrorType)
	require.Equal(t, string(irma.ProofStatusExpired), sessionErr.Info)
}

// requireCutOverKeys checks that conf has the new key of the issuer, and that all its older keys
// have expiry date -1.
func requireCutOverKeys(t *testing.T, conf *irma.Configuration, issuerID irma.IssuerIdentifier, newCounter uint) {
	latest, err := conf.PublicKeyLatest(issuerID)
	require.NoError(t, err)
	require.NotNil(t, latest)
	require.Equal(t, newCounter, latest.Counter)
	require.Greater(t, latest.ExpiryDate, time.Now().Unix())

	for counter := range newCounter {
		pk, err := conf.PublicKey(issuerID, counter)
		require.NoError(t, err)
		require.NotNil(t, pk)
		require.Equal(t, int64(-1), pk.ExpiryDate)
	}
}

// publishedScheme is a copy of a test scheme that is served over HTTP. Wallets and servers
// can update to the changes made in it.
type publishedScheme struct {
	id    irma.SchemeManagerIdentifier
	path  string
	url   string
	added []string // files added since the copy, as paths in the index
}

func publishScheme(t *testing.T, testdata, name string) *publishedScheme {
	root := t.TempDir()
	p := &publishedScheme{id: irma.NewSchemeManagerIdentifier(name), path: filepath.Join(root, name)}
	require.NoError(t, common.CopyDirectory(filepath.Join(testdata, "irma_configuration", name), p.path))
	server := httptest.NewServer(http.FileServer(http.Dir(root)))
	t.Cleanup(server.Close)
	p.url = server.URL + "/" + name
	return p
}

// cutOver sets the expiry date of all public keys of the issuer to -1, adds a new public key
// under newCounter, and signs the scheme again. It returns the private key that belongs to the
// new public key.
func (p *publishedScheme) cutOver(t *testing.T, issuer string, newCounter uint) []byte {
	p.expireKeys(t, issuer)
	privateKey := p.addKey(t, issuer, newCounter)
	p.sign(t)
	return privateKey
}

var keyExpiryDate = regexp.MustCompile(`<ExpiryDate>-?\d+</ExpiryDate>`)

// expireKeys gives the listed public keys of the issuer expiry date -1, or all of them if
// no counters are given.
func (p *publishedScheme) expireKeys(t *testing.T, issuer string, counters ...uint) {
	files, err := filepath.Glob(filepath.Join(p.path, issuer, "PublicKeys", "*.xml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		counter, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(file), ".xml"), 10, 32)
		require.NoError(t, err)
		if len(counters) > 0 && !slices.Contains(counters, uint(counter)) {
			continue
		}
		bts, err := os.ReadFile(file)
		require.NoError(t, err)
		require.True(t, keyExpiryDate.Match(bts))
		require.NoError(t, os.WriteFile(file, keyExpiryDate.ReplaceAll(bts, []byte("<ExpiryDate>-1</ExpiryDate>")), 0644))
	}
}

// restoreKeys puts back the public keys of the issuer as they are in testdata. Keys that were
// added stay.
func (p *publishedScheme) restoreKeys(t *testing.T, testdata, issuer string) {
	src := filepath.Join(testdata, "irma_configuration", p.id.String(), issuer, "PublicKeys")
	files, err := filepath.Glob(filepath.Join(src, "*.xml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		bts, err := os.ReadFile(file)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(p.path, issuer, "PublicKeys", filepath.Base(file)), bts, 0644))
	}
}

// addKey adds a public key to the issuer under the given counter, and returns its private key.
// Generating a keypair takes long, so it takes a keypair of another test issuer of irma-demo
// and gives it the new counter.
func (p *publishedScheme) addKey(t *testing.T, issuer string, counter uint) []byte {
	require.Equal(t, "irma-demo", p.id.String(), "addKey takes its keypair from irma-demo.MijnOverheid")
	keyCounter := regexp.MustCompile(`<Counter>\d+</Counter>`)
	newKey := func(dir string) []byte {
		bts, err := os.ReadFile(filepath.Join(p.path, "MijnOverheid", dir, "2.xml"))
		require.NoError(t, err)
		require.True(t, keyCounter.Match(bts))
		return keyCounter.ReplaceAll(bts, []byte("<Counter>"+strconv.FormatUint(uint64(counter), 10)+"</Counter>"))
	}
	name := strconv.FormatUint(uint64(counter), 10) + ".xml"
	require.NoError(t, os.WriteFile(filepath.Join(p.path, issuer, "PublicKeys", name), newKey("PublicKeys"), 0644))
	p.added = append(p.added, p.id.String()+"/"+issuer+"/PublicKeys/"+name)
	return newKey("PrivateKeys")
}

// sign writes a new timestamp, index and index signature for the scheme. The index covers the
// files that it covered before, plus the added files.
func (p *publishedScheme) sign(t *testing.T) {
	// The timestamp must be newer than that of the installed scheme, or nobody updates.
	// Two changes in the same second must still get different timestamps.
	timestamp := time.Now().Unix()
	if bts, err := os.ReadFile(filepath.Join(p.path, "timestamp")); err == nil {
		previous, err := strconv.ParseInt(strings.TrimSpace(string(bts)), 10, 64)
		require.NoError(t, err)
		timestamp = max(timestamp, previous+1)
	}
	require.NoError(t, os.WriteFile(filepath.Join(p.path, "timestamp"), []byte(strconv.FormatInt(timestamp, 10)+"\n"), 0644))

	oldIndex, err := os.ReadFile(filepath.Join(p.path, "index"))
	require.NoError(t, err)
	paths := slices.Clone(p.added)
	for line := range strings.SplitSeq(strings.TrimSpace(string(oldIndex)), "\n") {
		parts := strings.SplitN(line, " ", 2)
		require.Len(t, parts, 2)
		if !slices.Contains(paths, parts[1]) {
			paths = append(paths, parts[1])
		}
	}
	sort.Strings(paths)

	var index strings.Builder
	for _, path := range paths {
		bts, err := os.ReadFile(filepath.Join(p.path, filepath.FromSlash(strings.TrimPrefix(path, p.id.String()+"/"))))
		require.NoError(t, err)
		hash := sha256.Sum256(bts)
		index.WriteString(hex.EncodeToString(hash[:]) + " " + path + "\n")
	}
	require.NoError(t, os.WriteFile(filepath.Join(p.path, "index"), []byte(index.String()), 0644))

	skbts, err := os.ReadFile(filepath.Join(p.path, "sk.pem"))
	require.NoError(t, err)
	sk, err := signed.UnmarshalPemPrivateKey(skbts)
	require.NoError(t, err)
	sig, err := signed.Sign(sk, []byte(index.String()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(p.path, "index.sig"), sig, 0644))
}

// updateTo lets each configuration update the scheme from this published copy, as an ordinary
// scheme update.
func (p *publishedScheme) updateTo(t *testing.T, confs ...*irma.Configuration) {
	for _, conf := range confs {
		scheme := conf.Snapshot().SchemeManagers[p.id]
		require.NotNil(t, scheme)
		scheme.URL = p.url
		require.NoError(t, conf.UpdateScheme(scheme, nil))
	}
}
