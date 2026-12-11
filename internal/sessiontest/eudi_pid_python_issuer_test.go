package sessiontest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/client"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// EUDI Python PID issuer tests
//
// These tests exercise the OID4VCI issuance and OID4VP disclosure path for a
// credential whose `vct` is a non-URL identifier — concretely
// `urn:eudi:pid:1` — emitted by the EUDI reference Python PID issuer
// (eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py, pinned to
// v0.11.0 in docker-compose.yml).
//
// The default veramo-agent (used by the other openid4vci_*_test.go tests)
// always derives `vct` from `baseUrl + path`, so it cannot emit non-URL vcts.
// These tests cover the same end-to-end shape against an issuer that can.
//
// Disclosure is exercised against the EUDI Kotlin verifier only. The
// veramo-verifier (eduwallet/veramo-verifier v1.6.0) resolves the SD-JWT
// signing key via did:web/did:jwk/did:key or `kid`/`jwk` headers; it has no
// x5c support and therefore cannot verify the Python issuer's X.509-signed
// SD-JWTs. That limitation is orthogonal to the non-URL vct path under test.
// ============================================================================

const (
	eudiPidIssuerPyURL                   = "https://localhost:8443/eudi-pid-issuer-py"
	eudiPidIssuerPyCredentialConfigID    = "eu.europa.ec.eudi.pid_vc_sd_jwt"
	eudiPidIssuerPyVct                   = "urn:eudi:pid:1"
	eudiPidIssuerPyDisplayNameEN         = "PID (SD-JWT VC)"
	eudiPidIssuerPyOpenID4VPVerifierHost = "http://localhost:8089" // existing eudi_openid4vp service
)

// testSessionHandlerForEudiPidPythonIssuer is the test entrypoint registered in
// session_handler_test.go. It groups all subtests that depend on the Python
// PID issuer service being up.
func testSessionHandlerForEudiPidPythonIssuer(t *testing.T) {
	t.Run("issues PID with non-URL vct", testEudiPidPythonIssuerIssuesPidWithNonUrlVct)
	t.Run("discloses PID subset to EUDI Kotlin verifier", testEudiPidPythonIssuerDisclosesToEudiKotlinVerifier)
}

// ----------------------------------------------------------------------------
// Subtests
// ----------------------------------------------------------------------------

func testEudiPidPythonIssuerIssuesPidWithNonUrlVct(t *testing.T) {
	c, sessionHandler := createPidIssuerTestClient(t)
	defer c.Close()

	issuePidViaPythonIssuer(t, c, 1, sessionHandler, samplePidUserData())

	creds, _, err := c.GetCredentials()
	require.NoError(t, err)

	cred := findCredentialByName(t, creds, eudiPidIssuerPyDisplayNameEN)
	require.NotNil(t, cred, "issued PID credential should appear in GetCredentials")

	// The stored credential's id must be exactly the non-URL vct emitted
	// by the issuer — this is what the test is here to prove.
	require.Equal(t, eudiPidIssuerPyVct, cred.CredentialId,
		"stored credential id must be the non-URL vct")

	// The Python issuer fills date_of_issuance with its own clock and
	// date_of_expiry with date_of_issuance + countries.FC.validity (90 days
	// per config_issuer_backend.yaml). Computing `today` from the test's
	// wallclock would race against UTC midnight when the test and issuer
	// clocks disagree on the calendar date, so we read what the issuer
	// actually emitted and check the relationship (expiry = issuance + 90d)
	// plus a sanity bound that issuance is within one day of the test's
	// wallclock. The literal string values then get plugged into the strict
	// requireAttrsInOrder assertion below.
	const pidValidityDays = 90
	today, expiry := extractAndCheckPidDateClaims(t, cred.Attributes, pidValidityDays)

	// The Python issuer's metadata declares many optional PID claims that it does
	// not actually emit (address.*, place_of_birth, nationalities, document_number,
	// etc.). Payload-driven build drops absent claims, so only the seven claims the
	// issuer actually populates remain. Order matches the metadata claim ordering.
	requireAttrsInOrder(t, cred.Attributes,
		expectedAttr{Path: []any{"family_name"}, DisplayName: new("Family Name(s)"), Value: strVal("Doe")},
		expectedAttr{Path: []any{"given_name"}, DisplayName: new("Given Name(s)"), Value: strVal("Jane")},
		expectedAttr{Path: []any{"birthdate"}, DisplayName: new("Birth Date"), Value: strVal("1990-05-19")},
		expectedAttr{Path: []any{"date_of_issuance"}, DisplayName: new("Issuance Date"), Value: strVal(today)},
		expectedAttr{Path: []any{"date_of_expiry"}, DisplayName: new("Expiry Date"), Value: strVal(expiry)},
		expectedAttr{Path: []any{"issuing_authority"}, DisplayName: new("Issuance Authority"), Value: strVal("Test PID issuer")},
		expectedAttr{Path: []any{"issuing_country"}, DisplayName: new("Issuing Country"), Value: strVal("FC")},
	)
}

func testEudiPidPythonIssuerDisclosesToEudiKotlinVerifier(t *testing.T) {
	c, sessionHandler := createPidIssuerTestClient(t)
	defer c.Close()

	issuePidViaPythonIssuer(t, c, 1, sessionHandler, samplePidUserData())

	startReq := fmt.Sprintf(`{
		"type": "vp_token",
		"dcql_query": {
			"credentials": [
				{
					"id": "pid",
					"format": "dc+sd-jwt",
					"meta": { "vct_values": [%q] },
					"claims": [
						{ "path": ["given_name"] },
						{ "path": ["family_name"] }
					]
				}
			]
		},
		"nonce": "nonce",
		"jar_mode": "by_reference",
		"request_uri_method": "get",
		"intended_use_id": %q
	}`, eudiPidIssuerPyVct, eudiVerifierIntendedUseId)

	verifierSession, err := StartTestSessionAtEudiVerifier(eudiPidIssuerPyOpenID4VPVerifierHost, startReq)
	require.NoError(t, err)

	startOpenID4VPDisclosureSession(t, c, 2, verifierSession.SessionLink)

	disclosureSession := awaitSessionState(t, sessionHandler)
	if disclosureSession.Status == clientmodels.Status_Error && disclosureSession.Error != nil {
		t.Fatalf("disclosure errored: %+v", disclosureSession.Error)
	}
	requireSessionState(t, disclosureSession, 2, clientmodels.Type_Disclosure, clientmodels.Status_RequestPermission)

	chosen := disclosureSession.DisclosurePlan.DisclosureChoicesOverview[0].OwnedOptions[0]
	grantPermission(t, c, disclosureSession.Id, makeDisclosureChoice(chosen))

	disclosureSession = awaitSessionState(t, sessionHandler)
	requireSessionState(t, disclosureSession, 2, clientmodels.Type_Disclosure, clientmodels.Status_Success)

	walletResponse, err := GetWalletResponseFromEudiVerifier(verifierSession)
	require.NoError(t, err)
	require.NotNil(t, walletResponse, "EUDI verifier returned no wallet response")
}

// ----------------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------------

// createPidIssuerTestClient creates a client that trusts the test CA used by
// the EUDI Python PID issuer to sign credentials.
func createPidIssuerTestClient(t *testing.T) (*client.Client, *MockSessionHandler) {
	t.Helper()
	caPEM := readEudiPidIssuerPyCA(t)
	return createClientWithoutKeyshareEnrollment(t, caPEM)
}

// pidUserData is the JSON payload of user-supplied claims that the Python
// issuer embeds in the issued PID. Issuer-controlled claims
// (date_of_issuance, date_of_expiry, issuing_authority, issuing_country)
// are filled in by the issuer itself.
type pidUserData struct {
	FamilyName string `json:"family_name"`
	GivenName  string `json:"given_name"`
	Birthdate  string `json:"birthdate"`
}

func samplePidUserData() pidUserData {
	return pidUserData{
		FamilyName: "Doe",
		GivenName:  "Jane",
		Birthdate:  "1990-05-19",
	}
}

// issuePidViaPythonIssuer drives the full pre-authorized OID4VCI flow against
// the EUDI Python PID issuer: post an offer-request, parse the offer, accept
// the pre-auth code (with the tx_code embedded in the response), grant
// permission, and assert the session reaches Success.
func issuePidViaPythonIssuer(
	t *testing.T,
	c *client.Client,
	sessionId int,
	sessionHandler *MockSessionHandler,
	data pidUserData,
) {
	t.Helper()

	offer := createPidOfferViaPythonIssuer(t, data)

	startOpenID4VCISession(t, c, sessionId, offer.URI)
	session := awaitSessionState(t, sessionHandler)
	requireSessionState(t, session, sessionId, clientmodels.Type_Issuance, clientmodels.Status_RequestPreAuthorizedCode)

	userInteraction(t, c, clientmodels.SessionUserInteraction{
		SessionId: session.Id,
		Type:      clientmodels.UI_PreAuthorizedCode,
		Payload: clientmodels.SessionPreAuthorizedCodeInteractionPayload{
			Proceed:         true,
			TransactionCode: &offer.TxCode,
		},
	})

	session = awaitSessionState(t, sessionHandler)
	requireSessionState(t, session, sessionId, clientmodels.Type_Issuance, clientmodels.Status_RequestPermission)
	require.Len(t, session.OfferedCredentials, 1)
	require.Equal(t, eudiPidIssuerPyDisplayNameEN, session.OfferedCredentials[0].Name)

	grantPermission(t, c, session.Id)

	session = awaitSessionState(t, sessionHandler)
	requireSessionState(t, session, sessionId, clientmodels.Type_Issuance, clientmodels.Status_Success)
}

// pidOfferResponse is what createPidOfferViaPythonIssuer returns to callers.
type pidOfferResponse struct {
	URI    string // openid-credential-offer://... built from the offer JSON
	TxCode string // the transaction code, which the issuer returns next to the offer
}

// createPidOfferViaPythonIssuer has the Python issuer mint a PID offer.
func createPidOfferViaPythonIssuer(t *testing.T, data pidUserData) pidOfferResponse {
	t.Helper()

	offerJSON, txCode := orderOfferViaPythonIssuer(t, map[string]any{
		"credentials": []map[string]any{
			{
				"credential_configuration_id": eudiPidIssuerPyCredentialConfigID,
				"data": map[string]any{
					"family_name": data.FamilyName,
					"given_name":  data.GivenName,
					"birthdate":   data.Birthdate,
				},
			},
		},
	})
	return pidOfferResponse{URI: offerUriFromJson(t, offerJSON), TxCode: txCode}
}

// orderOfferViaPythonIssuer posts a signed order and returns the offer and its transaction code.
func orderOfferViaPythonIssuer(t *testing.T, requestPayload map[string]any) (map[string]any, string) {
	t.Helper()

	status, body := postAvMdocOfferRequest(t, requestPayload)
	require.Equal(t, http.StatusOK, status, "Python issuer /credentialOfferReq2 should accept the order: %s", body)

	var response struct {
		CredentialOffer map[string]any `json:"credential_offer"`
		TxCode          json.Number    `json:"tx_code"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &response))
	require.NotEmpty(t, response.CredentialOffer, "the answer must carry the offer: %s", body)
	require.NotEmpty(t, response.TxCode, "the answer must carry the transaction code: %s", body)
	return response.CredentialOffer, response.TxCode.String()
}

// offerRequesterIdentity mints a key and a certificate for it, signed by the
// test CA the issuer trusts, to sign orders with.
func offerRequesterIdentity(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()

	base := filepath.Join(testdataFolder, "eudi-pid-issuer-py", "certs")

	caKeyPEM, err := os.ReadFile(filepath.Join(base, "ca.key"))
	require.NoError(t, err)
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	require.NotNil(t, caKeyBlock, "the CA key should be PEM")
	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	require.NoError(t, err)

	caCertBlock, _ := pem.Decode(readEudiPidIssuerPyCA(t))
	require.NotNil(t, caCertBlock, "the CA certificate should be PEM")
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Yivi Test Offer Requester"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	require.NoError(t, err)

	return key, certDER
}

// signOfferRequest signs an order with x5c; the issuer requires iat and exp at most an hour apart.
func signOfferRequest(t *testing.T, key *ecdsa.PrivateKey, certDER []byte, requestPayload map[string]any) string {
	t.Helper()

	claims := maps.Clone(requestPayload)
	now := time.Now().Unix()
	claims["iat"] = now
	claims["exp"] = now + 300

	header, err := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "x5c": x5cHeader(certDER)})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + signJwtES256(t, key, input)
}

func readEudiPidIssuerPyCA(t *testing.T) []byte {
	t.Helper()
	caPath := filepath.Join(testdataFolder, "eudi-pid-issuer-py", "certs", "ca.pem")
	caPEM, err := os.ReadFile(caPath)
	require.NoError(t, err)
	return caPEM
}

// extractAndCheckPidDateClaims reads date_of_issuance / date_of_expiry from
// the credential's attributes, validates they parse as YYYY-MM-DD, that
// issuance is within ±24h of the test's wallclock, and that expiry equals
// issuance + validityDays. Returns the literal string values so the caller
// can plug them straight into requireAttrsInOrder. Decoupling the assertion
// from time.Now() avoids a UTC-midnight race between test and issuer clocks.
func extractAndCheckPidDateClaims(t *testing.T, attrs []clientmodels.Attribute, validityDays int) (issuance, expiry string) {
	t.Helper()

	attrByPath := func(path ...any) string {
		key := clientmodels.ClaimPathKey(path)
		for _, a := range attrs {
			if clientmodels.ClaimPathKey(a.ClaimPath) == key {
				if a.Value == nil || a.Value.String == nil {
					t.Fatalf("attribute %s has no string value", key)
				}
				return *a.Value.String
			}
		}
		t.Fatalf("attribute %s not found in credential", key)
		return ""
	}

	issuance = attrByPath("date_of_issuance")
	expiry = attrByPath("date_of_expiry")

	const layout = "2006-01-02"
	issuanceT, err := time.Parse(layout, issuance)
	require.NoErrorf(t, err, "date_of_issuance %q is not a valid YYYY-MM-DD date", issuance)
	_, err = time.Parse(layout, expiry)
	require.NoErrorf(t, err, "date_of_expiry %q is not a valid YYYY-MM-DD date", expiry)

	require.WithinDuration(t, time.Now().UTC(), issuanceT, 24*time.Hour,
		"date_of_issuance %q is not within ±24h of test wallclock", issuance)
	require.Equal(t, issuanceT.AddDate(0, 0, validityDays).Format(layout), expiry,
		"date_of_expiry must equal date_of_issuance + %d days (issuer config validity)", validityDays)

	return issuance, expiry
}
