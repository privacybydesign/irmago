package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/privacybydesign/irmago/eudi/credentials/proofs"
	"github.com/stretchr/testify/require"
)

const testIssuer = "https://issuer.example"

type credentialFixture struct {
	store       *MemoryStorage
	server      *Server
	accessToken string
	nonce       string
}

func newCredentialFixture(t *testing.T) *credentialFixture {
	t.Helper()
	store := NewMemoryStorage(time.Minute)
	f := &credentialFixture{store: store, server: newTestServer(t, store), accessToken: "token-1", nonce: "nonce-1"}
	f.storeAccessToken(t, f.accessToken)
	require.NoError(t, f.store.StoreToken(nonceKey(f.nonce), ""))
	return f
}

func (f *credentialFixture) storeAccessToken(t *testing.T, token string) {
	t.Helper()
	raw, err := json.Marshal(testSession)
	require.NoError(t, err)
	require.NoError(t, f.store.StoreToken(accessTokenKey(token), string(raw)))
}

func newWalletKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// walletProof builds a proof the way irmago's wallet does for a cose_key binding.
func walletProof(t *testing.T, key *ecdsa.PrivateKey, audience string, nonce *string, now time.Time) string {
	t.Helper()
	clock := jwt.ClockFunc(func() time.Time { return now })
	proof, err := proofs.NewJwtProofBuilder("", audience, jwa.ES256(), nonce, clock, proofs.CryptographicBindingMethod_COSE).Build(key)
	require.NoError(t, err)
	return proof.(string)
}

// rawProof signs claims with signer while the header carries headerKey, for cases the wallet never builds.
func rawProof(t *testing.T, signer *ecdsa.PrivateKey, headerKey *ecdsa.PublicKey, typ string, claims map[string]any) string {
	t.Helper()
	pub, err := jwk.Import[jwk.Key](headerKey)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.TypeKey, typ))
	require.NoError(t, headers.Set(jws.JWKKey, pub))
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), signer, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func postCredential(t *testing.T, s *Server, accessToken string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, credentialPath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	return serve(s, req)
}

func (f *credentialFixture) post(t *testing.T, accessToken string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return postCredential(t, f.server, accessToken, body)
}

func credentialRequest(jwtProofs ...string) map[string]any {
	return map[string]any{
		"credential_configuration_id": "proof_of_age",
		"proofs":                      map[string]any{"jwt": jwtProofs},
	}
}

// readCredentials decodes the response's credentials into mdocs.
func readCredentials(t *testing.T, rec *httptest.ResponseRecorder) []*mdoc.MDoc {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Credentials []struct {
			Credential string `json:"credential"`
		} `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	docs := make([]*mdoc.MDoc, len(body.Credentials))
	for i, c := range body.Credentials {
		raw, err := base64.RawURLEncoding.DecodeString(c.Credential)
		require.NoError(t, err)
		docs[i] = decodeMdoc(t, avNamespace, raw)
	}
	return docs
}

func TestCredentialIssuesOneMdocPerProof(t *testing.T) {
	f := newCredentialFixture(t)
	k1, k2 := newWalletKey(t), newWalletKey(t)
	now := time.Now()

	rec := f.post(t, f.accessToken, credentialRequest(
		walletProof(t, k1, testIssuer, &f.nonce, now),
		walletProof(t, k2, testIssuer, &f.nonce, now),
	))
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	docs := readCredentials(t, rec)
	require.Len(t, docs, 2)
	verifier := mdoc.NewVerifierWithClock([]*x509.Certificate{testIACA}, now)
	for i, key := range []*ecdsa.PrivateKey{k1, k2} {
		result := verifier.Verify(docs[i], avNamespace)
		require.True(t, result.Valid, result.Error)
		require.Equal(t, map[string]any{"age_over_18": true, "age_over_21": false}, result.Attributes)
		require.True(t, key.PublicKey.Equal(result.DeviceKey))
	}
}

func TestCredentialConsumesNonceAndAccessToken(t *testing.T) {
	f := newCredentialFixture(t)
	proof := walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now())
	require.Equal(t, http.StatusOK, f.post(t, f.accessToken, credentialRequest(proof)).Code)

	_, err := f.store.RetrieveToken(nonceKey(f.nonce))
	require.Error(t, err)
	_, err = f.store.RetrieveToken(accessTokenKey(f.accessToken))
	require.Error(t, err)
}

func TestCredentialRejectsReusedNonce(t *testing.T) {
	f := newCredentialFixture(t)
	proof := walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now())
	require.Equal(t, http.StatusOK, f.post(t, f.accessToken, credentialRequest(proof)).Code)

	// A second access token does not make the spent nonce valid again.
	f.storeAccessToken(t, "token-2")
	requireError(t, f.post(t, "token-2", credentialRequest(proof)), "invalid_nonce")
}

func TestCredentialRejectsUnknownNonce(t *testing.T) {
	f := newCredentialFixture(t)
	other := "never-handed-out"
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newWalletKey(t), testIssuer, &other, time.Now()),
	)), "invalid_nonce")

	// The access token survives, so the wallet can retry with a fresh nonce.
	_, err := f.store.RetrieveToken(accessTokenKey(f.accessToken))
	require.NoError(t, err)
}

func TestCredentialRejectsProofWithoutNonce(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newWalletKey(t), testIssuer, nil, time.Now()),
	)), "invalid_proof")
}

func TestCredentialRejectsWrongAudience(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newWalletKey(t), "https://other.example", &f.nonce, time.Now()),
	)), "invalid_proof")
}

func TestCredentialRejectsProofFromTheFuture(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now().Add(time.Hour)),
	)), "invalid_proof")
}

func TestCredentialRejectsWrongTyp(t *testing.T) {
	f := newCredentialFixture(t)
	key := newWalletKey(t)
	claims := map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": f.nonce}
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		rawProof(t, key, &key.PublicKey, "JWT", claims),
	)), "invalid_proof")
}

func TestCredentialRejectsProofNotSignedByHeaderKey(t *testing.T) {
	f := newCredentialFixture(t)
	claims := map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": f.nonce}
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		rawProof(t, newWalletKey(t), &newWalletKey(t).PublicKey, "openid4vci-proof+jwt", claims),
	)), "invalid_proof")
}

// OID4VCI Appendix F.4: the jwk header must not contain a private key.
func TestCredentialRejectsProofWithPrivateKeyInHeader(t *testing.T) {
	f := newCredentialFixture(t)
	key := newWalletKey(t)
	private, err := jwk.Import[jwk.Key](key)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.TypeKey, proofTyp))
	require.NoError(t, headers.Set(jws.JWKKey, private))
	payload, err := json.Marshal(map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": f.nonce})
	require.NoError(t, err)
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	requireError(t, f.post(t, f.accessToken, credentialRequest(string(signed))), "invalid_proof")
}

func TestCredentialRejectsDuplicateKeys(t *testing.T) {
	f := newCredentialFixture(t)
	key := newWalletKey(t)
	now := time.Now()
	requireError(t, f.post(t, f.accessToken, credentialRequest(
		walletProof(t, key, testIssuer, &f.nonce, now),
		walletProof(t, key, testIssuer, &f.nonce, now),
	)), "invalid_proof")
}

func TestCredentialRejectsMoreProofsThanTheBatchSize(t *testing.T) {
	f := newCredentialFixture(t)
	now := time.Now()
	var many []string
	for range 31 {
		many = append(many, walletProof(t, newWalletKey(t), testIssuer, &f.nonce, now))
	}
	requireError(t, f.post(t, f.accessToken, credentialRequest(many...)), "invalid_proof")
}

func TestCredentialRejectsMissingProofs(t *testing.T) {
	f := newCredentialFixture(t)
	requireError(t, f.post(t, f.accessToken, map[string]any{
		"credential_configuration_id": "proof_of_age",
	}), "invalid_proof")
}

func TestCredentialRejectsUnknownConfiguration(t *testing.T) {
	f := newCredentialFixture(t)
	body := credentialRequest(walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now()))
	body["credential_configuration_id"] = "pid"
	requireError(t, f.post(t, f.accessToken, body), "unknown_credential_configuration")
}

// An order for one credential type must not get the wallet another type with
// the same claims.
func TestCredentialRefusesOtherConfigurationThanTheOrder(t *testing.T) {
	cfg := testServerConfig()
	cfg.CredentialConfigurations["other_age"] = ageConfiguration()
	store := NewMemoryStorage(time.Minute)
	s, err := New(cfg, store)
	require.NoError(t, err)
	f := &credentialFixture{store: store, server: s, accessToken: "token-1", nonce: "nonce-1"}
	f.storeAccessToken(t, f.accessToken)
	require.NoError(t, store.StoreToken(nonceKey(f.nonce), ""))

	body := credentialRequest(walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now()))
	body["credential_configuration_id"] = "other_age"
	requireError(t, f.post(t, f.accessToken, body), "invalid_credential_request")

	// Nothing was spent, so the wallet can still ask for what was ordered.
	_, err = store.RetrieveToken(accessTokenKey(f.accessToken))
	require.NoError(t, err)
}

func TestCredentialRequiresValidAccessToken(t *testing.T) {
	f := newCredentialFixture(t)
	body := credentialRequest(walletProof(t, newWalletKey(t), testIssuer, &f.nonce, time.Now()))

	for _, token := range []string{"", "not-a-token"} {
		rec := f.post(t, token, body)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Contains(t, rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
	}
	// A rejected request must not spend the nonce.
	_, err := f.store.RetrieveToken(nonceKey(f.nonce))
	require.NoError(t, err)
}
