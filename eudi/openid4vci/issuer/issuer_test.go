package issuer

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

// The whole flow: go-passport-issuer orders, the wallet redeems the offer and
// gets a batch of 30 age mdocs that irmago's verifier accepts.
func TestOrderGivesABatchOfAgeMdocs(t *testing.T) {
	s := newTestServer(t, NewMemoryStorage(time.Minute))

	offer := orderOffer(t, s)
	code := parseOffer(t, offer.AvUri, "av-vci").Grants.PreAuthorizedCodeGrant.PreAuthorizedCode

	rec := postToken(t, s, preAuthForm(code))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var token struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &token))

	rec = postNonce(t, s)
	require.Equal(t, http.StatusOK, rec.Code)
	var nonce wallet.NonceResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &nonce))

	now := time.Now()
	keys := make([]*ecdsa.PrivateKey, 30)
	jwtProofs := make([]string, len(keys))
	for i := range keys {
		keys[i] = newWalletKey(t)
		jwtProofs[i] = walletProof(t, keys[i], testIssuer, &nonce.Nonce, now)
	}
	docs := readCredentials(t, postCredential(t, s, token.AccessToken, credentialRequest(jwtProofs...)))

	require.Len(t, docs, 30)
	verifier := mdoc.NewVerifierWithClock([]*x509.Certificate{testIACA}, now)
	for i, doc := range docs {
		result := verifier.Verify(doc, avNamespace)
		require.True(t, result.Valid, result.Error)
		require.Equal(t, avNamespace, result.DocType)
		require.Equal(t, map[string]any{"age_over_18": true, "age_over_21": false}, result.Attributes)
		require.True(t, keys[i].PublicKey.Equal(result.DeviceKey))
	}

	// The offer works once.
	requireError(t, postToken(t, s, preAuthForm(code)), "invalid_grant")
}

func TestNoOrderNoOffer(t *testing.T) {
	s := newTestServer(t, NewMemoryStorage(time.Minute))
	rec := postOrder(t, s, "", ageOrder)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.NotContains(t, rec.Body.String(), "credential_offer")

	requireError(t, postToken(t, s, preAuthForm("guessed-code")), "invalid_grant")
	rec = postCredential(t, s, "guessed-token", credentialRequest("x"))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}
