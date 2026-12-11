package issuer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/oauth2"
	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

func serve(s *Server, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func get(t *testing.T, s *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	return serve(s, httptest.NewRequest(http.MethodGet, path, nil))
}

func TestCredentialIssuerMetadata(t *testing.T) {
	rec := get(t, newTestServer(t, NewMemoryStorage(time.Minute)), "/.well-known/openid-credential-issuer")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var m metadata.CredentialIssuerMetadata
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m))

	require.Equal(t, "https://issuer.example", m.CredentialIssuer)
	require.Equal(t, "https://issuer.example/openid4vci/credential", m.CredentialEndpoint)
	require.Equal(t, "https://issuer.example/openid4vci/nonce", m.NonceEndpoint)
	require.NotNil(t, m.BatchCredentialIssuance)
	require.EqualValues(t, 30, m.BatchCredentialIssuance.BatchSize)

	poa, ok := m.CredentialConfigurationsSupported["proof_of_age"]
	require.True(t, ok)
	require.Equal(t, avNamespace, poa.Doctype)

	// The Yivi wallet runs these same checks before it requests a credential.
	require.NoError(t, (&wallet.CredentialIssuerMetadataValidator{}).Verify(m))
	require.NoError(t, (&wallet.CredentialConfigurationValidator{}).Verify(&poa))
	_, err := (&wallet.CredentialConfigurationValidator{}).ValidateAndGetSupportedFeatures(&poa)
	require.NoError(t, err)
}

func TestCredentialIssuerMetadataOmitsBatchOfOne(t *testing.T) {
	cfg := testServerConfig()
	cfg.BatchSize = 1
	// Proof of age needs batching, so another doctype.
	setConfiguration(&cfg, func(cc *CredentialConfiguration) { cc.Metadata.Doctype = "org.example.membership.1" })
	s, err := New(cfg, NewMemoryStorage(time.Minute))
	require.NoError(t, err)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(get(t, s, "/.well-known/openid-credential-issuer").Body.Bytes(), &raw))
	require.NotContains(t, raw, "batch_credential_issuance")
}

func TestAuthorizationServerMetadata(t *testing.T) {
	rec := get(t, newTestServer(t, NewMemoryStorage(time.Minute)), "/.well-known/oauth-authorization-server")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var as oauth2.AuthorizationServerMetadata
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &as))

	require.Equal(t, "https://issuer.example", as.Issuer)
	require.Equal(t, "https://issuer.example/openid4vci/token", as.TokenEndpoint)
	require.Equal(t, []string{oauth2.GrantTypePreAuthorizedCode}, as.GrantTypesSupported)
	require.Empty(t, as.ResponseTypesSupported)
}

// Only the pre-authorized code grant works, so nothing of the authorization
// code flow may be advertised.
func TestAuthorizationServerMetadataOmitsAuthorizationCodeFlow(t *testing.T) {
	var raw map[string]any
	require.NoError(t, json.Unmarshal(get(t, newTestServer(t, NewMemoryStorage(time.Minute)), "/.well-known/oauth-authorization-server").Body.Bytes(), &raw))
	for _, key := range []string{"authorization_endpoint", "code_challenge_methods_supported", "scopes_supported"} {
		require.NotContains(t, raw, key)
	}
	require.Equal(t, true, raw["pre-authorized_grant_anonymous_access_supported"])
}
