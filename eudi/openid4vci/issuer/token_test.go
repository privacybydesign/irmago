package issuer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var testSession = Session{
	CredentialConfigurationId: "proof_of_age",
	Claims:                    map[string]map[string]any{avNamespace: {"age_over_18": true, "age_over_21": false}},
}

func storePreAuthorizedCode(t *testing.T, store Storage, code string) {
	t.Helper()
	raw, err := json.Marshal(testSession)
	require.NoError(t, err)
	require.NoError(t, store.StoreToken(preAuthorizedCodeKey(code), string(raw)))
}

func postToken(t *testing.T, s *Server, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return serve(s, req)
}

func preAuthForm(code string) url.Values {
	return url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"pre-authorized_code": {code},
	}
}

func requireError(t *testing.T, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, code, body.Error)
}

func TestTokenPreAuthorizedCode(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	storePreAuthorizedCode(t, store, "code-1")

	rec := postToken(t, newTestServer(t, store), preAuthForm("code-1"))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.NotEmpty(t, body.AccessToken)
	require.Equal(t, "Bearer", body.TokenType)

	// The credential endpoint finds the ordered claims through the access token.
	raw, err := store.RetrieveToken(accessTokenKey(body.AccessToken))
	require.NoError(t, err)
	var session Session
	require.NoError(t, json.Unmarshal([]byte(raw), &session))
	require.Equal(t, testSession, session)
}

func TestTokenPreAuthorizedCodeIsSingleUse(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	storePreAuthorizedCode(t, store, "code-1")
	s := newTestServer(t, store)

	require.Equal(t, http.StatusOK, postToken(t, s, preAuthForm("code-1")).Code)
	requireError(t, postToken(t, s, preAuthForm("code-1")), "invalid_grant")
}

func TestTokenRejectsUnknownPreAuthorizedCode(t *testing.T) {
	requireError(t, postToken(t, newTestServer(t, NewMemoryStorage(time.Minute)), preAuthForm("nope")), "invalid_grant")
}

func TestTokenRejectsMissingPreAuthorizedCode(t *testing.T) {
	requireError(t, postToken(t, newTestServer(t, NewMemoryStorage(time.Minute)), preAuthForm("")), "invalid_request")
}

func TestTokenRejectsUnsupportedGrantType(t *testing.T) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}
	requireError(t, postToken(t, newTestServer(t, NewMemoryStorage(time.Minute)), form), "unsupported_grant_type")
}

// There is no tx_code: an offer never has one, so a request with one is wrong.
func TestTokenRejectsTxCode(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	storePreAuthorizedCode(t, store, "code-1")

	form := preAuthForm("code-1")
	form.Set("tx_code", "123456")
	requireError(t, postToken(t, newTestServer(t, store), form), "invalid_request")
}
