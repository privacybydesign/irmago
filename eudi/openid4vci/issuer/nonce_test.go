package issuer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
)

func postNonce(t *testing.T, s *Server) *httptest.ResponseRecorder {
	t.Helper()
	return serve(s, httptest.NewRequest(http.MethodPost, noncePath, nil))
}

func TestNonceIsFreshStoredAndUncacheable(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	s := newTestServer(t, store)

	nonces := map[string]bool{}
	for range 2 {
		rec := postNonce(t, s)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

		var body wallet.NonceResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.NotEmpty(t, body.Nonce)

		// The credential endpoint consumes the nonce by removing it.
		_, err := store.RetrieveToken(nonceKey(body.Nonce))
		require.NoError(t, err)
		nonces[body.Nonce] = true
	}
	require.Len(t, nonces, 2)
}

func TestNonceStorageFailure(t *testing.T) {
	rec := postNonce(t, newTestServer(t, failingStorage{}))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.NotContains(t, rec.Body.String(), "c_nonce")
}
