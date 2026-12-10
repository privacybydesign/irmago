package issuer

import (
	"crypto/rand"
	"net/http"

	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/oauth2"
)

func accessTokenKey(token string) string { return "openid4vci:access-token:" + token }

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		badRequest(w, "invalid_request")
		return
	}
	if r.PostForm.Get("grant_type") != oauth2.GrantTypePreAuthorizedCode {
		badRequest(w, "unsupported_grant_type")
		return
	}
	code := r.PostForm.Get("pre-authorized_code")
	// Offers never carry a tx_code, so a request with one is not for this issuer.
	if code == "" || r.PostForm.Has("tx_code") {
		badRequest(w, "invalid_request")
		return
	}
	session, err := s.store.RetrieveToken(preAuthorizedCodeKey(code))
	if err != nil {
		badRequest(w, "invalid_grant")
		return
	}
	// Whoever removes the code first wins; a concurrent second request fails here.
	if err := s.store.RemoveToken(preAuthorizedCodeKey(code)); err != nil {
		badRequest(w, "invalid_grant")
		return
	}

	token := rand.Text()
	if err := s.store.StoreToken(accessTokenKey(token), session); err != nil {
		eudi.Logger.Errorf("openid4vci issuer: store access token: %v", err)
		serverError(w)
		return
	}
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusOK, map[string]string{"access_token": token, "token_type": "Bearer"})
}
