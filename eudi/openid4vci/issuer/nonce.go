package issuer

import (
	"crypto/rand"
	"net/http"

	"github.com/privacybydesign/irmago/eudi"
)

func nonceKey(nonce string) string { return "openid4vci:nonce:" + nonce }

func (s *Server) handleNonce(w http.ResponseWriter, _ *http.Request) {
	nonce := rand.Text()
	if err := s.store.StoreToken(nonceKey(nonce), ""); err != nil {
		eudi.Logger.Errorf("openid4vci issuer: store c_nonce: %v", err)
		serverError(w)
		return
	}
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusOK, map[string]string{"c_nonce": nonce})
}
