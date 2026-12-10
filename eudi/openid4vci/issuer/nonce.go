package issuer

import (
	"crypto/rand"
	"net/http"

	"github.com/privacybydesign/irmago/eudi"
)

func nonceKey(nonce string) string { return "openid4vci:nonce:" + nonce }

// handleNonce hands out a c_nonce; the credential endpoint removes it when a
// proof uses it, so each nonce works once.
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
