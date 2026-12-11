package issuer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const (
	orderPath      = "/openid4vci/order"
	tokenPath      = "/openid4vci/token"
	noncePath      = "/openid4vci/nonce"
	credentialPath = "/openid4vci/credential"
)

type Server struct {
	cfg    Config
	store  Storage
	signer *mdocSigner
}

// New checks the config and loads the document signer, so a wrong key stops
// startup instead of an issuance.
func New(cfg Config, store Storage) (*Server, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	signer, err := newMdocSigner(cfg.DocumentSigner)
	if err != nil {
		return nil, err
	}
	for id, cc := range cfg.CredentialConfigurations {
		if err := signer.coversValidity(cc.ValidityDays, time.Now()); err != nil {
			return nil, fmt.Errorf("credential configuration %s: %w", id, err)
		}
	}
	return &Server{cfg: cfg, store: store, signer: signer}, nil
}

func (s *Server) Handler() http.Handler {
	router := chi.NewRouter()
	router.Get("/.well-known/openid-credential-issuer", serveJson(s.issuerMetadata()))
	router.Get("/.well-known/oauth-authorization-server", serveJson(s.authorizationServerMetadata()))
	router.Post(orderPath, s.handleOrder)
	router.Post(tokenPath, s.handleToken)
	router.Post(noncePath, s.handleNonce)
	router.Post(credentialPath, s.handleCredential)
	return router
}

const cacheControlHeader = "Cache-Control"
const noStoreHeader = "no-store"

func badRequest(w http.ResponseWriter, code string) {
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusBadRequest, map[string]string{"error": code})
}

func serverError(w http.ResponseWriter) {
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
}

func invalidToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}

func writeJson(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// oneLine strips line breaks from an error that carries request text, so that
// text cannot forge log lines.
func oneLine(err error) string {
	return strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\n", ""), "\r", "")
}
