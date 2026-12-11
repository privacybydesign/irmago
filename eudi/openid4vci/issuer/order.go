package issuer

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/privacybydesign/irmago/eudi"
)

const maxOrderBytes = 64 << 10

type orderRequest struct {
	CredentialConfigurationId string `json:"credential_configuration_id"`
	// Claim name -> value, as the requestor checked them.
	Claims map[string]any `json:"claims"`
}

// handleOrder lets the requestor order a credential; the answer is the offer
// for the wallet.
func (s *Server) handleOrder(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	// Hashed first, because ConstantTimeCompare returns early on a length difference.
	got, want := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(s.cfg.OrderToken))
	if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		invalidToken(w)
		return
	}
	session, err := s.readOrder(http.MaxBytesReader(w, r.Body, maxOrderBytes))
	if err != nil {
		eudi.Logger.Infof("openid4vci issuer: rejected order: %s", oneLine(err))
		badRequest(w, "invalid_order")
		return
	}
	offer, err := newOffer(s.store, s.cfg, session)
	if err != nil {
		eudi.Logger.Errorf("openid4vci issuer: %v", err)
		serverError(w)
		return
	}
	w.Header().Set(cacheControlHeader, noStoreHeader)
	writeJson(w, http.StatusOK, offer)
}

func (s *Server) readOrder(body io.Reader) (Session, error) {
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	var order orderRequest
	if err := decoder.Decode(&order); err != nil {
		return Session{}, err
	}
	if decoder.More() {
		return Session{}, errors.New("more than one JSON value")
	}
	cc, ok := s.cfg.CredentialConfigurations[order.CredentialConfigurationId]
	if !ok {
		return Session{}, fmt.Errorf("unknown credential configuration %q", order.CredentialConfigurationId)
	}
	namespaces, mandatory, err := cc.claimNamespaces()
	if err != nil {
		return Session{}, err
	}
	if len(order.Claims) == 0 {
		return Session{}, errors.New("no claims")
	}
	for _, name := range mandatory {
		if _, ok := order.Claims[name]; !ok {
			return Session{}, fmt.Errorf("mandatory claim %s is missing", name)
		}
	}
	claims := map[string]map[string]any{}
	for name, value := range order.Claims {
		namespace, ok := namespaces[name]
		if !ok {
			return Session{}, fmt.Errorf("claim %s is not in credential configuration %s", name, order.CredentialConfigurationId)
		}
		switch value.(type) {
		case bool:
		case string:
			if cc.Metadata.Doctype == avDoctype {
				return Session{}, fmt.Errorf("claim %s is not a boolean", name)
			}
		default:
			return Session{}, fmt.Errorf("claim %s is not a boolean or a string", name)
		}
		if claims[namespace] == nil {
			claims[namespace] = map[string]any{}
		}
		claims[namespace][name] = value
	}
	return Session{CredentialConfigurationId: order.CredentialConfigurationId, Claims: claims}, nil
}
