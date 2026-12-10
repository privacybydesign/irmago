package issuer

import (
	"encoding/json"
	"net/http"

	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/oauth2"
)

func (s *Server) issuerMetadata() metadata.CredentialIssuerMetadata {
	base := s.cfg.issuer()
	configurations := make(map[string]metadata.CredentialConfiguration, len(s.cfg.CredentialConfigurations))
	for id, cc := range s.cfg.CredentialConfigurations {
		configurations[id] = cc.Metadata
	}
	m := metadata.CredentialIssuerMetadata{
		CredentialIssuer:                  base,
		CredentialEndpoint:                base + credentialPath,
		NonceEndpoint:                     base + noncePath,
		CredentialConfigurationsSupported: configurations,
	}
	// Wallets reject a batch_size of 1 or less, so a batch of one is advertised as no batch.
	if s.cfg.BatchSize > 1 {
		m.BatchCredentialIssuance = &metadata.BatchCredentialIssuance{BatchSize: s.cfg.BatchSize}
	}
	return m
}

// authorizationServerMetadata is our own struct: irmago's type always writes
// authorization_endpoint, and there is none, because only the pre-authorized
// code grant is supported.
type authorizationServerMetadata struct {
	Issuer        string `json:"issuer"`
	TokenEndpoint string `json:"token_endpoint"`
	// Required by RFC 8414; empty because there is no authorization endpoint.
	ResponseTypesSupported []string `json:"response_types_supported"`
	GrantTypesSupported    []string `json:"grant_types_supported"`
	// The token endpoint takes a pre-authorized code without client_id, as irmago's wallet sends it.
	PreAuthorizedGrantAnonymousAccessSupported bool `json:"pre-authorized_grant_anonymous_access_supported"`
}

func (s *Server) authorizationServerMetadata() authorizationServerMetadata {
	return authorizationServerMetadata{
		Issuer:                 s.cfg.issuer(),
		TokenEndpoint:          s.cfg.issuer() + tokenPath,
		ResponseTypesSupported: []string{},
		GrantTypesSupported:    []string{oauth2.GrantTypePreAuthorizedCode},
		PreAuthorizedGrantAnonymousAccessSupported: true,
	}
}

func serveJson(v any) http.HandlerFunc {
	body, err := json.Marshal(v)
	return func(w http.ResponseWriter, _ *http.Request) {
		if err != nil {
			eudi.Logger.Errorf("openid4vci issuer: marshal metadata: %v", err)
			serverError(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}
