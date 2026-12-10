package issuer

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/privacybydesign/irmago/eudi/oauth2"
)

// Session travels from the order to the pre-authorized code, the access token
// and the credential endpoint.
type Session struct {
	CredentialConfigurationId string `json:"credential_configuration_id"`
	// Namespace -> claim name -> value.
	Claims map[string]map[string]any `json:"claims"`
}

// Offer is a credential offer (OID4VCI §4.1) for one pre-authorized code.
type Offer struct {
	OpenIdUri string `json:"openid_credential_offer_uri"`
	// The same offer under the av-vci:// scheme the AV profile requires (§A.5).
	AvUri string `json:"av_vci_uri"`
}

type credentialOffer struct {
	CredentialIssuer           string                            `json:"credential_issuer"`
	CredentialConfigurationIds []string                          `json:"credential_configuration_ids"`
	Grants                     map[string]preAuthorizedCodeGrant `json:"grants"`
}

type preAuthorizedCodeGrant struct {
	PreAuthorizedCode string `json:"pre-authorized_code"`
}

func preAuthorizedCodeKey(code string) string { return "openid4vci:pre-authorized-code:" + code }

// newOffer stores a pre-authorized code for session and returns the offer that carries it.
func newOffer(store Storage, cfg Config, session Session) (Offer, error) {
	code := rand.Text()
	raw, err := json.Marshal(session)
	if err != nil {
		return Offer{}, err
	}
	if err := store.StoreToken(preAuthorizedCodeKey(code), string(raw)); err != nil {
		return Offer{}, fmt.Errorf("failed to store pre-authorized code: %w", err)
	}
	offer, err := json.Marshal(credentialOffer{
		CredentialIssuer:           cfg.issuer(),
		CredentialConfigurationIds: []string{session.CredentialConfigurationId},
		Grants:                     map[string]preAuthorizedCodeGrant{oauth2.GrantTypePreAuthorizedCode: {PreAuthorizedCode: code}},
	})
	if err != nil {
		return Offer{}, err
	}
	query := "?credential_offer=" + url.QueryEscape(string(offer))
	return Offer{OpenIdUri: "openid-credential-offer://" + query, AvUri: "av-vci://" + query}, nil
}
