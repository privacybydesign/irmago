// Package issuer is an OpenID4VCI credential issuer for mdocs. A requestor
// (such as go-passport-issuer) orders a credential with the claim values it
// checked; the server answers with an offer, and the wallet fetches a batch of
// mdocs with the pre-authorized code grant.
package issuer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/privacybydesign/irmago/eudi/metadata"
)

const minOrderTokenLength = 32

// The EU proof-of-age mdoc, AV spec 1.1.0 Annex A.4 and §3.4.3.
const (
	avDoctype         = "eu.europa.ec.av.1"
	avNamespace       = avDoctype
	avMaxValidityDays = 90
)

var avClaimName = regexp.MustCompile(`^age_over_[0-9]{2}$`)

type Config struct {
	IssuerUrl  string `json:"issuer_url"`
	ListenAddr string `json:"listen_addr"`
	// Advertised to wallets and the most credentials one request gets.
	BatchSize uint `json:"batch_size"`
	// The requestor sends this as a Bearer token with each order.
	OrderToken               string                             `json:"order_token"`
	DocumentSigner           DocumentSignerConfig               `json:"document_signer"`
	CredentialConfigurations map[string]CredentialConfiguration `json:"credential_configurations"`
}

type DocumentSignerConfig struct {
	CertPath       string   `json:"cert_path"`
	KeyPath        string   `json:"key_path"`
	IACAChainPaths []string `json:"iaca_chain_paths"`
}

type CredentialConfiguration struct {
	// Served as is in the issuer metadata. Its claims are the only ones an order
	// may set, and the mandatory ones must be in every order.
	Metadata     metadata.CredentialConfiguration `json:"metadata"`
	ValidityDays int                              `json:"validity_days"`
}

func LoadConfig(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// issuer is the Credential Issuer Identifier. Offers and metadata must use the
// exact same string, since wallets compare them without normalising.
func (cfg Config) issuer() string { return strings.TrimRight(cfg.IssuerUrl, "/") }

func (cfg Config) validate() error {
	if cfg.issuer() == "" {
		return errors.New("issuer_url is empty")
	}
	if cfg.BatchSize == 0 {
		return errors.New("batch_size must be positive")
	}
	// Anyone who guesses it can order any claims, and /order has no rate limit.
	if len(cfg.OrderToken) < minOrderTokenLength {
		return fmt.Errorf("order_token must be at least %d characters", minOrderTokenLength)
	}
	if len(cfg.CredentialConfigurations) == 0 {
		return errors.New("credential_configurations is empty")
	}
	for id, cc := range cfg.CredentialConfigurations {
		if err := cc.validate(); err != nil {
			return fmt.Errorf("credential configuration %s: %w", id, err)
		}
		// AV spec §4.3: an Attestation Provider SHALL support batch issuance.
		if cc.Metadata.Doctype == avDoctype && cfg.BatchSize < 2 {
			return fmt.Errorf("credential configuration %s: %s needs batch_size of at least 2", id, avDoctype)
		}
	}
	return nil
}

func (cc CredentialConfiguration) validate() error {
	if cc.Metadata.Format != "mso_mdoc" {
		return fmt.Errorf("format must be mso_mdoc, got %q", cc.Metadata.Format)
	}
	if cc.Metadata.Doctype == "" {
		return errors.New("doctype is empty")
	}
	if cc.ValidityDays <= 0 {
		return errors.New("validity_days must be positive")
	}
	namespaces, mandatory, err := cc.claimNamespaces()
	if err != nil {
		return err
	}
	if cc.Metadata.Doctype == avDoctype {
		return validateProofOfAge(cc.ValidityDays, namespaces, mandatory)
	}
	return nil
}

func validateProofOfAge(validityDays int, namespaces map[string]string, mandatory []string) error {
	if validityDays > avMaxValidityDays {
		return fmt.Errorf("validity_days of %s is at most %d, got %d", avDoctype, avMaxValidityDays, validityDays)
	}
	if !slices.Contains(mandatory, "age_over_18") {
		return fmt.Errorf("%s needs age_over_18 as a mandatory claim", avDoctype)
	}
	for name, namespace := range namespaces {
		if namespace != avNamespace || !avClaimName.MatchString(name) {
			return fmt.Errorf("%s allows only age_over_NN claims in namespace %s, got %s in %s", avDoctype, avNamespace, name, namespace)
		}
	}
	return nil
}

// claimNamespaces maps each claim name to its namespace, from the metadata's
// claim paths [namespace, name], and lists the mandatory claims.
func (cc CredentialConfiguration) claimNamespaces() (map[string]string, []string, error) {
	if cc.Metadata.CredentialMetadata == nil || len(cc.Metadata.CredentialMetadata.Claims) == 0 {
		return nil, nil, errors.New("credential_metadata.claims is empty")
	}
	namespaces := map[string]string{}
	var mandatory []string
	for _, claim := range cc.Metadata.CredentialMetadata.Claims {
		if len(claim.Path) != 2 {
			return nil, nil, fmt.Errorf("claim path %v is not [namespace, name]", claim.Path)
		}
		namespace, nsOk := claim.Path[0].(string)
		name, nameOk := claim.Path[1].(string)
		if !nsOk || !nameOk || namespace == "" || name == "" {
			return nil, nil, fmt.Errorf("claim path %v is not [namespace, name]", claim.Path)
		}
		if _, dup := namespaces[name]; dup {
			return nil, nil, fmt.Errorf("claim name %s appears twice", name)
		}
		namespaces[name] = namespace
		if claim.Mandatory != nil && *claim.Mandatory {
			mandatory = append(mandatory, name)
		}
	}
	return namespaces, mandatory, nil
}
