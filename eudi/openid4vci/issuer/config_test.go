package issuer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/stretchr/testify/require"
)

const testOrderToken = "order-secret-0123456789abcdefghij"

// The proof-of-age configuration as it would be in config.json.
const ageConfigurationJson = `{
  "metadata": {
    "format": "mso_mdoc",
    "doctype": "eu.europa.ec.av.1",
    "cryptographic_binding_methods_supported": ["cose_key"],
    "credential_signing_alg_values_supported": [-7],
    "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
    "credential_metadata": {"claims": [
      {"path": ["eu.europa.ec.av.1", "age_over_18"], "mandatory": true},
      {"path": ["eu.europa.ec.av.1", "age_over_21"]}
    ]}
  },
  "validity_days": 90
}`

func ageConfiguration() CredentialConfiguration {
	var cc CredentialConfiguration
	if err := json.Unmarshal([]byte(ageConfigurationJson), &cc); err != nil {
		panic(err)
	}
	return cc
}

func validConfig() Config {
	return Config{
		IssuerUrl:                "https://issuer.example/",
		ListenAddr:               ":8090",
		BatchSize:                30,
		OrderToken:               testOrderToken,
		CredentialConfigurations: map[string]CredentialConfiguration{"proof_of_age": ageConfiguration()},
	}
}

func TestLoadConfigRejectsUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"issuer_url": "https://issuer.example", "scope": "x"}`), 0o600))
	_, err := LoadConfig(path)
	require.Error(t, err)
}

func TestLoadConfigReadsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
		"issuer_url": "https://issuer.example/",
		"batch_size": 30,
		"order_token": "order-secret",
		"document_signer": {"cert_path": "ds.pem", "key_path": "ds.key", "iaca_chain_paths": ["iaca.pem"]},
		"credential_configurations": {"proof_of_age": {
			"metadata": {"format": "mso_mdoc", "doctype": "eu.europa.ec.av.1"},
			"validity_days": 90
		}}
	}`), 0o600))
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.Equal(t, "https://issuer.example", cfg.issuer())
	require.Equal(t, uint(30), cfg.BatchSize)
	require.Equal(t, []string{"iaca.pem"}, cfg.DocumentSigner.IACAChainPaths)
	require.Equal(t, 90, cfg.CredentialConfigurations["proof_of_age"].ValidityDays)
}

func TestValidateAcceptsValidConfig(t *testing.T) {
	require.NoError(t, validConfig().validate())
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"empty issuer_url":  func(c *Config) { c.IssuerUrl = "" },
		"zero batch_size":   func(c *Config) { c.BatchSize = 0 },
		"empty order_token": func(c *Config) { c.OrderToken = "" },
		"short order_token": func(c *Config) { c.OrderToken = testOrderToken[:31] },
		"no configurations": func(c *Config) { c.CredentialConfigurations = nil },
		"format not mso_mdoc": func(c *Config) {
			setConfiguration(c, func(cc *CredentialConfiguration) { cc.Metadata.Format = "dc+sd-jwt" })
		},
		"empty doctype":      func(c *Config) { setConfiguration(c, func(cc *CredentialConfiguration) { cc.Metadata.Doctype = "" }) },
		"zero validity_days": func(c *Config) { setConfiguration(c, func(cc *CredentialConfiguration) { cc.ValidityDays = 0 }) },
		"no claims": func(c *Config) {
			setConfiguration(c, func(cc *CredentialConfiguration) { cc.Metadata.CredentialMetadata = nil })
		},
		"claim path of one":   func(c *Config) { setClaims(c, metadata.ClaimsPathPointer{"age_over_18"}) },
		"claim path not text": func(c *Config) { setClaims(c, metadata.ClaimsPathPointer{avNamespace, 18}) },
		"duplicate claim name": func(c *Config) {
			setClaims(c, metadata.ClaimsPathPointer{avNamespace, "x"}, metadata.ClaimsPathPointer{"other", "x"})
		},
		"proof of age without batching": func(c *Config) { c.BatchSize = 1 },
		"proof of age over 90 days": func(c *Config) {
			setConfiguration(c, func(cc *CredentialConfiguration) { cc.ValidityDays = 91 })
		},
		"proof of age with age_over_18 optional": func(c *Config) {
			setConfiguration(c, func(cc *CredentialConfiguration) { cc.Metadata.CredentialMetadata.Claims[0].Mandatory = nil })
		},
		"proof of age with another claim": func(c *Config) { addClaim(c, metadata.ClaimsPathPointer{avNamespace, "family_name"}) },
		"proof of age claim in another namespace": func(c *Config) {
			addClaim(c, metadata.ClaimsPathPointer{"org.iso.18013.5.1", "age_over_65"})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig()
			mutate(&cfg)
			require.Error(t, cfg.validate())
		})
	}
}

func TestClaimNamespaces(t *testing.T) {
	namespaces, mandatory, err := ageConfiguration().claimNamespaces()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"age_over_18": avNamespace, "age_over_21": avNamespace}, namespaces)
	require.Equal(t, []string{"age_over_18"}, mandatory)
}

func setConfiguration(c *Config, mutate func(*CredentialConfiguration)) {
	cc := ageConfiguration()
	mutate(&cc)
	c.CredentialConfigurations = map[string]CredentialConfiguration{"proof_of_age": cc}
}

func setClaims(c *Config, paths ...metadata.ClaimsPathPointer) {
	setConfiguration(c, func(cc *CredentialConfiguration) {
		cc.Metadata.CredentialMetadata.Claims = nil
		for _, p := range paths {
			cc.Metadata.CredentialMetadata.Claims = append(cc.Metadata.CredentialMetadata.Claims, metadata.ClaimsDescription{Path: p})
		}
	})
}

func addClaim(c *Config, path metadata.ClaimsPathPointer) {
	setConfiguration(c, func(cc *CredentialConfiguration) {
		cc.Metadata.CredentialMetadata.Claims = append(cc.Metadata.CredentialMetadata.Claims, metadata.ClaimsDescription{Path: path})
	})
}
