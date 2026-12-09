package openid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/credentials/proofs"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc"
	"github.com/privacybydesign/irmago/eudi/credentials/vcdm"
	"github.com/privacybydesign/irmago/eudi/credentials/vcdmsdjwt"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/sdjwt"
	"github.com/privacybydesign/irmago/eudi/sdjwt/sdjwttest"
	"github.com/privacybydesign/irmago/eudi/services"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/eudi/storage/filesystem"
	"github.com/privacybydesign/irmago/eudi/storage/sqlcipherstorage"
	"github.com/privacybydesign/irmago/eudi/utils"
	"github.com/privacybydesign/irmago/testdata"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

func Test_openid4vciSession_obtainCredential_checksFail(t *testing.T) {
	credEndpointHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	tests := []struct {
		name        string
		accessToken string
		testOptions CredentialRequestTestOptions
		expectedErr string
	}{
		{
			name:        "nonce is required (NonceEndpoint is available), but no nonce was passed",
			accessToken: "not-checked",
			expectedErr: "credential request requires nonce but none was provided",
		},
		{
			name:        "credential configuration not supported",
			accessToken: "not-checked",
			testOptions: NonceNotRequired | CredentialConfigurationWithUnsupportedFeature,
			expectedErr: `credential configuration "credential-config-1" is not supported: unsupported credential format "jwt_vc_json-ld"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Initialize environment
			session, ts := setupTestEnvironment(t, tt.testOptions, credEndpointHandler)
			defer ts.Close()

			_, err := session.obtainCredential("credential-config-1", nil, tt.accessToken)

			if err == nil {
				t.Errorf("Expected error, got nil")
			} else if tt.expectedErr != "" && err.Error() != tt.expectedErr {
				t.Errorf("Expected error %q, got %q", tt.expectedErr, err.Error())
			}
		})
	}
}

func Test_openid4vciSession_obtainCredential_errorResponses(t *testing.T) {
	var nonce = "test-nonce"

	// Initialize test http server
	credEndpointHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authToken := r.Header.Get("Authorization")

		switch authToken {
		case "Bearer valid_token::deferred_response":
			// Simulate deferred credential response (not supported yet)
			w.WriteHeader(http.StatusAccepted)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{
				"transaction_id": "12345",
				"interval": 5,
				"notification_id": "notif-67890"
				}`))
		case "Bearer unauthorized_token::no_error":
			// Simulate unauthorized without error details
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer unauthorized_token::with_error":
			// Simulate unauthorized with error details
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="The access token expired"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer forbidden_token::missing_scope_with_error":
			// Simulate forbidden with error details
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", error_description="The request requires higher privileges", scope="yivi.read"`)
			w.WriteHeader(http.StatusForbidden)
		case "Bearer invalid_request":
			// Simulate bad request with error details
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{
				"error": "invalid_request",
				"error_description": "The request is invalid (missing field XYZ)"
				}`))
		}
	})

	s, ts := setupTestEnvironment(t, 0, credEndpointHandler)
	defer ts.Close()

	tests := []struct {
		name        string
		s           *session
		accessToken string
		nonce       *string
		expectedErr string
	}{
		{
			name:        "test deferred credential response not supported yet",
			s:           s,
			accessToken: "valid_token::deferred_response",
			nonce:       &nonce,
			expectedErr: "wallet does not accept deferred credential responses for now",
		},
		{
			name:        "test unauthorized token, no error in header",
			s:           s,
			accessToken: "unauthorized_token::no_error",
			nonce:       &nonce,
			expectedErr: "credential request unauthorized",
		},
		{
			name:        "test unauthorized token, with error in header",
			s:           s,
			accessToken: "unauthorized_token::with_error",
			nonce:       &nonce,
			expectedErr: "credential request failed with error \"invalid_token\": The access token expired",
		},
		{
			name:        "test forbidden token (missing scope), with error in header",
			s:           s,
			accessToken: "forbidden_token::missing_scope_with_error",
			nonce:       &nonce,
			expectedErr: "credential request failed with error \"insufficient_scope\": The request requires higher privileges (required scope: yivi.read)",
		},
		{
			name:        "test bad request (invalid request)",
			s:           s,
			accessToken: "invalid_request",
			nonce:       &nonce,
			expectedErr: "credential request failed with error \"invalid_request\": The request is invalid (missing field XYZ)",
		},
		// TODO:
		// add test for failed response; nonce needs refresh;  also on higher level (requestCredentials, where nonce is retrieved)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.s.obtainCredential("credential-config-1", tt.nonce, tt.accessToken)

			if err == nil {
				t.Errorf("Expected error, got nil")
			} else if tt.expectedErr != "" && err.Error() != tt.expectedErr {
				t.Errorf("Expected error %q, got %q", tt.expectedErr, err.Error())
			}
		})
	}
}

func Test_openid4vciSession_obtainCredential_successResponses(t *testing.T) {
	// Build a real SD-JWT VC using the same test key + cert chain used in client_test.go
	chain := testdata.IssuerCert_openid4vc_staging_yivi_app_Bytes
	certChain, err := utils.ParsePemCertificateChainToX5cFormat(chain)
	require.NoError(t, err)

	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	holderJwkKey, err := jwk.Import[jwk.Key](holderKey)
	require.NoError(t, err)

	testCredential, err := createTestSdJwtVcWithHolderKey(
		"test.credential.type",
		"https://openid4vc.staging.yivi.app",
		map[string]string{"name": "Test User"},
		certChain,
		holderJwkKey,
	)
	require.NoError(t, err)

	credEndpointHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(CredentialResponse{
			Credentials: []CredentialInstance{{Credential: string(testCredential)}},
		})
		w.Write(resp)
	})

	sess, ts := setupTestEnvironment(t, NonceNotRequired, credEndpointHandler)
	defer ts.Close()

	holderVerifier := sdjwtvc.NewHolderVerificationProcessor(
		sdjwtvc.CreateDefaultVerificationContext(chain),
	)
	sess.formats = services.CredentialFormats{
		models.CredentialFormatSdJwtVc: {Parser: services.NewSdJwtVcCredentialFormatParser(holderVerifier)},
	}

	fetched, err := sess.obtainCredential("credential-config-1", nil, "test-token")
	require.NoError(t, err)
	require.NotNil(t, fetched)
	require.Equal(t, "credential-config-1", fetched.credentialConfigurationId)
	require.Len(t, fetched.parsedCredentials, 1)
	require.False(t, fetched.requireCryptographicKeyBinding)
}

type CredentialRequestTestOptions uint

const (
	NonceNotRequired                              CredentialRequestTestOptions = 1
	CredentialConfigurationWithUnsupportedFeature CredentialRequestTestOptions = 2
)

func setupTestEnvironment(t *testing.T, opts CredentialRequestTestOptions, credEndpointHandler http.Handler) (
	*session,
	*httptest.Server,
) {
	tempDir := t.TempDir()
	ts := httptest.NewServer(credEndpointHandler)

	scope := "test-scope"
	credentialConfig := &metadata.CredentialConfiguration{
		Format: metadata.CredentialFormatIdentifier_SdJwtVc,
		Scope:  &scope,
	}

	if opts&CredentialConfigurationWithUnsupportedFeature == CredentialConfigurationWithUnsupportedFeature {
		// Configure unsupported format to force 'unsupported'
		credentialConfig.Format = metadata.CredentialFormatIdentifier_W3CVCLD
	}

	var aesKey [32]byte
	copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")

	eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", tempDir)
	require.NoError(t, err)

	session := &session{
		// The SD-JWT VC format is registered so a test that never reaches the
		// parser (an HTTP error, an encrypted request) still resolves its format;
		// tests that parse a credential replace the parser with a real one.
		formats: services.CredentialFormats{
			models.CredentialFormatSdJwtVc: {Parser: services.NewSdJwtVcCredentialFormatParser(nil)},
		},
		storage: eudiStorage,
		credentialOffer: &CredentialOffer{
			CredentialConfigurationIds: []string{"credential-config-1"},
		},
		credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
			CredentialEndpoint: ts.URL,
			NonceEndpoint:      "https://nonce-endpoint",
			CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
				"credential-config-1": *credentialConfig,
			},
		},
		httpClient:     ts.Client(),
		handler:        newMockSessionHandler(t),
		issuerSettings: openid4vciSessionIssuerSettings{},
	}

	if opts&NonceNotRequired == NonceNotRequired {
		session.credentialIssuerMetadata.NonceEndpoint = ""
	}

	return session, ts
}

func Test_openid4vciSession_configureIssuerSettings_credentialRequestEncryption(t *testing.T) {
	ecPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	encKey, err := jwk.Import[jwk.Key](ecPrivateKey)
	require.NoError(t, err)
	require.NoError(t, encKey.Set(jwk.AlgorithmKey, jwa.ECDH_ES()))
	require.NoError(t, encKey.Set(jwk.KeyUsageKey, "enc"))

	// Same key but without "enc" usage, to test the "no suitable key" error path
	keyWithoutUsage, err := jwk.Import[jwk.Key](ecPrivateKey)
	require.NoError(t, err)
	require.NoError(t, keyWithoutUsage.Set(jwk.AlgorithmKey, jwa.ECDH_ES()))

	encJwks := jwk.NewSet()
	require.NoError(t, encJwks.AddKey(encKey))

	noUsageJwks := jwk.NewSet()
	require.NoError(t, noUsageJwks.AddKey(keyWithoutUsage))

	// An encryption key whose alg is not on the wallet's allow-list
	rsa15Key, err := jwk.Import[jwk.Key](ecPrivateKey)
	require.NoError(t, err)
	require.NoError(t, rsa15Key.Set(jwk.AlgorithmKey, jwa.RSA1_5()))
	require.NoError(t, rsa15Key.Set(jwk.KeyUsageKey, "enc"))

	rsa15Jwks := jwk.NewSet()
	require.NoError(t, rsa15Jwks.AddKey(rsa15Key))

	rsa15ThenEncJwks := jwk.NewSet()
	require.NoError(t, rsa15ThenEncJwks.AddKey(rsa15Key))
	require.NoError(t, rsa15ThenEncJwks.AddKey(encKey))

	tests := []struct {
		name            string
		encryption      *metadata.CredentialRequestEncryption
		expectErr       string
		expectEncrypted bool
	}{
		{
			name:            "no encryption config",
			encryption:      nil,
			expectEncrypted: false,
		},
		{
			name: "encryption not required",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               encJwks,
				EncValuesSupported: []string{"A128GCM"},
				EncryptionRequired: false,
			},
			expectEncrypted: false,
		},
		{
			name: "encryption required with valid config",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               encJwks,
				EncValuesSupported: []string{"A128GCM"},
				EncryptionRequired: true,
			},
			expectEncrypted: true,
		},
		{
			name: "encryption required but no supported content encryption algorithm",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               encJwks,
				EncValuesSupported: []string{"UNSUPPORTED_ALG_XYZ"},
				EncryptionRequired: true,
			},
			expectErr: "no supported encryption algorithm found for credential request encryption",
		},
		{
			name: "encryption required but no key with enc usage in JWKS",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               noUsageJwks,
				EncValuesSupported: []string{"A128GCM"},
				EncryptionRequired: true,
			},
			expectErr: "no suitable key found in jwks for credential request encryption",
		},
		{
			name: "encryption required but only an RSA1_5 key in JWKS",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               rsa15Jwks,
				EncValuesSupported: []string{"A128GCM"},
				EncryptionRequired: true,
			},
			expectErr: "no suitable key found in jwks for credential request encryption",
		},
		{
			name: "encryption required, RSA1_5 key listed first is skipped",
			encryption: &metadata.CredentialRequestEncryption{
				Jwks:               rsa15ThenEncJwks,
				EncValuesSupported: []string{"A128GCM"},
				EncryptionRequired: true,
			},
			expectEncrypted: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// configureIssuerSettings fetches AS metadata over HTTP; serve a minimal response
			asServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{}`))
			}))
			defer asServer.Close()

			s := &session{
				credentialOffer: &CredentialOffer{
					CredentialIssuer: asServer.URL,
					Grants: &Grants{
						PreAuthorizedCodeGrant: &PreAuthorizedCodeGrant{
							PreAuthorizedCode: "test-code",
						},
					},
				},
				credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
					CredentialRequestEncryption: tt.encryption,
				},
				issuerSettings: openid4vciSessionIssuerSettings{},
			}

			err := s.configureIssuerSettings()

			if tt.expectErr != "" {
				require.ErrorContains(t, err, tt.expectErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.expectEncrypted, s.issuerSettings.useCredentialRequestEncryption)
			if tt.expectEncrypted {
				require.NotNil(t, s.issuerSettings.credentialRequestEncryptionKey)
				require.NotNil(t, s.issuerSettings.credentialRequestContentEncryptionAlg)
				require.Equal(t, jwa.A128GCM(), *s.issuerSettings.credentialRequestContentEncryptionAlg)
				keyAlg, _ := (*s.issuerSettings.credentialRequestEncryptionKey).Algorithm()
				require.Equal(t, jwa.ECDH_ES(), keyAlg)
			}
		})
	}
}

func Test_openid4vciSession_configureIssuerSettings_grantSelection(t *testing.T) {
	authGrant := &AuthorizationCodeGrant{}
	preAuthGrant := &PreAuthorizedCodeGrant{PreAuthorizedCode: "pre-auth-code"}

	tests := []struct {
		name string
		// asMetadata is the authorization server metadata document served to the
		// session; it determines the grant type for an offer without grants.
		asMetadata  string
		grants      *Grants
		expectGrant GrantType
		expectErr   string
	}{
		{
			name:        "both grants offered prefers pre-authorized code",
			grants:      &Grants{AuthorizationCodeGrant: authGrant, PreAuthorizedCodeGrant: preAuthGrant},
			expectGrant: GrantType_PreAuthorizedCode,
		},
		{
			name:        "only authorization code uses authorization code",
			grants:      &Grants{AuthorizationCodeGrant: authGrant},
			expectGrant: GrantType_AuthorizationCode,
		},
		{
			name:        "only pre-authorized code uses pre-authorized code",
			grants:      &Grants{PreAuthorizedCodeGrant: preAuthGrant},
			expectGrant: GrantType_PreAuthorizedCode,
		},
		{
			// OID4VCI v1.0 § 4.1.1: no grants means the wallet determines the
			// grant type from the authorization server metadata.
			name:        "absent grants derives authorization code from grant_types_supported",
			asMetadata:  `{"grant_types_supported":["authorization_code","refresh_token"]}`,
			grants:      nil,
			expectGrant: GrantType_AuthorizationCode,
		},
		{
			name:        "empty grants object derives authorization code",
			asMetadata:  `{"grant_types_supported":["authorization_code"]}`,
			grants:      &Grants{},
			expectGrant: GrantType_AuthorizationCode,
		},
		{
			// RFC 8414 § 2: an omitted grant_types_supported defaults to
			// ["authorization_code", "implicit"].
			name:        "absent grants derives authorization code when grant_types_supported is omitted",
			asMetadata:  `{}`,
			grants:      nil,
			expectGrant: GrantType_AuthorizationCode,
		},
		{
			// The pre-authorized code flow needs a pre-authorized_code, which
			// only the offer can supply, so it cannot be derived.
			name:       "absent grants without authorization code support returns error",
			asMetadata: `{"grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code"]}`,
			grants:     nil,
			expectErr:  "authorization server does not support the authorization_code grant type",
		},
		{
			name:      "grants with only unsupported grant types returns error",
			grants:    &Grants{UnsupportedGrantTypes: []string{"urn:example:some-future-grant"}},
			expectErr: "no supported grant type found in credential offer, which only offers urn:example:some-future-grant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asMetadata := tt.asMetadata
			if asMetadata == "" {
				asMetadata = `{}`
			}
			asServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(asMetadata))
			}))
			defer asServer.Close()

			s := &session{
				credentialOffer: &CredentialOffer{
					CredentialIssuer: asServer.URL,
					Grants:           tt.grants,
				},
				credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{},
				issuerSettings:           openid4vciSessionIssuerSettings{},
			}

			err := s.configureIssuerSettings()

			if tt.expectErr != "" {
				require.ErrorContains(t, err, tt.expectErr)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, s.issuerSettings.grantType)
			require.Equal(t, tt.expectGrant, s.issuerSettings.grantType.GetGrantType())
		})
	}
}

// An offer without grants carries no authorization_server hint either, so the
// authorization server has to be picked from the issuer metadata without
// consulting the (not yet determined) grant.
func Test_openid4vciSession_configureIssuerSettings_derivesGrantWithAdvertisedAuthorizationServers(t *testing.T) {
	asServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"grant_types_supported":["authorization_code"]}`))
	}))
	defer asServer.Close()

	s := &session{
		credentialOffer: &CredentialOffer{
			CredentialIssuer: "https://issuer.example.com",
		},
		credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
			AuthorizationServers: []string{asServer.URL},
		},
		issuerSettings: openid4vciSessionIssuerSettings{},
	}

	require.NoError(t, s.configureIssuerSettings())
	require.Equal(t, asServer.URL, s.issuerSettings.authorizationServer)
	require.Equal(t, GrantType_AuthorizationCode, s.issuerSettings.grantType.GetGrantType())
}

func Test_openid4vciSession_grantAccessorsUseTheConfiguredGrant(t *testing.T) {
	s := &session{
		credentialOffer: &CredentialOffer{CredentialIssuer: "https://issuer.example.com"},
		issuerSettings:  openid4vciSessionIssuerSettings{grantType: &AuthorizationCodeGrant{}},
	}

	// The offer has no grants member at all, so a handler reading the grant from
	// the offer instead of from the session settings would nil dereference here.
	grant, err := s.authorizationCodeGrant()
	require.NoError(t, err)
	require.Nil(t, grant.IssuerState)

	_, err = s.preAuthorizedCodeGrant()
	require.ErrorContains(t, err, "not configured with a pre-authorized code grant")
}

func Test_openid4vciSession_obtainCredential_sendsEncryptedRequest(t *testing.T) {
	ecPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwkPrivKey, err := jwk.Import[jwk.Key](ecPrivateKey)
	require.NoError(t, err)
	require.NoError(t, jwkPrivKey.Set(jwk.AlgorithmKey, jwa.ECDH_ES()))
	require.NoError(t, jwkPrivKey.Set(jwk.KeyUsageKey, "enc"))

	pubKey, err := jwkPrivKey.PublicKey()
	require.NoError(t, err)

	var receivedContentType string
	var receivedBody []byte

	credEndpointHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedContentType = r.Header.Get("Content-Type")
		receivedBody, _ = io.ReadAll(r.Body)
		// Return 400 so obtainCredential returns an error without needing a valid credential response
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error": "test_error", "error_description": "intentional test error"}`))
	})

	sess, ts := setupTestEnvironment(t, NonceNotRequired, credEndpointHandler)
	defer ts.Close()

	sess.issuerSettings.useCredentialRequestEncryption = true
	sess.issuerSettings.credentialRequestEncryptionKey = &pubKey
	contentEncryptionAlg := jwa.A128CBC_HS256()
	sess.issuerSettings.credentialRequestContentEncryptionAlg = &contentEncryptionAlg

	_, err = sess.obtainCredential("credential-config-1", nil, "test-token")
	// The 400 from the server causes this error — encryption itself must not have failed
	require.ErrorContains(t, err, "credential request failed with error")

	// The request must be sent as an encrypted JWT
	require.Equal(t, "application/jwt", receivedContentType)

	// JWE compact serialization has exactly 5 dot-separated parts
	parts := strings.Split(strings.TrimSpace(string(receivedBody)), ".")
	require.Len(t, parts, 5, "expected JWE compact serialization (5 dot-separated parts)")

	// The request is encrypted with the content encryption algorithm chosen from the
	// issuer's enc_values_supported, not with jwx's default
	msg, err := jwe.Parse(receivedBody)
	require.NoError(t, err)
	enc, ok := msg.ProtectedHeaders().ContentEncryption()
	require.True(t, ok)
	require.Equal(t, jwa.A128CBC_HS256(), enc)

	// Decrypt and verify the payload contains the correct credential configuration ID
	decrypted, err := jwe.Decrypt(receivedBody, jwe.WithKey(jwa.ECDH_ES(), jwkPrivKey))
	require.NoError(t, err)

	token, err := jwt.Parse(decrypted, jwt.WithVerify(false))
	require.NoError(t, err)

	configId, err := jwt.Get[string](token, "credential_configuration_id")
	require.NoError(t, err, "expected credential_configuration_id claim in decrypted JWT")
	require.Equal(t, "credential-config-1", configId)
}

// Test_buildOfferedCredentials_CredentialIdComesFromTheIssuedCredential pins
// where the credential id shown to the user — and recorded in the issuance log —
// is taken from: the credential the issuer signed, with its advertised
// configuration as fallback.
//
// The distinction is not academic for mso_mdoc. A credential configuration
// carries a vct only for dc+sd-jwt (metadata.CredentialConfiguration.VerifiableCredentialType,
// `json:"vct"`), so preferring the configuration leaves an mdoc issuance naming
// nothing at all: an empty id in the permission dialog and in the activity log,
// while the stored batch — keyed off the same docType this reads — has it right.
func Test_buildOfferedCredentials_CredentialIdComesFromTheIssuedCredential(t *testing.T) {
	const configId = "credential-config-1"

	// The namespace -> elementIdentifier -> value shape the mdoc branch reads.
	resolvedMdocClaims := &services.ParsedMdoc{
		DocType:    "eu.europa.ec.av.1",
		Namespaces: models.MdocNamespaces{"eu.europa.ec.av.1": {"age_over_18": true}},
	}

	tests := []struct {
		name       string
		configVct  string
		parsed     *services.ParsedCredential
		expectedId string
	}{
		{
			name: "mso_mdoc is named by the docType out of the signed MSO",
			// An mso_mdoc configuration has no vct field to publish.
			configVct: "",
			parsed: &services.ParsedCredential{
				Format:                   models.CredentialFormatMsoMdoc,
				VerifiableCredentialType: "eu.europa.ec.av.1",
				Mdoc:                     resolvedMdocClaims,
			},
			expectedId: "eu.europa.ec.av.1",
		},
		{
			name: "dc+sd-jwt prefers the signed vct over the advertised one",
			// The placeholder veramo publishes, which must not win.
			configVct: "unknown",
			// Both fields carry the vct, as NewSdJwtVcCredentialFormatParser
			// leaves them: ParsedCredential.VerifiableCredentialType is copied
			// from the same IssuerSignedJwtPayload that SdJwtVc exposes. Setting
			// only one would make this subtest pass or fail on which field the
			// code happens to read, rather than on the id it produces.
			parsed: &services.ParsedCredential{
				Format:                   models.CredentialFormatSdJwtVc,
				VerifiableCredentialType: "https://issuer.example.com/vct/pid",
				SdJwtVc: &sdjwtvc.VerifiedSdJwtVc{
					IssuerSignedJwtPayload: sdjwtvc.IssuerSignedJwtPayload{
						VerifiableCredentialType: "https://issuer.example.com/vct/pid",
					},
					ProcessedSdJwtPayload: sdjwt.ProcessedPayload{"given_name": "Alice"},
				},
			},
			expectedId: "https://issuer.example.com/vct/pid",
		},
		{
			name:      "the configuration is the fallback when the credential names nothing",
			configVct: "https://issuer.example.com/vct/fallback",
			parsed: &services.ParsedCredential{
				Format: models.CredentialFormatMsoMdoc,
				Mdoc:   resolvedMdocClaims,
			},
			expectedId: "https://issuer.example.com/vct/fallback",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var aesKey [32]byte
			copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")
			// Needed only for the logo managers the display resolution consults.
			eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", t.TempDir())
			require.NoError(t, err)

			s := &session{
				storage: eudiStorage,
				locale:  "en",
				credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
					CredentialIssuer: "https://issuer.example.com",
					CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
						configId: {
							VerifiableCredentialType: tt.configVct,
							CredentialMetadata:       &metadata.CredentialMetadata{},
						},
					},
				},
			}

			offered := s.buildOfferedCredentials([]*fetchedCredential{{
				credentialConfigurationId: configId,
				parsedCredentials:         []*services.ParsedCredential{tt.parsed},
			}})

			require.Len(t, offered, 1)
			require.Equal(t, tt.expectedId, offered[0].CredentialId)
		})
	}
}

// The permission screen must report the instances actually obtained, not the
// issuer's advertised ceiling.
//
// It read `batch_credential_issuance.batch_size` — the largest `proofs` array the
// issuer will accept — while `batchInstancesToRequest` caps what the wallet asks
// for at `maxBatchInstances`. Against the EUDI reference issuer, which advertises
// 100, the offer promised 100 and the credential list showed 30 the instant it was
// stored, because storage records `len(parsedCredentials)`. Seen on a phone on
// 2026-08-26.
func Test_buildOfferedCredentials_ReportsInstancesObtainedNotAdvertisedCeiling(t *testing.T) {
	const configId = "credential-config-1"

	newInstance := func() *services.ParsedCredential {
		return &services.ParsedCredential{
			Format:                   models.CredentialFormatMsoMdoc,
			VerifiableCredentialType: "eu.europa.ec.av.1",
			IssuerIdentifier:         "https://issuer.example.com",
			Mdoc: &services.ParsedMdoc{
				DocType:    "eu.europa.ec.av.1",
				Namespaces: models.MdocNamespaces{"eu.europa.ec.av.1": {"age_over_18": true}},
			},
		}
	}

	tests := []struct {
		name       string
		advertised *uint
		obtained   int
		// expected is what the offer must promise. One instance is nil rather
		// than 1: services.batchInstanceCountsRemaining reports nil for a
		// stored batch size of 1, since a lone instance is a reusable
		// credential with no count to spend down, and the offer has to say
		// what the list will.
		expected *uint
	}{
		{
			name:       "capped below the issuer's ceiling",
			advertised: new(uint(100)),
			obtained:   int(maxBatchInstances),
			expected:   new(uint(maxBatchInstances)),
		},
		{
			name:       "an issuer advertising no batch issuance promises no count",
			advertised: nil,
			obtained:   1,
			expected:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var aesKey [32]byte
			copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")
			eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", t.TempDir())
			require.NoError(t, err)

			issuerMetadata := &metadata.CredentialIssuerMetadata{
				CredentialIssuer: "https://issuer.example.com",
				CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
					configId: {CredentialMetadata: &metadata.CredentialMetadata{}},
				},
			}
			if tt.advertised != nil {
				issuerMetadata.BatchCredentialIssuance = &metadata.BatchCredentialIssuance{
					BatchSize: *tt.advertised,
				}
			}

			s := &session{storage: eudiStorage, locale: "en", credentialIssuerMetadata: issuerMetadata}

			instances := make([]*services.ParsedCredential, 0, tt.obtained)
			for range tt.obtained {
				instances = append(instances, newInstance())
			}

			offered := s.buildOfferedCredentials([]*fetchedCredential{{
				credentialConfigurationId: configId,
				parsedCredentials:         instances,
			}})

			require.Len(t, offered, 1)
			remaining, ok := offered[0].BatchInstanceCountsRemaining[clientmodels.Format_MsoMdoc]
			require.True(t, ok, "the offer should report a count for the format it carries")
			if tt.expected == nil {
				require.Nil(t, remaining, "a single reusable instance has no count to promise")
				return
			}
			require.NotNil(t, remaining)
			require.Equal(t, *tt.expected, *remaining,
				"the offer must promise what was obtained, since that is what the wallet will hold")
		})
	}
}

func TestParsedCredentialAttributes_PayloadDrives(t *testing.T) {
	en := "en"
	claims := []metadata.ClaimsDescription{
		{
			Path:    metadata.ClaimsPathPointer{"family_name"},
			Display: []metadata.Display{{Name: "Family Name", Locale: &en}},
		},
		{
			Path:    metadata.ClaimsPathPointer{"address"},
			Display: []metadata.Display{{Name: "Address", Locale: &en}},
		},
	}
	payload := sdjwt.ProcessedPayload{
		"family_name": "Smith",
		"given_name":  "Alice",
		"address":     map[string]any{"city": "Amsterdam", "extra": ""},
		"iss":         "https://issuer.example.com",
		"iat":         float64(1),
		"sub":         "u1",
	}

	parsed := &services.ParsedCredential{SdJwtVc: &sdjwtvc.VerifiedSdJwtVc{ProcessedSdJwtPayload: payload}}
	attrs := parsed.Attributes(claims, "en", filesystem.NewFileSystemStorage([32]byte{}, t.TempDir()).Credentials().ImageManager())

	byPath := map[string]int{}
	for i, a := range attrs {
		var parts []string
		for _, p := range a.ClaimPath {
			parts = append(parts, toStr(p))
		}
		byPath[strings.Join(parts, ".")] = i
	}

	// Standard claims are filtered out.
	for _, key := range []string{jwt.IssuerKey, jwt.IssuedAtKey, jwt.SubjectKey} {
		_, present := byPath[key]
		require.False(t, present, "standard claim %q should not appear", key)
	}

	// family_name leaf has the metadata display.
	idx, ok := byPath["family_name"]
	require.True(t, ok, "family_name should appear")
	require.NotNil(t, attrs[idx].DisplayName)
	require.Equal(t, "Family Name", *attrs[idx].DisplayName)

	// given_name is in payload but not metadata → DisplayName nil.
	idx, ok = byPath["given_name"]
	require.True(t, ok, "given_name should appear despite not being in metadata")
	require.Nil(t, attrs[idx].DisplayName)

	// address section header.
	idx, ok = byPath["address"]
	require.True(t, ok, "address section header should appear")
	require.NotNil(t, attrs[idx].DisplayName)
	require.Equal(t, "Address", *attrs[idx].DisplayName)
	require.Nil(t, attrs[idx].Value)

	// address.city: no metadata → no inherited display.
	idx, ok = byPath["address.city"]
	require.True(t, ok)
	require.Nil(t, attrs[idx].DisplayName)
	require.NotNil(t, attrs[idx].Value)
	require.NotNil(t, attrs[idx].Value.String)
	require.Equal(t, "Amsterdam", *attrs[idx].Value.String)

	// address.extra: empty-string value kept.
	idx, ok = byPath["address.extra"]
	require.True(t, ok, "empty-string values should be kept")
	require.NotNil(t, attrs[idx].Value)
	require.NotNil(t, attrs[idx].Value.String)
	require.Equal(t, "", *attrs[idx].Value.String)
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// createTestVcdmSdJwt builds an SD-JWT-secured VCDM credential signed with the
// test issuer key, with one selectively-disclosable credentialSubject leaf and
// a holder cnf key, signed with the given typ: `vc+sd-jwt`, or `dc+sd-jwt` to
// check that a VCDM payload under it is refused.
func createTestVcdmSdJwt(t *testing.T, typ string, x5c []string) string {
	t.Helper()
	cnf, err := sdjwt.HolderKeyClaim(testdata.ParseHolderPubJwk())
	require.NoError(t, err)

	claims := []*sdjwt.ClaimElement{
		sdjwt.Array(vcdm.ContextKey, sdjwt.Item(vcdm.ContextV2)),
		sdjwt.Array(vcdm.TypeKey, sdjwt.Item(vcdm.TypeVerifiableCredential), sdjwt.Item("ExampleCredential")),
		sdjwt.Claim(vcdm.IssuerKey, "https://openid4vc.staging.yivi.app"),
		sdjwt.Claim(vcdm.ValidFromKey, "2020-01-01T00:00:00Z"),
		sdjwt.Claim(vcdm.ValidUntilKey, "2035-01-01T00:00:00Z"),
		sdjwt.Object(vcdm.CredentialSubjectKey,
			sdjwt.Claim("id", "did:example:holder"),
			sdjwt.SdClaim("given_name", "Alice"),
		),
		cnf,
	}

	built, err := sdjwt.NewBuilder().
		WithPayload(claims...).
		WithIssuerCertificateChain(x5c).
		WithTyp(typ).
		Build(sdjwttest.NewEcdsaJwtCreatorWithIssuerTestKey())
	require.NoError(t, err)
	return string(built)
}

func testX5cChain(t *testing.T) []string {
	t.Helper()
	certChain, err := utils.ParsePemCertificateChainToX5cFormat(testdata.SdJwtVc_IssuerCert_openid4vc_staging_yivi_app_Bytes)
	require.NoError(t, err)
	return certChain
}

func Test_openid4vciSession_obtainCredential_vcdmSuccessResponse(t *testing.T) {
	chain := testdata.SdJwtVc_IssuerCert_openid4vc_staging_yivi_app_Bytes
	testCredential := createTestVcdmSdJwt(t, vcdmsdjwt.MediaTypeVcSdJwt, testX5cChain(t))

	sess, ts := setupTestEnvironment(t, NonceNotRequired, vcdmCredentialEndpoint(testCredential))
	defer ts.Close()
	setVcdmConfiguration(sess, metadata.CredentialFormatIdentifier_SdJwtVcdm)

	vcdmStore := &sentinelFormatStore{}
	sess.formats = services.CredentialFormats{
		models.CredentialFormatSdJwtVcdm: {
			Parser: services.NewSdJwtVcdmCredentialFormatParser(
				vcdmsdjwt.NewHolderVerificationProcessor(vcdmsdjwt.CreateDefaultVerificationContext(chain)),
			),
			Store: vcdmStore,
		},
	}

	fetched, err := sess.obtainCredential("credential-config-1", nil, "test-token")
	require.NoError(t, err)
	require.NotNil(t, fetched)
	require.Len(t, fetched.parsedCredentials, 1)
	parsed := fetched.parsedCredentials[0]
	require.Equal(t, models.CredentialFormatSdJwtVcdm, parsed.Format)
	require.NotNil(t, parsed.SdJwtVcdm)
	require.Nil(t, parsed.SdJwtVc)
	require.Same(t, vcdmStore, fetched.support.Store)

	doc := parsed.SdJwtVcdm.Document
	require.Equal(t,
		vcdm.ContextV2+" "+vcdm.TypeVerifiableCredential+" ExampleCredential",
		doc.TypeIdentity())

	subjects, err := doc.CredentialSubjects()
	require.NoError(t, err)
	require.Equal(t, "Alice", subjects[0]["given_name"])
}

// dc+sd-jwt is IETF SD-JWT VC only: a VCDM credential delivered under it is
// refused, not moved to the VCDM tables.
func Test_openid4vciSession_obtainCredential_vcdmUnderDcSdJwtRejected(t *testing.T) {
	chain := testdata.SdJwtVc_IssuerCert_openid4vc_staging_yivi_app_Bytes
	testCredential := createTestVcdmSdJwt(t, "dc+sd-jwt", testX5cChain(t))

	sess, ts := setupTestEnvironment(t, NonceNotRequired, vcdmCredentialEndpoint(testCredential))
	defer ts.Close()
	setVcdmConfiguration(sess, metadata.CredentialFormatIdentifier_SdJwtVc)

	sess.formats = services.CredentialFormats{
		models.CredentialFormatSdJwtVc: {
			Parser: services.NewSdJwtVcCredentialFormatParser(
				sdjwtvc.NewHolderVerificationProcessor(sdjwtvc.CreateDefaultVerificationContext(chain)),
			),
		},
	}

	_, err := sess.obtainCredential("credential-config-1", nil, "test-token")
	require.ErrorContains(t, err, "missing vct")
}

func vcdmCredentialEndpoint(credential string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(CredentialResponse{
			Credentials: []CredentialInstance{{Credential: credential}},
		})
		w.Write(resp)
	})
}

func setVcdmConfiguration(sess *session, format metadata.CredentialFormatIdentifier) {
	config := sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"]
	config.Format = format
	config.CredentialDefinition = &metadata.W3CCredentialDefinition{
		Context: []string{vcdm.ContextV2},
		Type:    []string{vcdm.TypeVerifiableCredential, "ExampleCredential"},
	}
	sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"] = config
}

// sentinelFormatStore is a CredentialFormatStore that does nothing; tests
// compare it by identity to see which store a session picked.
type sentinelFormatStore struct {
	services.CredentialFormatStore
}

// The issued credential must be of the type its configuration declares: an
// issuer asked for one credential must not deliver another, which would then
// be stored under the configuration's display metadata. It may carry more
// types and contexts than declared, as a VCDM type is a set.
func Test_openid4vciSession_obtainCredential_vcdmTypeMustMatchConfiguration(t *testing.T) {
	chain := testdata.SdJwtVc_IssuerCert_openid4vc_staging_yivi_app_Bytes
	testCredential := createTestVcdmSdJwt(t, vcdmsdjwt.MediaTypeVcSdJwt, testX5cChain(t))

	cases := map[string]struct {
		definition metadata.W3CCredentialDefinition
		wantErr    string
	}{
		"same type": {definition: metadata.W3CCredentialDefinition{
			Context: []string{vcdm.ContextV2}, Type: []string{vcdm.TypeVerifiableCredential, "ExampleCredential"},
		}},
		"fewer types and no context": {definition: metadata.W3CCredentialDefinition{
			Type: []string{vcdm.TypeVerifiableCredential},
		}},
		"another type": {definition: metadata.W3CCredentialDefinition{
			Type: []string{vcdm.TypeVerifiableCredential, "DiplomaCredential"},
		}, wantErr: `"DiplomaCredential"`},
		"another context": {definition: metadata.W3CCredentialDefinition{
			Context: []string{vcdm.ContextV2, "https://diploma.example/context/v1"}, Type: []string{vcdm.TypeVerifiableCredential, "ExampleCredential"},
		}, wantErr: `"https://diploma.example/context/v1"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sess, ts := setupTestEnvironment(t, NonceNotRequired, vcdmCredentialEndpoint(testCredential))
			defer ts.Close()
			setVcdmConfiguration(sess, metadata.CredentialFormatIdentifier_SdJwtVcdm)
			config := sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"]
			config.CredentialDefinition = &c.definition
			sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"] = config
			sess.formats = services.CredentialFormats{
				models.CredentialFormatSdJwtVcdm: {
					Parser: services.NewSdJwtVcdmCredentialFormatParser(
						vcdmsdjwt.NewHolderVerificationProcessor(vcdmsdjwt.CreateDefaultVerificationContext(chain)),
					),
					Store: &sentinelFormatStore{},
				},
			}

			_, err := sess.obtainCredential("credential-config-1", nil, "test-token")
			if c.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, c.wantErr)
		})
	}
}

// The permission screen shows a data:image/ claim as a picture, for both
// SD-JWT formats, under the claim's own path.
func Test_buildOfferedCredentials_DataURIClaimIsAnImage(t *testing.T) {
	const configId = "credential-config-1"
	const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
	photo := "data:image/png;base64," + png

	tests := []struct {
		name      string
		parsed    *services.ParsedCredential
		photoPath []any
	}{
		{
			name: "dc+sd-jwt",
			parsed: &services.ParsedCredential{
				Format:                   models.CredentialFormatSdJwtVc,
				VerifiableCredentialType: "https://issuer.example.com/vct/pid",
				SdJwtVc: &sdjwtvc.VerifiedSdJwtVc{
					ProcessedSdJwtPayload: sdjwt.ProcessedPayload{"given_name": "Alice", "photo": photo},
				},
			},
			photoPath: []any{"photo"},
		},
		{
			name: "vc+sd-jwt",
			parsed: &services.ParsedCredential{
				Format:                   models.CredentialFormatSdJwtVcdm,
				VerifiableCredentialType: "https://www.w3.org/ns/credentials/v2 VerifiableCredential ExampleCredential",
				SdJwtVcdm: &vcdmsdjwt.VerifiedSdJwtVcdm{
					Document: vcdm.Document{
						vcdm.CredentialSubjectKey: map[string]any{"given_name": "Alice", "photo": photo},
					},
				},
			},
			photoPath: []any{vcdm.CredentialSubjectKey, "photo"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var aesKey [32]byte
			copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")
			eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", t.TempDir())
			require.NoError(t, err)

			s := &session{
				storage: eudiStorage,
				locale:  "en",
				credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
					CredentialIssuer: "https://issuer.example.com",
					CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
						configId: {CredentialMetadata: &metadata.CredentialMetadata{}},
					},
				},
			}

			offered := s.buildOfferedCredentials([]*fetchedCredential{{
				credentialConfigurationId: configId,
				parsedCredentials:         []*services.ParsedCredential{tt.parsed},
			}})
			require.Len(t, offered, 1)

			var photoValue *clientmodels.AttributeValue
			for _, a := range offered[0].Attributes {
				if clientmodels.ClaimPathKey(a.ClaimPath) == clientmodels.ClaimPathKey(tt.photoPath) {
					photoValue = a.Value
				}
			}
			require.NotNil(t, photoValue, "the photo keeps its path")
			require.Equal(t, clientmodels.AttributeType_Base64Image, photoValue.Type)
			require.Equal(t, png, *photoValue.Base64Image)
			require.Equal(t, clientmodels.MimeTypePNG, *photoValue.MimeType)
		})
	}
}

// The permission screen shows an Open Badges image from its URL: it is
// downloaded before the screen is built, into the credential logo cache. The
// same object in a credential that is no Open Badge stays text, and nothing is
// downloaded for it.
func Test_fetchDocumentImages_OpenBadgesImageOnThePermissionScreen(t *testing.T) {
	const configId = "credential-config-1"
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
	require.NoError(t, err)
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write(png)
	}))
	t.Cleanup(server.Close)
	imageURL := server.URL + "/badge.png"
	imageID := []any{vcdm.CredentialSubjectKey, "achievement", "image", "id"}

	for _, tc := range []struct {
		name          string
		expandedTypes []string
		wantImage     bool
	}{
		{"an Open Badges credential", []string{"https://www.w3.org/2018/credentials#VerifiableCredential", vcdm.OpenBadgeCredentialType}, true},
		// An object like any other: its id is text.
		{"another credential", []string{"https://www.w3.org/2018/credentials#VerifiableCredential", "https://example.com/vocab#Badge"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests = 0
			var aesKey [32]byte
			copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")
			eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", t.TempDir())
			require.NoError(t, err)

			s := &session{
				storage:    eudiStorage,
				locale:     "en",
				httpClient: server.Client(),
				credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
					CredentialIssuer: "https://issuer.example.com",
					CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
						configId: {CredentialMetadata: &metadata.CredentialMetadata{}},
					},
				},
			}
			fetched := []*fetchedCredential{{
				credentialConfigurationId: configId,
				parsedCredentials: []*services.ParsedCredential{{
					Format:                   models.CredentialFormatSdJwtVcdm,
					VerifiableCredentialType: "https://www.w3.org/ns/credentials/v2 VerifiableCredential OpenBadgeCredential",
					ExpandedTypes:            tc.expandedTypes,
					SdJwtVcdm: &vcdmsdjwt.VerifiedSdJwtVcdm{
						Document: vcdm.Document{vcdm.CredentialSubjectKey: map[string]any{
							"achievement": map[string]any{"image": map[string]any{"id": imageURL, "type": "Image"}},
						}},
					},
				}},
			}}

			s.fetchDocumentImages(fetched)
			offered := s.buildOfferedCredentials(fetched)
			require.Len(t, offered, 1)

			var image *clientmodels.AttributeValue
			for _, a := range offered[0].Attributes {
				if clientmodels.ClaimPathKey(a.ClaimPath) == clientmodels.ClaimPathKey(imageID) {
					image = a.Value
				}
			}
			require.NotNil(t, image, "no attribute at %v", imageID)
			if tc.wantImage {
				require.Equal(t, clientmodels.AttributeType_Base64Image, image.Type)
				require.Equal(t, clientmodels.MimeTypePNG, *image.MimeType)
				require.Equal(t, 1, requests)
			} else {
				require.Equal(t, clientmodels.AttributeType_String, image.Type)
				require.Equal(t, imageURL, *image.String)
				require.Zero(t, requests)
			}
		})
	}
}

// The permission screen shows a VCDM credential's own name, image, issuer name
// and issuer logo over the issuer metadata's: its images are downloaded before
// the screen is built, and the metadata's logos show while they are not.
// Where the document says nothing, the metadata's display shows.
func Test_buildOfferedCredentials_VcdmDocumentDisplayFirst(t *testing.T) {
	const configId = "credential-config-1"
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
	require.NoError(t, err)
	requests := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests[r.URL.Path]++
		_, _ = w.Write(png)
	}))
	t.Cleanup(server.Close)

	newSession := func(t *testing.T) *session {
		var aesKey [32]byte
		copy(aesKey[:], "asdfasdfasdfasdfasdfasdfasdfasdf")
		eudiStorage, err := sqlcipherstorage.New(aesKey, ":memory:", t.TempDir())
		require.NoError(t, err)
		en := "en"
		s := &session{
			storage:    eudiStorage,
			locale:     "en",
			httpClient: server.Client(),
			credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{
				CredentialIssuer: "https://issuer.example.com",
				Display: metadata.CredentialIssuerDisplays{{
					Name: "Metadata Issuer", Locale: &en,
					Logo: &metadata.RemoteImage{Uri: "https://metadata.example/issuer.png"},
				}},
				CredentialConfigurationsSupported: map[string]metadata.CredentialConfiguration{
					configId: {CredentialMetadata: &metadata.CredentialMetadata{Display: metadata.CredentialDisplays{{
						Name: "Metadata Card", Locale: &en,
						Logo: &metadata.RemoteImage{Uri: "https://metadata.example/card.png"},
					}}}},
				},
			},
		}
		// The metadata's logos, as the client downloads them before the session.
		fs := eudiStorage.FileSystem()
		require.NoError(t, fs.Credentials().ImageManager().Save("https://metadata.example/card.png", []byte("metadata card"), clientmodels.MimeTypePNG))
		require.NoError(t, fs.Issuers().ImageManager().Save("https://metadata.example/issuer.png", []byte("metadata issuer"), clientmodels.MimeTypePNG))
		return s
	}
	fetchedDocument := func(document vcdm.Document) []*fetchedCredential {
		return []*fetchedCredential{{
			credentialConfigurationId: configId,
			parsedCredentials: []*services.ParsedCredential{{
				Format:                   models.CredentialFormatSdJwtVcdm,
				VerifiableCredentialType: "https://www.w3.org/ns/credentials/v2 VerifiableCredential ExampleCredential",
				SdJwtVcdm:                &vcdmsdjwt.VerifiedSdJwtVcdm{Document: document},
			}},
		}}
	}
	requireLogo := func(t *testing.T, image *clientmodels.Image, content []byte) {
		t.Helper()
		require.NotNil(t, image)
		require.Equal(t, base64.StdEncoding.EncodeToString(content), image.Base64)
	}

	t.Run("the document's display", func(t *testing.T) {
		s := newSession(t)
		fetched := fetchedDocument(vcdm.Document{
			vcdm.NameKey:              "Alumni card",
			vcdm.ImageKey:             server.URL + "/card.png",
			vcdm.IssuerKey:            map[string]any{"id": "https://issuer.example", "name": "Example University", "image": map[string]any{"id": server.URL + "/issuer.png", "type": "Image"}},
			vcdm.CredentialSubjectKey: map[string]any{"given_name": "Alice"},
		})

		offered := s.buildOfferedCredentials(fetched)
		require.Len(t, offered, 1)
		require.Equal(t, "Alumni card", offered[0].Name)
		require.Equal(t, "Example University", offered[0].Issuer.Name)
		requireLogo(t, offered[0].Image, []byte("metadata card"))
		requireLogo(t, offered[0].Issuer.Image, []byte("metadata issuer"))

		s.fetchDocumentImages(fetched)
		require.Equal(t, map[string]int{"/card.png": 1, "/issuer.png": 1}, requests)
		offered = s.buildOfferedCredentials(fetched)
		requireLogo(t, offered[0].Image, png)
		requireLogo(t, offered[0].Issuer.Image, png)
	})

	t.Run("the metadata's display where the document has none", func(t *testing.T) {
		s := newSession(t)
		fetched := fetchedDocument(vcdm.Document{
			vcdm.IssuerKey:            "https://issuer.example",
			vcdm.CredentialSubjectKey: map[string]any{"given_name": "Alice"},
		})

		s.fetchDocumentImages(fetched)
		offered := s.buildOfferedCredentials(fetched)
		require.Len(t, offered, 1)
		require.Equal(t, "Metadata Card", offered[0].Name)
		require.Equal(t, "Metadata Issuer", offered[0].Issuer.Name)
		requireLogo(t, offered[0].Image, []byte("metadata card"))
		requireLogo(t, offered[0].Issuer.Image, []byte("metadata issuer"))
	})
}

// recordingKeyBinder mints placeholder holder keys and records which it is
// asked to remove.
type recordingKeyBinder struct {
	minted  []datatypes.UUID
	removed []datatypes.UUID
}

func (b *recordingKeyBinder) CreateKeyPairsWithProofs(num uint, _ proofs.ProofBuilder) ([]models.PublicHolderBindingKey, []string, error) {
	keys := make([]models.PublicHolderBindingKey, num)
	proofsOut := make([]string, num)
	for i := range keys {
		keys[i] = models.PublicHolderBindingKey{ID: datatypes.NewUUIDv4()}
		b.minted = append(b.minted, keys[i].ID)
		proofsOut[i] = "proof"
	}
	return keys, proofsOut, nil
}

func (b *recordingKeyBinder) RemoveKeys(ids []datatypes.UUID) error {
	b.removed = append(b.removed, ids...)
	return nil
}

// The holder keys minted for a credential the wallet then refuses bind
// nothing, so they are removed. A credential refused by its batch check, such
// as one whose types cannot be expanded, used to leave them behind.
func Test_openid4vciSession_obtainCredential_refusedCredentialRemovesItsKeys(t *testing.T) {
	sess, ts := setupTestEnvironment(t, NonceNotRequired, vcdmCredentialEndpoint("not-a-credential"))
	defer ts.Close()
	setVcdmConfiguration(sess, metadata.CredentialFormatIdentifier_SdJwtVcdm)
	config := sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"]
	config.CryptographicBindingMethodsSupported = []proofs.CryptographicBindingMethod{proofs.CryptographicBindingMethod_JWK}
	config.ProofTypesSupported = map[metadata.ProofTypeIdentifier]metadata.ProofType{
		metadata.ProofTypeIdentifier_JWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
	}
	sess.credentialIssuerMetadata.CredentialConfigurationsSupported["credential-config-1"] = config
	keys := &recordingKeyBinder{}
	sess.formats = services.CredentialFormats{
		models.CredentialFormatSdJwtVcdm: {
			Parser: services.NewSdJwtVcdmCredentialFormatParser(
				vcdmsdjwt.NewHolderVerificationProcessor(vcdmsdjwt.CreateDefaultVerificationContext(testdata.SdJwtVc_IssuerCert_openid4vc_staging_yivi_app_Bytes)),
			),
			Keys:  keys,
			Store: &sentinelFormatStore{},
		},
	}

	_, err := sess.obtainCredential("credential-config-1", nil, "test-token")
	require.ErrorContains(t, err, "failed to verify credential")
	require.Len(t, keys.minted, 1, "a key was minted for the credential request")
	require.Equal(t, keys.minted, keys.removed)
}

// hashingFormatStore stores nothing and hashes a batch to its configuration.
type hashingFormatStore struct {
	services.CredentialFormatStore
}

func (hashingFormatStore) Store(
	[]*services.ParsedCredential, string, metadata.CredentialIssuerMetadata, bool, []models.PublicHolderBindingKey,
) error {
	return nil
}

func (hashingFormatStore) ContentHash(parsed []*services.ParsedCredential) (string, error) {
	return "hash-of-" + parsed[0].VerifiableCredentialType, nil
}

// The issuance log names a card by the hash it is stored under, so storing
// remembers that hash for each fetched batch.
func Test_openid4vciSession_storeCredentials_remembersTheStoredHash(t *testing.T) {
	s := &session{credentialIssuerMetadata: &metadata.CredentialIssuerMetadata{}}
	fetched := []*fetchedCredential{
		{
			credentialConfigurationId: "a",
			parsedCredentials:         []*services.ParsedCredential{{VerifiableCredentialType: "A"}},
			support:                   services.CredentialFormatSupport{Store: hashingFormatStore{}},
		},
		{
			credentialConfigurationId: "b",
			parsedCredentials:         []*services.ParsedCredential{{VerifiableCredentialType: "B"}},
			support:                   services.CredentialFormatSupport{Store: hashingFormatStore{}},
		},
	}
	require.NoError(t, s.storeCredentials(fetched))
	require.Equal(t, "hash-of-A", fetched[0].hash)
	require.Equal(t, "hash-of-B", fetched[1].hash)
}
