package issuer

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/eudi"
	wallet "github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/stretchr/testify/require"
	prefixed "github.com/x-cray/logrus-prefixed-formatter"
)

const ageOrder = `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true, "age_over_21": false}}`

func testServerConfig() Config {
	cfg := validConfig()
	cfg.DocumentSigner = testSignerConfig()
	return cfg
}

func newTestServer(t *testing.T, store Storage) *Server {
	t.Helper()
	s, err := New(testServerConfig(), store)
	require.NoError(t, err)
	return s
}

func postOrder(t *testing.T, s *Server, authorization, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, orderPath, strings.NewReader(body))
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

// parseOffer reads an offer URI the way irmago's wallet does.
func parseOffer(t *testing.T, uri, scheme string) *wallet.CredentialOffer {
	t.Helper()
	u, err := url.Parse(uri)
	require.NoError(t, err)
	require.Equal(t, scheme, u.Scheme)
	offer, err := (&wallet.Client{}).ParseAndValidateCredentialOffer(u.Query().Get("credential_offer"))
	require.NoError(t, err)
	return offer
}

func orderOffer(t *testing.T, s *Server) Offer {
	t.Helper()
	rec := postOrder(t, s, "Bearer "+testOrderToken, ageOrder)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var offer Offer
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &offer))
	return offer
}

func TestOrderGivesOffer(t *testing.T) {
	store := NewMemoryStorage(time.Minute)
	offer := orderOffer(t, newTestServer(t, store))

	require.True(t, strings.HasPrefix(offer.AvUri, "av-vci://?credential_offer="), offer.AvUri)
	parsed := parseOffer(t, offer.AvUri, "av-vci")
	require.Equal(t, "https://issuer.example", parsed.CredentialIssuer)
	require.Equal(t, []string{"proof_of_age"}, parsed.CredentialConfigurationIds)
	require.NotNil(t, parsed.Grants.PreAuthorizedCodeGrant)
	require.Nil(t, parsed.Grants.PreAuthorizedCodeGrant.TxCode)

	raw, err := store.RetrieveToken(preAuthorizedCodeKey(parsed.Grants.PreAuthorizedCodeGrant.PreAuthorizedCode))
	require.NoError(t, err)
	var session Session
	require.NoError(t, json.Unmarshal([]byte(raw), &session))
	require.Equal(t, Session{
		CredentialConfigurationId: "proof_of_age",
		Claims:                    map[string]map[string]any{avNamespace: {"age_over_18": true, "age_over_21": false}},
	}, session)
}

func TestOfferAvUriCarriesTheSameOffer(t *testing.T) {
	offer := orderOffer(t, newTestServer(t, NewMemoryStorage(time.Minute)))
	require.Equal(t, parseOffer(t, offer.OpenIdUri, "openid-credential-offer"), parseOffer(t, offer.AvUri, "av-vci"))
}

func TestOffersUseDifferentCodes(t *testing.T) {
	s := newTestServer(t, NewMemoryStorage(time.Minute))
	a, b := orderOffer(t, s), orderOffer(t, s)
	require.NotEqual(t,
		parseOffer(t, a.AvUri, "av-vci").Grants.PreAuthorizedCodeGrant.PreAuthorizedCode,
		parseOffer(t, b.AvUri, "av-vci").Grants.PreAuthorizedCodeGrant.PreAuthorizedCode)
}

func TestOrderRefused(t *testing.T) {
	s := newTestServer(t, NewMemoryStorage(time.Minute))
	for name, authorization := range map[string]string{
		"no Authorization header":  "",
		"wrong token":              "Bearer something-else",
		"last character changed":   "Bearer " + testOrderToken[:len(testOrderToken)-1] + "?",
		"Basic instead of Bearer":  "Basic " + testOrderToken,
		"token without the scheme": testOrderToken,
	} {
		t.Run(name, func(t *testing.T) {
			rec := postOrder(t, s, authorization, ageOrder)
			require.Equal(t, http.StatusUnauthorized, rec.Code)
			require.JSONEq(t, `{"error": "invalid_token"}`, rec.Body.String())
		})
	}
}

func TestOrderRejected(t *testing.T) {
	s := newTestServer(t, NewMemoryStorage(time.Minute))
	for name, body := range map[string]string{
		"not JSON":              `age_over_18=true`,
		"unknown field":         `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true}, "date_of_birth": "1990-01-01"}`,
		"over 64 KiB":           `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true, "age_over_21": "` + strings.Repeat("a", 64<<10) + `"}}`,
		"unknown configuration": `{"credential_configuration_id": "pid", "claims": {"age_over_18": true}}`,
		"unknown claim":         `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true, "family_name": "Doe"}}`,
		"missing mandatory":     `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_21": true}}`,
		"string value":          `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": "true"}}`,
		"number value":          `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": 18}}`,
		"null value":            `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": null}}`,
		"object value":          `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": {"v": true}}}`,
		"empty claims":          `{"credential_configuration_id": "proof_of_age", "claims": {}}`,
		"two JSON values":       ageOrder + ageOrder,
	} {
		t.Run(name, func(t *testing.T) {
			rec := postOrder(t, s, "Bearer "+testOrderToken, body)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.JSONEq(t, `{"error": "invalid_order"}`, rec.Body.String())
		})
	}
}

type failingStorage struct{}

func (failingStorage) StoreToken(string, string) error      { return errors.New("down") }
func (failingStorage) RetrieveToken(string) (string, error) { return "", errors.New("down") }
func (failingStorage) RemoveToken(string) error             { return errors.New("down") }

func TestOrderStorageFailure(t *testing.T) {
	rec := postOrder(t, newTestServer(t, failingStorage{}), "Bearer "+testOrderToken, ageOrder)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cfg := testServerConfig()
	cfg.OrderToken = ""
	_, err := New(cfg, NewMemoryStorage(time.Minute))
	require.Error(t, err)

	cfg = testServerConfig()
	cfg.DocumentSigner.CertPath = "does-not-exist.pem"
	_, err = New(cfg, NewMemoryStorage(time.Minute))
	require.Error(t, err)
}

// Otherwise it would start and then fail every issuance.
func TestNewRefusesADSCertThatExpiresWithinTheValidity(t *testing.T) {
	cfg := testServerConfig()
	cfg.DocumentSigner.CertPath = filepath.Join(pkiDir, "ds-short.pem")
	_, err := New(cfg, NewMemoryStorage(time.Minute))
	require.Error(t, err)
}

// A claim name is the requestor's text; a newline in it must not forge a log line.
func TestRejectedOrderLogsOneLine(t *testing.T) {
	var logged bytes.Buffer
	previous, previousFormatter := eudi.Logger.Out, eudi.Logger.Formatter
	eudi.Logger.SetOutput(&logged)
	// The formatter yivi/cli/root.go uses.
	eudi.Logger.SetFormatter(&prefixed.TextFormatter{FullTimestamp: true})
	t.Cleanup(func() {
		eudi.Logger.SetOutput(previous)
		eudi.Logger.SetFormatter(previousFormatter)
	})

	body := `{"credential_configuration_id": "proof_of_age", "claims": {"age_over_18": true, "x\nlevel=error msg=forged": true}}`
	rec := postOrder(t, newTestServer(t, NewMemoryStorage(time.Minute)), "Bearer "+testOrderToken, body)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, 1, strings.Count(logged.String(), "\n"), logged.String())
}
