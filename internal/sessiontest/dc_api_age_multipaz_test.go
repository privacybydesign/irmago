package sessiontest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/client"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/isomdoc"
	"github.com/privacybydesign/irmago/eudi/openid4vp"
	"github.com/stretchr/testify/require"
)

// The age check over the DC API (org-iso-mdoc), end to end: the EUDI Python
// issuer issues the age mdoc into a real test wallet, and Multipaz's verifier
// server, which shares no code with irmago, asks for it and checks the answer.
//
// Multipaz must run with the test reader identity (testdata/eudi/verifier),
// or the wallet refuses it as a reader. The tests skip when it is not running.

const (
	defaultMultipazURL = "http://localhost:8006"

	// One origin for dcBegin and the wallet: both build the session transcript from it.
	multipazOrigin = "https://multipaz-verifier.localhost"

	multipazPlainAgeRequest = "age_over_18"
	multipazZkAgeRequest    = "age_over_18_zkp"
)

func testSessionHandlerForDcApiAge(t *testing.T) {
	t.Run("plain", testDcApiAgePlainToMultipaz)
	t.Run("zk", testDcApiAgeZkToMultipaz)
	t.Run("zk required, wallet without prover, refuses", testDcApiAgeZkRequiredRefusalByMultipazRequest)
	t.Run("zk offered, wallet without prover, falls back to plain", testDcApiAgeZkFallbackToOwnReader)
}

func testDcApiAgePlainToMultipaz(t *testing.T) {
	base := multipazURL(t)
	c, sessionHandler := createPidIssuerTestClient(t)
	defer c.Close()

	issueAvMdocViaPythonIssuer(t, c, 1, sessionHandler)
	before := remainingAvInstances(t, c)

	multipazSession, request := multipazBegin(t, base, multipazPlainAgeRequest)
	session := presentOverDcApi(t, c, 2, sessionHandler, request)
	require.False(t, session.ZeroKnowledge, "a plain request must get a plain answer")

	result := multipazResult(t, base, multipazSession, session.DcApiResponse)
	require.Equal(t, "Verified", result["Device Response"])
	require.Contains(t, strings.ToLower(result["age_over_18"]), "true")
	_, zk := result["ZK proof"]
	require.False(t, zk, "Multipaz took the zero-knowledge path for a plain request")

	requireSingleDisclosureLog(t, c)
	require.Equal(t, before-1, remainingAvInstances(t, c), "a plain presentation spends one instance")
}

func testDcApiAgeZkToMultipaz(t *testing.T) {
	base := multipazURL(t)
	c, sessionHandler := createPidIssuerTestClientWithProver(t, newSidecarZkSystem(t))
	defer c.Close()

	issueAvMdocViaPythonIssuer(t, c, 1, sessionHandler)
	before := remainingAvInstances(t, c)

	multipazSession, request := multipazBegin(t, base, multipazZkAgeRequest)
	session := presentOverDcApi(t, c, 2, sessionHandler, request)
	require.True(t, session.ZeroKnowledge, "a wallet with a prover must answer with a proof")

	result := multipazResult(t, base, multipazSession, session.DcApiResponse)
	require.Contains(t, result["ZK proof"], "Successfully validated")
	_, failed := result["ZK Verification"]
	require.False(t, failed, "Multipaz rejected the proof: %s", result["ZK Verification"])
	require.Contains(t, strings.ToLower(result["age_over_18"]), "true")

	requireSingleDisclosureLog(t, c)
	require.Equal(t, before, remainingAvInstances(t, c), "a zero-knowledge presentation spends no instance")
}

// Multipaz's ZK age request sets zkRequired, so a wallet without a prover may
// not answer in the clear: it must refuse and send nothing.
func testDcApiAgeZkRequiredRefusalByMultipazRequest(t *testing.T) {
	base := multipazURL(t)
	c, sessionHandler := createPidIssuerTestClient(t)
	defer c.Close()

	issueAvMdocViaPythonIssuer(t, c, 1, sessionHandler)
	before := remainingAvInstances(t, c)

	_, request := multipazBegin(t, base, multipazZkAgeRequest)
	session := startDcApiSession(t, c, 2, sessionHandler, request)
	require.NotNil(t, session.Error, "the wallet must refuse instead of answering in the clear")
	require.Contains(t, session.Error.WrappedError, "requires a zero-knowledge proof")
	require.Empty(t, session.DcApiResponse)

	requireNoDisclosureLog(t, c)
	require.Equal(t, before, remainingAvInstances(t, c), "nothing was presented, so nothing is spent")
}

// presentOverDcApi runs the wallet side: it starts the DC API session, agrees to
// the one choice offered and returns the finished session.
func presentOverDcApi(
	t *testing.T,
	c *client.Client,
	sessionId int,
	sessionHandler *MockSessionHandler,
	request *openid4vp.DcApiRequest,
) clientmodels.SessionState {
	t.Helper()
	session := startDcApiSession(t, c, sessionId, sessionHandler, request)
	require.Nil(t, session.Error, "the wallet refused the request: %+v", session.Error)
	requireSessionState(t, session, sessionId, clientmodels.Type_Disclosure, clientmodels.Status_RequestPermission)

	grantDcApiDisclosure(t, c, sessionId, session)
	session = awaitSessionState(t, sessionHandler)
	requireSessionState(t, session, sessionId, clientmodels.Type_Disclosure, clientmodels.Status_Success)
	require.NotEmpty(t, session.DcApiResponse, "the wallet must return a DC API response")
	return session
}

func remainingAvInstances(t *testing.T, c *client.Client) uint {
	t.Helper()
	count := credentialListEntry(t, c, avDocType).BatchInstanceCountsRemaining[clientmodels.Format_MsoMdoc]
	require.NotNil(t, count)
	return *count
}

func multipazURL(t *testing.T) string {
	t.Helper()
	base := os.Getenv("MULTIPAZ_VERIFIER_URL")
	if base == "" {
		base = defaultMultipazURL
	}
	httpClient := http.Client{Timeout: 3 * time.Second}
	response, err := httpClient.Get(base + "/verifier/readerRootCert")
	if err != nil {
		t.Skipf("Multipaz verifier not reachable at %s: %v", base, err)
	}
	_ = response.Body.Close()
	return base
}

// multipazBegin has Multipaz mint a request and returns it as the DC API hands it to a wallet.
func multipazBegin(t *testing.T, base, requestID string) (string, *openid4vp.DcApiRequest) {
	t.Helper()
	var begin struct {
		SessionID         string `json:"sessionId"`
		DcRequestProtocol string `json:"dcRequestProtocol"`
		DcRequestString   string `json:"dcRequestString"`
		Error             string `json:"error"`
	}
	postMultipaz(t, base, "/verifier/dcBegin", map[string]any{
		"format":                 "mdoc",
		"docType":                avDocType,
		"requestId":              requestID,
		"rawDcql":                "",
		"multiDocumentRequestId": "",
		// Multipaz's own name for the exchange; org-iso-mdoc comes back as dcRequestProtocol.
		"protocol":        "w3c_dc_mdoc_api",
		"origin":          multipazOrigin,
		"host":            strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://"),
		"signRequest":     true,
		"encryptResponse": true,
	}, &begin)
	require.Empty(t, begin.Error, "Multipaz refused to mint the request")
	require.Equal(t, isomdoc.DcApiProtocolIsoMdoc, begin.DcRequestProtocol)

	return begin.SessionID, &openid4vp.DcApiRequest{
		Protocol: isomdoc.DcApiProtocolIsoMdoc,
		Origin:   multipazOrigin,
		Data:     json.RawMessage(begin.DcRequestString),
	}
}

// multipazResult hands the wallet's answer to Multipaz and returns its result lines by key.
func multipazResult(t *testing.T, base, sessionID, dcApiResponse string) map[string]string {
	t.Helper()
	var result struct {
		Pages []struct {
			Lines []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"lines"`
		} `json:"pages"`
	}
	postMultipaz(t, base, "/verifier/dcGetData", map[string]any{
		"sessionId":          sessionID,
		"credentialProtocol": isomdoc.DcApiProtocolIsoMdoc,
		"credentialResponse": dcApiResponse,
	}, &result)

	lines := map[string]string{}
	for _, page := range result.Pages {
		for _, line := range page.Lines {
			t.Logf("  %-16s %s", line.Key, line.Value)
			lines[line.Key] = line.Value
		}
	}
	return lines
}

func postMultipaz(t *testing.T, base, path string, body, into any) {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	response, err := http.Post(base+path, "application/json", bytes.NewReader(encoded))
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "Multipaz %s", path)
	require.NoError(t, json.NewDecoder(response.Body).Decode(into))
}
