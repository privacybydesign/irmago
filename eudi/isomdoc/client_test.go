package isomdoc

import (
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/stretchr/testify/require"
)

// The response shape and the park-for-consent handshake; the exchange itself is
// tested in session_test.go.

// Generous: a loaded CI machine scheduling a goroutine late is not a defect.
const (
	testTimeout = 2 * time.Second
	testPoll    = time.Millisecond
)

// handlerSpy records permission requests; the other methods are only reached
// from run, which these tests do not drive.
type handlerSpy struct {
	mu         sync.Mutex
	requestors []clientmodels.TrustedParty
	callback   PermissionHandler
}

func (h *handlerSpy) Failure(*clientmodels.SessionError)                        {}
func (h *handlerSpy) Dismissed()                                                {}
func (h *handlerSpy) DeliverDcApiResponse(string)                               {}
func (h *handlerSpy) Success([]clientmodels.LogCredential, bool, time.Duration) {}
func (h *handlerSpy) RequestPermission(_ *clientmodels.DisclosurePlan, requestor *clientmodels.TrustedParty, callback PermissionHandler) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.requestors = append(h.requestors, *requestor)
	h.callback = callback
}

func (h *handlerSpy) requests() []clientmodels.TrustedParty {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]clientmodels.TrustedParty(nil), h.requestors...)
}

func newIsoMdocTestSession() (*isomdocSession, *handlerSpy) {
	spy := &handlerSpy{}
	return newIsomdocSession(spy), spy
}

func consentRequest() ConsentRequest {
	return ConsentRequest{
		Origin: "https://verifier.example.com",
		Plan:   &clientmodels.DisclosurePlan{},
	}
}

// A JSON object like OpenID4VP's, so the app needs no branch on protocol.
func TestDcApiResponseDataIsAJsonObject(t *testing.T) {
	sealed := DCAPIEncryptedResponse{
		Enc:        []byte{0x04, 0x01, 0x02},
		CipherText: []byte{0xaa, 0xbb},
	}

	data, err := dcApiResponseData(sealed)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(data), &decoded))

	encoded, ok := decoded["response"].(string)
	require.True(t, ok, "the data member carries the sealed response under \"response\"")

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	require.NoError(t, err, "the value is base64url")

	// The ["dcapi", {...}] envelope, not a bare struct encode.
	var roundTripped DCAPIEncryptedResponse
	require.NoError(t, cbor.Unmarshal(raw, &roundTripped))
	require.Equal(t, sealed.Enc, roundTripped.Enc)
	require.Equal(t, sealed.CipherText, roundTripped.CipherText)
}

func TestRequestConsentParksAndReturnsTheAnswer(t *testing.T) {
	iso, spy := newIsoMdocTestSession()

	granted := []clientmodels.DisclosureDisconSelection{{
		Credentials: []clientmodels.SelectedCredential{{CredentialHash: "hash"}},
	}}

	done := make(chan []clientmodels.DisclosureDisconSelection, 1)
	go func() {
		choices, err := iso.RequestConsent(consentRequest())
		require.NoError(t, err)
		done <- choices
	}()

	// Answer only once parked, to test the handshake and not the buffered channel.
	require.Eventually(t, func() bool { return len(spy.requests()) == 1 }, testTimeout, testPoll)
	require.True(t, iso.awaiting.Load())
	spy.callback(true, granted)
	require.Equal(t, granted, <-done)

	requestor := spy.requests()[0]
	require.Equal(t, "https://verifier.example.com", requestor.Name,
		"the origin is the one fact there is to show, and an unverified name beats no name")
	require.NotNil(t, requestor.Origin)
	require.Equal(t, "https://verifier.example.com", *requestor.Origin,
		"the origin is still shown — it is the one fact the platform authenticated")
	require.False(t, requestor.Verified,
		"reader auth proves a certificate chained to an anchor, not that it belongs to this origin")
}

func TestRequestConsentRefusalIsNotAnError(t *testing.T) {
	iso, _ := newIsoMdocTestSession()

	done := make(chan []clientmodels.DisclosureDisconSelection, 1)
	go func() {
		choices, err := iso.RequestConsent(consentRequest())
		require.NoError(t, err)
		done <- choices
	}()

	require.Eventually(t, iso.awaiting.Load, testTimeout, testPoll)
	require.True(t, iso.answer(consentDenied, nil))
	require.Empty(t, <-done)
}

func TestAnswerIsExclusive(t *testing.T) {
	iso, _ := newIsoMdocTestSession()

	require.False(t, iso.answer(consentGranted, nil), "nobody is parked yet")

	done := make(chan struct{})
	go func() {
		_, _ = iso.RequestConsent(consentRequest())
		close(done)
	}()

	require.Eventually(t, iso.awaiting.Load, testTimeout, testPoll)
	require.True(t, iso.answer(consentGranted, nil))
	<-done
	require.False(t, iso.answer(consentGranted, nil), "the window closed with the first answer")
}

// A dismissal can arrive while the request is still being parsed.
func TestDismissBeforeTheWindowOpensRefuses(t *testing.T) {
	iso, spy := newIsoMdocTestSession()

	iso.Dismiss()

	choices, err := iso.RequestConsent(consentRequest())
	require.NoError(t, err, "backing out is a refusal, not a failure")
	require.Empty(t, choices)
	require.Empty(t, spy.requests(), "no permission screen is requested for a dismissed session")
}

func TestDismissWhileParkedIsADenial(t *testing.T) {
	iso, _ := newIsoMdocTestSession()

	done := make(chan []clientmodels.DisclosureDisconSelection, 1)
	go func() {
		choices, _ := iso.RequestConsent(consentRequest())
		done <- choices
	}()

	require.Eventually(t, iso.awaiting.Load, testTimeout, testPoll)
	iso.Dismiss()
	require.Empty(t, <-done)
}

// Respond returns no error for a refusal either, so this predicate is all that
// keeps a success screen (and a disclosure log) from a user who declined.
func TestRefusalIsNotReportedAsSuccess(t *testing.T) {
	require.Equal(t, clientmodels.Status_Dismissed, outcomeOf(0),
		"nothing left the wallet: the user refused, or nothing asked for could be served")
	require.Equal(t, clientmodels.Status_Success, outcomeOf(1))
	require.Equal(t, clientmodels.Status_Success, outcomeOf(2),
		"a request answered from two credentials is still one successful disclosure")

	require.NotEqual(t, clientmodels.Status_Success, outcomeOf(0),
		"run logs the disclosure only when this says Success")
}

// The disclosure duration the app shows is measured from this stamp.
func TestConsentStampsWhenTheUserAnswered(t *testing.T) {
	iso, _ := newIsoMdocTestSession()
	require.True(t, iso.consentAt.IsZero(), "nothing has been answered yet")

	done := make(chan struct{})
	go func() {
		_, _ = iso.RequestConsent(consentRequest())
		close(done)
	}()

	require.Eventually(t, iso.awaiting.Load, testTimeout, testPoll)
	require.True(t, iso.answer(consentGranted, nil))
	<-done

	require.False(t, iso.consentAt.IsZero(),
		"the stamp the reported disclosure duration is measured from")
	require.WithinDuration(t, time.Now(), iso.consentAt, testTimeout)
}
