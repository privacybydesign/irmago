package isomdoc

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/privacybydesign/irmago/eudi/openid4vp"
	"github.com/privacybydesign/irmago/eudi/openid4vp/dcql"
	"github.com/privacybydesign/irmago/eudi/services"
	"github.com/privacybydesign/irmago/eudi/storage"
)

// The org-iso-mdoc session: ISO/IEC 18013-5's own DeviceRequest over the
// Digital Credentials API, answered with an HPKE-sealed DeviceResponse. The other
// DC API protocols carry OpenID4VP and go to eudi/openid4vp. To the app it looks
// like an OpenID4VP DC API session, except that SessionState.ZeroKnowledge can be set.

// Handler is the callback interface for the org-iso-mdoc session lifecycle, the
// counterpart of openid4vp.Handler.
type Handler interface {
	Failure(err *clientmodels.SessionError)
	// Dismissed reports a session that ended without disclosing anything: the
	// user refused, the app dismissed it, or nothing asked for could be served.
	Dismissed()
	// DeliverDcApiResponse hands the sealed response back to the platform. Called
	// before Success or Dismissed, since a refusal is a response too.
	DeliverDcApiResponse(response string)
	// Success reports a disclosure. disclosureDuration runs from consent to the
	// sealed response, and is zero when unmeasured.
	Success(logs []clientmodels.LogCredential, zeroKnowledge bool, disclosureDuration time.Duration)
	RequestPermission(
		plan *clientmodels.DisclosurePlan,
		requestor *clientmodels.TrustedParty,
		callback PermissionHandler,
	)
}

// PermissionHandler is the callback the UI invokes with the user's answer. The
// choices go back unconverted: the discloser maps them to DCQL queries itself.
type PermissionHandler func(granted bool, choices []clientmodels.DisclosureDisconSelection)

// SessionDismisser allows dismissing the session it was obtained for.
type SessionDismisser interface {
	Dismiss()
}

// Client drives org-iso-mdoc sessions. Built once per wallet.
type Client struct {
	queries    *dcql.DcqlHandler
	instances  *services.MdocInstanceSelector
	deviceKeys DeviceKeyBinder
	verifier   *mdoc.Verifier
	zkSystems  *mdoc.ZkSystemRepository
	authorizer ReaderAuthorizer
	storage    storage.Storage
	locale     *clientmodels.CurrentLocale
}

// NewClient takes the same DCQL handler, instance selector and device key binder
// the OpenID4VP path uses, so a property that holds on one transport holds on
// the other. verifier must use the VERIFIER trust model, not the issuer one: an
// unauthenticated reader is not served. zkSystems is nil when no prover is
// registered, which routes an AV request to the plain presentation.
func NewClient(
	queries *dcql.DcqlHandler,
	instances *services.MdocInstanceSelector,
	deviceKeys DeviceKeyBinder,
	verifier *mdoc.Verifier,
	zkSystems *mdoc.ZkSystemRepository,
	authorizer ReaderAuthorizer,
	storage storage.Storage,
	locale *clientmodels.CurrentLocale,
) *Client {
	return &Client{
		queries:    queries,
		instances:  instances,
		deviceKeys: deviceKeys,
		verifier:   verifier,
		zkSystems:  zkSystems,
		authorizer: authorizer,
		storage:    storage,
		locale:     locale,
	}
}

// NewDcApiSession starts an org-iso-mdoc exchange on its own goroutine. origin is
// the caller the platform authenticated.
func (c *Client) NewDcApiSession(data []byte, origin string, handler Handler) SessionDismisser {
	iso := newIsomdocSession(handler)
	iso.discloser = NewWalletDiscloser(c.queries, c.instances, c.deviceKeys, iso).
		WithReaderAuthorizer(c.authorizer)
	go iso.run(c, data, origin)
	return iso
}

// isomdocSession drives one org-iso-mdoc exchange. Its only state is the
// park-for-consent handshake: Responder.Respond blocks on the user's answer.
type isomdocSession struct {
	handler   Handler
	discloser *WalletDiscloser

	answers chan *isoMdocConsentAnswer

	// awaiting is true only while RequestConsent is parked; claiming it by CAS
	// makes an answer exclusive.
	awaiting atomic.Bool

	// dismissed is latched by Dismiss, which can arrive before the permission
	// window opens; RequestConsent then refuses instead of showing a screen.
	dismissed atomic.Bool

	// consentAt is when the user answered. Timing from the request instead would
	// measure how long the user read the screen.
	consentAt time.Time
}

func newIsomdocSession(handler Handler) *isomdocSession {
	return &isomdocSession{handler: handler, answers: make(chan *isoMdocConsentAnswer, 1)}
}

// consentVerdict is a named type so `iso.answer(consentDenied, nil)` says what a
// bare false would not.
type consentVerdict int

const (
	// consentDenied is the zero value deliberately: a verdict nobody set is a
	// refusal, which is the safe reading for a disclosure.
	consentDenied consentVerdict = iota
	consentGranted
)

func consentVerdictFrom(granted bool) consentVerdict {
	if granted {
		return consentGranted
	}
	return consentDenied
}

type isoMdocConsentAnswer struct {
	verdict consentVerdict
	choices []clientmodels.DisclosureDisconSelection
}

func (iso *isomdocSession) run(c *Client, data []byte, origin string) {
	// Covers the paths that never reach Respond; after Commit it is a no-op.
	defer iso.discloser.Release()

	request, err := RequestFromDcApi(data, origin)
	if err != nil {
		iso.fail("org-iso-mdoc: %v", err)
		return
	}

	responder := &Responder{
		Verifier:  c.verifier,
		Discloser: iso.discloser,
		ZkSystems: c.zkSystems,
	}

	sealed, err := responder.Respond(request)
	if err != nil {
		iso.fail("org-iso-mdoc: %v", err)
		return
	}

	response, err := dcApiResponseData(sealed)
	if err != nil {
		iso.fail("org-iso-mdoc: %v", err)
		return
	}

	iso.handler.DeliverDcApiResponse(response)

	var disclosureDuration time.Duration
	if !iso.consentAt.IsZero() {
		disclosureDuration = time.Since(iso.consentAt)
		eudi.Logger.Infof("org-iso-mdoc: disclosure completed %v after consent", disclosureDuration.Round(time.Millisecond))
	}

	// A refusal is a well-formed response too (status 0 with documentErrors,
	// 8.3.2.1.2.2), so only what actually left the wallet tells it apart from a
	// disclosure. Nothing disclosed is Dismissed and writes no disclosure log,
	// as on OpenID4VP.
	if outcomeOf(len(iso.discloser.Disclosed())) != clientmodels.Status_Success {
		iso.handler.Dismissed()
		return
	}
	// From the responder, not the request: a reader offering circuits still gets
	// the plain fallback when none matches.
	iso.handler.Success(iso.logCredentials(c), responder.ZeroKnowledge, disclosureDuration)
}

// logCredentials builds the activity log entries. For a zero-knowledge
// presentation this log is the only record the user has of it.
func (iso *isomdocSession) logCredentials(c *Client) []clientmodels.LogCredential {
	locale := c.locale.Get()
	logs := make([]clientmodels.LogCredential, 0, len(iso.discloser.Disclosed()))
	for _, disclosed := range iso.discloser.Disclosed() {
		logs = append(logs, services.BuildMdocLogCredential(
			c.storage, disclosed.Batch, disclosed.ClaimPaths, disclosed.Claims, locale))
	}
	return logs
}

// dcApiResponseData builds the `data` member the app hands back to the platform:
// a JSON object like OpenID4VP's, so the app needs no branch on protocol. Shape
// per ISO/IEC TS 18013-7 Annex C.3:
//
//	{ "response" : Base64EncryptedResponse }
//	EncryptedResponse = ["dcapi", EncryptedResponseData]
//	EncryptedResponseData = {"enc": bstr, "cipherText": bstr}
//
// base64url without padding.
func dcApiResponseData(sealed DCAPIEncryptedResponse) (string, error) {
	// MarshalCBOR is DCAPIEncryptedResponse's own and writes the envelope; this is
	// not a struct encode.
	encoded, err := cbor.Marshal(sealed)
	if err != nil {
		return "", fmt.Errorf("encode sealed response: %w", err)
	}

	data, err := json.Marshal(map[string]any{
		"response": base64.RawURLEncoding.EncodeToString(encoded),
	})
	if err != nil {
		return "", fmt.Errorf("encode response data member: %w", err)
	}
	return string(data), nil
}

func (iso *isomdocSession) fail(message string, args ...any) {
	eudi.Logger.Errorf(message, args...)
	iso.handler.Failure(&clientmodels.SessionError{
		WrappedError: fmt.Sprintf(message, args...),
	})
}

// RequestConsent shows the reader's request and parks until the user answers.
// No choices means a refusal, which becomes a response with documentErrors, not
// a failed session.
func (iso *isomdocSession) RequestConsent(request ConsentRequest) ([]clientmodels.DisclosureDisconSelection, error) {
	// A refusal rather than an error, so a user who backed out sees no failure.
	if iso.dismissed.Load() {
		return nil, nil
	}

	iso.awaiting.Store(true)

	// Checked again after the store: a Dismiss between the two would otherwise
	// find awaiting false, drop its answer, and leave the receive below blocked
	// forever.
	if iso.dismissed.Load() {
		iso.awaiting.Store(false)
		return nil, nil
	}

	requestor := iso.requestor(request)
	iso.handler.RequestPermission(request.Plan, &requestor, func(granted bool, choices []clientmodels.DisclosureDisconSelection) {
		iso.answer(consentVerdictFrom(granted), choices)
	})

	answer := <-iso.answers
	iso.awaiting.Store(false)

	iso.consentAt = time.Now()

	if answer == nil || answer.verdict != consentGranted {
		return nil, nil
	}
	return answer.choices, nil
}

// requestor shows the origin the platform authenticated, the only thing an
// org-iso-mdoc request identifies, the same way the OpenID4VP DC API path shows
// an unsigned request. Verified stays false even after readerAuth: that proves a
// certificate chained to an anchor, not that it belongs to this origin.
func (iso *isomdocSession) requestor(request ConsentRequest) clientmodels.TrustedParty {
	origin := request.Origin
	party := *openid4vp.UnsignedDcApiRequestor(origin)
	party.Origin = &origin
	return party
}

// answer delivers the user's verdict exactly once. It returns false when nobody
// is parked, so a duplicate or late answer is dropped instead of blocking.
func (iso *isomdocSession) answer(verdict consentVerdict, choices []clientmodels.DisclosureDisconSelection) bool {
	if !iso.awaiting.CompareAndSwap(true, false) {
		return false
	}
	iso.answers <- &isoMdocConsentAnswer{verdict: verdict, choices: choices}
	return true
}

// Dismiss is a denial, so it travels the same channel the user's own "no" does.
func (iso *isomdocSession) Dismiss() {
	iso.dismissed.Store(true)
	iso.answer(consentDenied, nil)
}

// outcomeOf is Dismissed when nothing left the wallet: Respond succeeds for a
// refusal too, so "no error" does not mean "the user shared something".
func outcomeOf(disclosed int) clientmodels.SessionStatus {
	if disclosed == 0 {
		return clientmodels.Status_Dismissed
	}
	return clientmodels.Status_Success
}
