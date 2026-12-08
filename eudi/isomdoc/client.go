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

// ============================================================
// ROUTING org-iso-mdoc INTO THE SESSION
// ============================================================
//
// The Digital Credentials API delivers two unrelated things under one app-level
// entry point. Three of its protocol identifiers carry OpenID4VP and are handled
// by eudi/openid4vp; the fourth, "org-iso-mdoc", carries ISO/IEC 18013-5's own
// DeviceRequest and answers with a DeviceResponse. That one is routed here.
//
// The split is at this layer rather than inside the OpenID4VP client because the
// two produce different things: an Authorization Response versus an HPKE-sealed
// DeviceResponse, from a request that has no client_id, nonce, DCQL query or
// response_mode to parse. See the DcApiProtocolIsoMdoc comment in
// eudi/openid4vp/dc_api.go.
//
// Almost nothing the user sees is different either. The consent screen is the
// same DisclosurePlan, answered with the same SessionPermissionInteractionPayload,
// and the response reaches the app on the same SessionState.DcApiResponse, so an
// app that can already show an OpenID4VP DC API session needs no new code to show
// this one.
//
// The exception is SessionState.ZeroKnowledge, which only this transport can set:
// it says whether the wallet answered with a proof or with a signed disclosure,
// and an app that wants to tell the user which of the two happened has to read it.
// Ignoring it costs nothing beyond that.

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
	// Success reports a disclosure. logs are the entries for the activity log,
	// zeroKnowledge says whether it was a proof, and disclosureDuration is the
	// time from consent to sealed response, zero when unmeasured.
	Success(logs []clientmodels.LogCredential, zeroKnowledge bool, disclosureDuration time.Duration)
	RequestPermission(
		plan *clientmodels.DisclosurePlan,
		requestor *clientmodels.TrustedParty,
		callback PermissionHandler,
	)
}

// PermissionHandler is the callback the UI invokes after the user grants or
// denies permission. The choices go back unconverted, because the discloser maps
// them to DCQL queries itself: it holds the query ids from the plan it built.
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

// NewClient builds the client from the same machinery the OpenID4VP path uses:
// the same DCQL handlers search the same credentials, the same instance selector
// spends them, and the same binder resolves the device key. A second
// implementation of any of those is how a property that holds on one transport
// stops holding on the other. See wallet.go.
//
// verifier checks readerAuth against the wallet's VERIFIER trust model — the
// same anchors that authenticate an OpenID4VP relying party — rather than the
// issuer one. A request from a reader this wallet cannot authenticate is not
// served: that policy mirrors OpenID4VP's, where an authorization request whose
// verifier cannot be authenticated never reaches a consent screen, and it is the
// wallet's own choice rather than something 18013-5 requires. See
// mdoc.VerifyReaderAuth.
//
// zkSystems is nil when the application registered no prover. Nil is the
// ordinary case, not an error: it routes an AV request to the plain A.6
// presentation instead of failing it. The responder reads the reader's
// zkRequest either way and takes the ZK branch only when a prover is present, so
// nothing on this path knows or cares which kind of build it is in.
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

// NewDcApiSession starts an org-iso-mdoc exchange on its own goroutine and
// returns a dismisser bound to it. data is the request the platform delivered
// and origin the caller it authenticated.
func (c *Client) NewDcApiSession(data []byte, origin string, handler Handler) SessionDismisser {
	iso := newIsomdocSession(handler)
	iso.discloser = NewWalletDiscloser(c.queries, c.instances, c.deviceKeys, iso).
		WithReaderAuthorizer(c.authorizer)
	go iso.run(c, data, origin)
	return iso
}

// isomdocSession drives one org-iso-mdoc exchange.
//
// It owns the park-for-consent handshake, which is the only stateful part: the
// exchange itself runs to completion inside Responder.Respond, and that call
// blocks on the wallet's Disclose, which blocks on the user.
type isomdocSession struct {
	handler   Handler
	discloser *WalletDiscloser

	// answers carries the user's verdict to the parked goroutine. Buffered so
	// nobody blocks, mirroring openid4vpSession.
	answers chan *isoMdocConsentAnswer

	// awaiting is true only while the session goroutine is parked in
	// RequestConsent, i.e. only while an answer has somewhere to go. Claiming it
	// by CAS is what makes an answer exclusive.
	awaiting atomic.Bool

	// dismissed is latched by Dismiss. A dismissal can arrive before the
	// permission window opens — the request is still being parsed and the reader
	// authenticated — where it would be discarded; RequestConsent reads the latch
	// and refuses immediately rather than showing a screen nobody is waiting on.
	dismissed atomic.Bool

	// consentAt is when the user answered, set in RequestConsent and read at the
	// end of run. Both happen on the session goroutine -- RequestConsent is the
	// Discloser callback, invoked from inside Respond -- so this needs no lock.
	//
	// It exists to time the half of the exchange the wallet controls. Bracketing
	// from the request instead would measure how long the user spent reading the
	// screen, which is the dominant term and tells us nothing.
	consentAt time.Time
}

func newIsomdocSession(handler Handler) *isomdocSession {
	return &isomdocSession{handler: handler, answers: make(chan *isoMdocConsentAnswer, 1)}
}

// consentVerdict is what the user decided about a disclosure.
//
// A named type rather than a bool: the verdict travels as a bare argument to
// answer, and at a call site `iso.answer(false, nil)` says nothing about what
// false means -- refused, not-yet-asked, and failed-to-ask all read the same.
// `iso.answer(consentDenied, nil)` says which one it is.
type consentVerdict int

const (
	// consentDenied is the zero value deliberately: a verdict nobody set is a
	// refusal, which is the safe reading for a disclosure.
	consentDenied consentVerdict = iota
	consentGranted
)

// consentVerdictFrom converts the app-facing boolean into a verdict.
//
// The conversion lives here, at the one boundary that has to do it:
// SessionPermissionInteractionPayload.Granted is part of the published client
// API and shared with the OpenID4VP and OpenID4VCI paths, so it stays a bool.
// Everything inside this session speaks consentVerdict instead.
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

// run performs the whole exchange and reports its outcome to the handler.
func (iso *isomdocSession) run(c *Client, data []byte, origin string) {
	// Released on every path out, including the successful one, where releasing
	// what Commit already spent is a no-op. Respond releases too; this covers the
	// paths that never reach it.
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

	// Handed back to the platform the same way an OpenID4VP DC API response is,
	// on the same state field, so the app returns it without knowing which
	// protocol produced it.
	iso.handler.DeliverDcApiResponse(response)

	// The wallet's own latency, tap to sealed response: candidate selection,
	// deviceAuth, the ZK proof when one is made -- which dominates, and which
	// includes decompressing and parsing the matched circuit, deferred to here
	// by the startup cache -- and the HPKE seal. Logged rather than measured
	// from two log lines so the number survives log filtering and carries no
	// clock skew between them.
	var disclosureDuration time.Duration
	if !iso.consentAt.IsZero() {
		disclosureDuration = time.Since(iso.consentAt)
		eudi.Logger.Infof("org-iso-mdoc: disclosure completed %v after consent", disclosureDuration.Round(time.Millisecond))
	}

	// A refusal is a well-formed response, not a failure: 8.3.2.1.2.2 expresses
	// "you cannot have this" as status 0 with a documentError per document, so
	// Respond returns cleanly and the reader is told the outcome either way.
	// That makes the sealed response useless for telling the two apart, and
	// reporting Success for both put a "your data was shared" screen in front of
	// someone who had just declined to share it.
	//
	// Disclosed() is the discloser's own record of what actually left the wallet,
	// and is empty both when the user refused and when nothing the reader asked
	// for could be served. Neither is a success, and Dismissed is what the
	// OpenID4VP path reports when a user declines, so the app's existing handling
	// for it applies unchanged.
	//
	// The disclosure log follows the same answer, matching OpenID4VP: a request
	// the wallet refuses, a permission the user denies and a session the app
	// dismisses all leave no disclosure log there, and an org-iso-mdoc exchange
	// that returns nothing but documentErrors is the same event wearing ISO's
	// clothes. Logging it anyway filled the activity log with entries saying a
	// disclosure had happened, listing nothing, for readers the user had turned
	// down -- which is worse than silence, because the one thing the log is for
	// is being the only record the user has of an unlinkable presentation.
	//
	// Not the same rule as "no credentials in the entry": OpenID4VP DOES log a
	// session that succeeded while the user skipped every optional credential
	// set. The question is whether the disclosure happened, not how much of it
	// travelled -- and org-iso-mdoc has no optional sets, so here the two
	// coincide.
	if outcomeOf(len(iso.discloser.Disclosed())) != clientmodels.Status_Success {
		iso.handler.Dismissed()
		return
	}
	// ZeroKnowledge is read from the responder rather than inferred from the
	// request: a reader that offers circuits still gets the plain fallback when
	// none of them matches.
	iso.handler.Success(iso.logCredentials(c), responder.ZeroKnowledge, disclosureDuration)
}

// logCredentials builds the activity log entries for what was disclosed.
//
// It matters more here than on OpenID4VP. A zero-knowledge presentation is
// designed to be unlinkable and reveals nothing to anyone observing it, so this
// log is the only place the user will ever be able to see that they proved
// their age to somebody. A session that completed silently would be, to them, a
// session that never happened.
func (iso *isomdocSession) logCredentials(c *Client) []clientmodels.LogCredential {
	locale := c.locale.Get()
	logs := make([]clientmodels.LogCredential, 0, len(iso.discloser.Disclosed()))
	for _, disclosed := range iso.discloser.Disclosed() {
		logs = append(logs, services.BuildMdocLogCredential(
			c.storage, disclosed.Batch, disclosed.ClaimPaths, disclosed.Claims, locale))
	}
	return logs
}

// dcApiResponseData builds the `data` member the app hands back to the platform.
//
// A JSON object, not a bare string, because that is what SessionState.DcApiResponse
// already carries for OpenID4VP — `{"vp_token": …}` unencrypted, `{"response": …}`
// encrypted (see openid4vp.createDcApiResponse). An app that returns the field
// verbatim therefore needs no branch on protocol, and adding one shape for one
// protocol would put that branch in the app instead.
//
// The member is "response" and the value is base64url of the
// `["dcapi", {enc, cipherText}]` envelope. This was inferred before ISO/IEC
// TS 18013-7 was available and is now confirmed by it — Annex C.3, verbatim:
//
//	{ "response" : Base64EncryptedResponse }
//	EncryptedResponse = ["dcapi", EncryptedResponseData]
//	EncryptedResponseData = {"enc": bstr, "cipherText": bstr}
//
// "Where Base64EncryptedResponse contains the cbor encoded EncryptedResponse […]
// as a base64-url-without-padding string." Which is what RawURLEncoding emits.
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
//
// Implements ConsentHandler. Returning no choices is a refusal and is expected
// rather than exceptional: it produces a response carrying documentErrors rather
// than a failed session, which is what an mdoc says when it is not answering.
func (iso *isomdocSession) RequestConsent(request ConsentRequest) ([]clientmodels.DisclosureDisconSelection, error) {
	// Dismissed before the window opened. Answering with a refusal rather than an
	// error keeps a user who backed out from seeing a failure screen.
	if iso.dismissed.Load() {
		return nil, nil
	}

	iso.awaiting.Store(true)

	// Read again now the window is open, not only before it. Dismiss latches
	// this flag and THEN answers, and its answer is dropped when it arrives
	// before the window opened -- its CompareAndSwap finds awaiting still false.
	// So a dismissal landing between the check above and the line above was lost
	// entirely, and the receive below then blocked on a channel nobody would
	// ever write to: this goroutine, the session and its reserved instances
	// leaked for the life of the process, with the app showing a consent screen
	// whose answer went nowhere.
	//
	// Checking on both sides of the store leaves no gap. A dismissal before the
	// window is caught by the first read; one after it is caught by this read or,
	// if it lands later still, by its own answer, which now finds awaiting true
	// and is delivered normally.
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

// requestor is who the user is being told is asking.
//
// An org-iso-mdoc request carries no client_id and no verifier metadata, so the
// one thing there is to show is the origin the platform authenticated. It goes
// in Name, unverified, through the same helper the OpenID4VP DC API path uses
// for an unsigned request — an unverified name beats showing no name at all,
// and the two unsigned-DC-API flows should read the same on screen.
//
// Verified stays false even when readerAuth succeeded: reader authentication
// proves that some certificate chained to a trusted anchor, never that it
// belongs to this origin. Conflating the two would let a trusted reader lend
// its badge to any origin that replayed its request.
func (iso *isomdocSession) requestor(request ConsentRequest) clientmodels.TrustedParty {
	origin := request.Origin
	party := *openid4vp.UnsignedDcApiRequestor(origin)
	party.Origin = &origin
	return party
}

// answer delivers the user's verdict, exactly once.
//
// Returns false when nobody is parked, which is how a duplicate answer, or one
// arriving after the session already unwound, is dropped rather than left to block
// on a channel no goroutine will read.
func (iso *isomdocSession) answer(verdict consentVerdict, choices []clientmodels.DisclosureDisconSelection) bool {
	if !iso.awaiting.CompareAndSwap(true, false) {
		return false
	}
	iso.answers <- &isoMdocConsentAnswer{verdict: verdict, choices: choices}
	return true
}

// Dismiss dismisses this session. A dismissal is a denial, so it travels the same
// channel the user's own "no" does.
func (iso *isomdocSession) Dismiss() {
	iso.dismissed.Store(true)
	iso.answer(consentDenied, nil)
}

// outcomeOf turns "how many credentials actually left the wallet" into the
// status the app renders.
//
// Split out because it is the whole of the rule and the rule is easy to get
// wrong: an org-iso-mdoc exchange that discloses nothing still completes
// successfully at every layer below this one -- the response is well-formed,
// sealed and delivered -- so "Respond returned no error" is not the same
// question as "did the user share anything", and answering the first one where
// the second was meant showed a success screen to someone who had just refused.
func outcomeOf(disclosed int) clientmodels.SessionStatus {
	if disclosed == 0 {
		return clientmodels.Status_Dismissed
	}
	return clientmodels.Status_Success
}
