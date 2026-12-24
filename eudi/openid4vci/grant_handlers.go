package openid4vci

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/oauth2"
)

// maxTxCodeAttempts is the total number of times the user may submit a tx_code
// before the session fails. The Authorization Server is the security boundary
// for tx_code lockout; this client-side limit is a UX guardrail.
const maxTxCodeAttempts = 3

const YiviClientId = "yivi-wallet"

type GrantHandler interface {
	HandleGrant(s *session) (AccessTokenResponse, error)
}

type codeResponse struct {
	permissionGranted bool
	callbackURL       *string
}

// AccessTokenResponse handles the authorization of credential configurations.
// TODO: we need to handle the authorization of MULTIPLE instances of the same credential configuration
// i.e. we might have 2+ of the same credentials available, with different claim values.
// The user needs to choose which credential(s) to add to the wallet?
type AccessTokenResponse interface {
	PermissionGranted() bool
	GetAccessToken() string
	GetRefreshToken() *string
	// GetTokenType is the token_type: "Bearer", or "DPoP" for a token bound to
	// the session's DPoP key.
	GetTokenType() string
}

type preAuthPermissionResponse struct {
	permissionGranted bool
	transactionCode   *string
}

type authTokenResponse struct {
	permissionGranted bool
	token             *oauth2.TokenResponse
}

func (r *authTokenResponse) PermissionGranted() bool {
	return r.permissionGranted
}

func (r *authTokenResponse) GetAccessToken() string {
	return r.token.AccessToken
}

func (r *authTokenResponse) GetRefreshToken() *string {
	return r.token.RefreshToken
}

func (r *authTokenResponse) GetTokenType() string {
	return r.token.TokenType
}

type AuthorizationCodeFlowHandler struct {
	httpClient *http.Client
	// dpop is the session's DPoP state, nil when the authorization server does
	// not support DPoP.
	dpop *oauth2.DPoP
	// clientAttestation authenticates the PAR and token requests; nil when
	// the session does not use client attestation.
	clientAttestation *clientAttestation
	challengeEndpoint *string
}

type pkceParameters struct {
	CodeVerifier  string
	CodeChallenge oauth2.CodeChallenge
}

// authorizationCodeGrant returns the Authorization Code grant this session was
// configured with. Handlers have to read the grant here rather than from
// credentialOffer.Grants: an offer may omit grants entirely, in which case
// configureIssuerSettings derived the grant from the authorization server
// metadata and credentialOffer.Grants is nil.
func (s *session) authorizationCodeGrant() (*AuthorizationCodeGrant, error) {
	grant, ok := s.issuerSettings.grantType.(*AuthorizationCodeGrant)
	if !ok {
		return nil, fmt.Errorf("session is not configured with an authorization code grant")
	}
	return grant, nil
}

// preAuthorizedCodeGrant returns the Pre-Authorized Code grant this session was
// configured with. See authorizationCodeGrant.
func (s *session) preAuthorizedCodeGrant() (*PreAuthorizedCodeGrant, error) {
	grant, ok := s.issuerSettings.grantType.(*PreAuthorizedCodeGrant)
	if !ok {
		return nil, fmt.Errorf("session is not configured with a pre-authorized code grant")
	}
	return grant, nil
}

// HandleGrant TODO: accept raw input, not session
func (h *AuthorizationCodeFlowHandler) HandleGrant(s *session) (AccessTokenResponse, error) {
	// TODO: split this func into doCodeRequest + doTokenRequest

	grant, err := s.authorizationCodeGrant()
	if err != nil {
		return nil, err
	}

	// Always use PKCE with S256 (see GetCodeChallengeProvider), whether or not the
	// authorization server advertises it.
	challengeProvider, err := s.issuerSettings.authorizationServerMetadata.GetCodeChallengeProvider()
	if err != nil {
		return nil, err
	}
	codeVerifier := oauth2.GenerateDefaultSizeVerifier()
	pkce := &pkceParameters{
		CodeVerifier:  codeVerifier,
		CodeChallenge: challengeProvider.GenerateCodeChallenge(codeVerifier),
	}

	// ClientIds for testing:  how do we differentiate between them?
	// Entra: '65d1d280-0f23-4763-bf41-ea4c17cde792'
	// Auth0: 'FiEH7ZmdnrDphzAjvdk9scynlm0A1XV9',
	// Keycloak: 'eudiw'
	//clientId := "eudiw"
	clientId := YiviClientId
	// With client attestation, the client_id is the WIA's sub. The WIA is
	// fetched here, before PAR: the PAR request is authenticated with it, and
	// the authorization request names the client_id it is for. In this flow
	// that comes before the user is asked to continue to the browser.
	ca, err := s.ensureClientAttestation()
	if err != nil {
		return nil, err
	}
	if ca != nil {
		clientId = ca.clientID
	}
	h.clientAttestation = ca
	h.challengeEndpoint = s.issuerSettings.authorizationServerMetadata.ChallengeEndpoint

	// Build the authorization request parameters
	state := s.generatePseudoRandomOpenIdState()
	authRequest := buildAuthorizationRequestValues(
		state,
		s.redirectUri,
		&clientId,
		pkce,
		grant.IssuerState,
	)

	// Add `authorization_details` if the AS supports the feature and the Credential Issuer offers multiple credentials in the Credential Offer
	authDetails, err := s.extractAuthorizationDetailsJson()
	if err != nil {
		return nil, fmt.Errorf("failed to extract authorization details from credential offer: %v", err)
	}
	if authDetails != nil {
		authRequest.Add("authorization_details", *authDetails)
	}

	// Even if authorization_details will be sent, we should also add the scopes to the authorization request if the AS supports the `scope` parameter, since some ASes might require it, and it does not hurt to include it as well
	scopes := s.extractScopesFromCredentialOffer()
	if len(scopes) > 0 {
		authRequest.Add("scope", strings.Join(scopes, " "))
	}

	if len(s.credentialIssuerMetadata.AuthorizationServers) > 0 {
		authRequest.Add("resource", s.credentialIssuerMetadata.CredentialIssuer)
	}

	// If the AS supports PAR, we should always use it, regardless of wether the issuer requires it or not, since it is more secure. If the AS does not support PAR, we will just use the normal authorization endpoint.
	// From here, we can only provide the authorization request endpoint to the client, but the client should be able to figure out itself whether it needs to use PAR or not based on the AS metadata that we provide to it, and then use the correct endpoint accordingly.
	parEndpoint := s.issuerSettings.authorizationServerMetadata.PushedAuthorizationRequestEndpoint
	if parEndpoint == nil && h.dpop != nil {
		// Without a PAR request to carry a DPoP proof, the thumbprint binds the
		// authorization code to the DPoP key (RFC 9449 §10).
		jkt, err := h.dpop.Thumbprint()
		if err != nil {
			return nil, err
		}
		authRequest.Add("dpop_jkt", jkt)
	}
	if parEndpoint != nil {
		parResponse, err := h.pushAuthorizationRequest(*parEndpoint, authRequest)
		if err != nil {
			return nil, fmt.Errorf("failed to execute pushed authorization request: %v", err)
		}

		// Extract the values from the PAR response and replace all values (except the client_id) in the authRequest with the values from the PAR response
		authRequest = url.Values{}
		authRequest.Add("client_id", clientId)
		authRequest.Add("request_uri", parResponse.RequestUri)
	}

	request := &clientmodels.AuthorizationCodeFlowRequest{
		OpenID4VCIState:         state,
		Credentials:             s.credentials,
		AuthorizationEndpoint:   s.issuerSettings.authorizationServerMetadata.AuthorizationEndpoint,
		AuthorizationParameters: authRequest,
	}

	pendingAuthCodeRequestChannel := make(chan *codeResponse, 1)

	s.handler.RequestAuthorizationCodeFlowPermission(
		request,
		s.requestorInfo,
		AuthCodeHandler(func(proceed bool, callbackURL *string) {
			pendingAuthCodeRequestChannel <- &codeResponse{
				permissionGranted: proceed,
				callbackURL:       callbackURL,
			}
		}),
	)

	// Wait for the code handler to be called
	userInteraction := <-pendingAuthCodeRequestChannel

	if !userInteraction.permissionGranted {
		// User cancelled or denied the code request
		return nil, fmt.Errorf("authorization has been cancelled or denied by user")
	}

	// Parse the authorization server's callback. This fails when the server
	// reported an error (RFC 6749 §4.1.2.1) or no code was returned.
	code, returnedState, err := parseAuthorizationCallback(userInteraction.callbackURL)
	if err != nil {
		return nil, err
	}

	// Verify the state echoed by the authorization server matches the one we generated for
	// this session, preventing authorization code injection / CSRF (RFC 6749 §10.12).
	if err := verifyAuthorizationState(state, &returnedState); err != nil {
		return nil, err
	}

	// Exchange of code for token and return token response
	return h.doTokenRequest(s.issuerSettings.authorizationServerMetadata.TokenEndpoint,
		clientId, code, pkce, scopes, authDetails, s.redirectUri)
}

// verifyAuthorizationState checks that the state returned by the authorization server matches
// the one we generated for this session. It fails closed: a missing returned state is treated
// as a mismatch, so a callback that omits the state cannot bypass the check.
func verifyAuthorizationState(expected string, returned *string) error {
	if returned == nil || *returned != expected {
		return fmt.Errorf("authorization response state does not match the expected state for this session")
	}
	return nil
}

// parseAuthorizationCallback extracts the authorization code and state from the
// redirect URL the authorization server sent to the wallet's redirect_uri. It
// returns an error when the server reported a failure via the `error` parameter
// (RFC 6749 §4.1.2.1), when neither a code nor an error is present, or when the
// URL is missing or unparseable. State is returned as-is (including empty) so
// verifyAuthorizationState can fail closed on a mismatch.
func parseAuthorizationCallback(callbackURL *string) (code string, state string, err error) {
	if callbackURL == nil || *callbackURL == "" {
		return "", "", errors.New("authorization callback URL is missing")
	}

	parsed, err := url.Parse(*callbackURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to parse authorization callback URL: %w", err)
	}

	q := parsed.Query()

	if oauthErr := q.Get("error"); oauthErr != "" {
		if desc := q.Get("error_description"); desc != "" {
			return "", "", fmt.Errorf("authorization server returned error %q: %s", oauthErr, desc)
		}
		return "", "", fmt.Errorf("authorization server returned error %q", oauthErr)
	}

	code = q.Get("code")
	if code == "" {
		return "", "", errors.New("authorization callback URL contains neither a code nor an error")
	}

	state = q.Get("state")
	return code, state, nil
}

func (s *session) generatePseudoRandomOpenIdState() string {
	salt := [16]byte{}
	_, err := rand.Read(salt[:])
	if err != nil {
		panic(fmt.Sprintf("failed to generate random state salt: %v", err))
	}

	stateBytes := append(salt[:], []byte(strconv.Itoa(s.id))...)

	return fmt.Sprintf("%x", sha256.Sum256(stateBytes))
}

func buildAuthorizationRequestValues(
	state string,
	redirectUri string,
	clientId *string,
	pkce *pkceParameters,
	issuerState *string,
) url.Values {
	q := url.Values{}
	q.Add("response_type", "code")
	q.Add("redirect_uri", redirectUri)
	q.Add("state", state)

	if clientId != nil {
		q.Add("client_id", *clientId)
	}

	if pkce != nil {
		q.Add("code_challenge", pkce.CodeChallenge.GetCodeChallenge())
		q.Add("code_challenge_method", pkce.CodeChallenge.GetCodeChallengeMethod())
	}
	if issuerState != nil {
		q.Add("issuer_state", *issuerState)
	}

	return q
}

func (h *AuthorizationCodeFlowHandler) pushAuthorizationRequest(parEndpoint string, payload url.Values) (*oauth2.PushedAuthorizationResponse, error) {
	response, err := postToAuthorizationServer(h.httpClient, h.dpop, h.clientAttestation, h.challengeEndpoint, parEndpoint, payload)
	if err != nil {
		return nil, fmt.Errorf("failed to execute Pushed Authorization Request: %v", err)
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read Pushed Authorization Request response body: %v", err)
	}

	// We accept both 201 + 200, where the specs require 201
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		// TODO: generalize error handling for all Authorization and Token Requests
		var errResponse oauth2.ErrorResponse
		err := json.NewDecoder(bytes.NewReader(responseBody)).Decode(&errResponse)
		if err != nil {
			return nil, fmt.Errorf("failed to decode Pushed Authorization Request error response: %v", err)
		}
		errDescription := ""
		if errResponse.ErrorDescription != nil {
			errDescription = *errResponse.ErrorDescription + " - "
		}
		errUri := ""
		if errResponse.ErrorUri != nil {
			errUri = " More info: " + *errResponse.ErrorUri
		}
		return nil, fmt.Errorf("pushed authorization request returned status code %d, %s%s.%s", response.StatusCode, errResponse.Error, errDescription, errUri)
	}

	var parResponse oauth2.PushedAuthorizationResponse
	err = json.NewDecoder(bytes.NewReader(responseBody)).Decode(&parResponse)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Pushed Authorization Response: %v", err)
	}

	return &parResponse, nil
}

func (h *AuthorizationCodeFlowHandler) doTokenRequest(
	tokenEndpoint string,
	clientId string,
	code string,
	pkce *pkceParameters,
	scopes []string,
	authDetails *string,
	redirectUri string,
) (AccessTokenResponse, error) {
	payload := url.Values{}

	payload.Add("grant_type", "authorization_code")
	payload.Add("code", code)
	payload.Add("client_id", clientId)
	payload.Add("redirect_uri", redirectUri)

	if pkce != nil {
		payload.Add("code_verifier", pkce.CodeVerifier)
	}

	response, err := postToAuthorizationServer(h.httpClient, h.dpop, h.clientAttestation, h.challengeEndpoint, tokenEndpoint, payload)
	if err != nil {
		return nil, fmt.Errorf("failed to execute Token Request: %v", err)
	}
	defer response.Body.Close()

	return handleTokenResponse(response, h.dpop != nil)
}

// newFormRequest builds a form-encoded POST to an authorization server
// endpoint.
func newFormRequest(endpoint string, values url.Values) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBufferString(values.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create request for %s: %v", endpoint, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

type PreAuthorizedCodeFlowHandler struct {
}

// HandleGrant TODO: accept raw input, not session?
func (h *PreAuthorizedCodeFlowHandler) HandleGrant(s *session) (AccessTokenResponse, error) {
	grant, err := s.preAuthorizedCodeGrant()
	if err != nil {
		return nil, err
	}

	txCodeRequired := grant.TxCode != nil
	if txCodeRequired && s.knownTransactionCode != "" {
		response, err := h.doTokenRequest(s, grant, &s.knownTransactionCode)
		if err != nil {
			return nil, fmt.Errorf("token request with the known transaction code failed: %w", err)
		}
		return response, nil
	}

	var transactionCodeParameters *clientmodels.PreAuthorizedCodeTransactionCodeParameters = nil
	if txCodeRequired {
		txCode := grant.TxCode

		txCodeInputMode := "numeric" // Default input mode is 'numeric' if it's not specified in the grant
		if txCode.InputMode != nil {
			txCodeInputMode = string(*txCode.InputMode)
		}

		transactionCodeParameters = &clientmodels.PreAuthorizedCodeTransactionCodeParameters{
			InputMode:   txCodeInputMode,
			Length:      txCode.Length,
			Description: txCode.Description,
		}
	}

	for attempt := range maxTxCodeAttempts {
		// Fresh channel per attempt: if a stale callback fires after we've moved on
		// (race during cancel/dismiss), it lands on a channel we no longer read
		// rather than corrupting the next iteration's response.
		ch := make(chan *preAuthPermissionResponse, 1)

		request := &clientmodels.PreAuthorizedCodeFlowPermissionRequest{
			Credentials:               s.credentials,
			TransactionCodeParameters: transactionCodeParameters,
		}
		if attempt > 0 {
			remaining := maxTxCodeAttempts - attempt
			request.RemainingAttempts = &remaining
		}

		s.handler.RequestPreAuthorizedCodeFlowPermission(
			request,
			s.requestorInfo,
			TokenPermissionHandler(func(proceed bool, transactionCode *string) {
				ch <- &preAuthPermissionResponse{
					permissionGranted: proceed,
					transactionCode:   transactionCode,
				}
			}),
		)

		permission := <-ch
		if !permission.permissionGranted {
			return &authTokenResponse{permissionGranted: false}, nil
		}

		response, err := h.doTokenRequest(s, grant, permission.transactionCode)
		if err == nil {
			return response, nil
		}

		if !shouldRetryTxCode(err, txCodeRequired) {
			return nil, err
		}
		// On the final attempt, surface the error instead of looping again.
		if attempt+1 >= maxTxCodeAttempts {
			return nil, err
		}
	}
	// Unreachable: the loop always returns.
	return nil, fmt.Errorf("transaction code retry loop exited unexpectedly")
}

// shouldRetryTxCode reports whether a token-request error indicates a wrong
// transaction code, in which case the user can be re-prompted. OpenID4VCI §6.3
// permits the AS to respond with either invalid_grant or invalid_request for a
// wrong tx_code; both also cover other invalid-grant conditions (e.g. expired
// pre-authorized code), which we accept as a known false-positive — the AS will
// reject the next attempt either way.
func shouldRetryTxCode(err error, txCodeRequired bool) bool {
	if !txCodeRequired {
		return false
	}
	var tokErr *oauth2.TokenError
	if !errors.As(err, &tokErr) {
		return false
	}
	return tokErr.ErrorCode == "invalid_grant" || tokErr.ErrorCode == "invalid_request"
}

func (h *PreAuthorizedCodeFlowHandler) doTokenRequest(s *session, grant *PreAuthorizedCodeGrant, transactionCode *string) (AccessTokenResponse, error) {
	values := url.Values{}

	values.Add("grant_type", oauth2.GrantTypePreAuthorizedCode)
	values.Add("pre-authorized_code", grant.PreAuthorizedCode)

	// If a tx_code is required, it should be asked from the user via the TokenPermissionHandler callback
	if grant.TxCode != nil {
		if transactionCode == nil {
			return nil, fmt.Errorf("transaction code is required by issuer, but was not provided")
		}
		values.Add("tx_code", *transactionCode)
	}

	// The WIA is fetched at the first token request, after the user agreed;
	// a retry with another tx_code reuses it.
	ca, err := s.ensureClientAttestation()
	if err != nil {
		return nil, err
	}
	asMetadata := s.issuerSettings.authorizationServerMetadata
	response, err := postToAuthorizationServer(s.httpClient, s.dpop, ca, asMetadata.ChallengeEndpoint, asMetadata.TokenEndpoint, values)
	if err != nil {
		return nil, fmt.Errorf("failed to execute Token Request: %v", err)
	}
	defer response.Body.Close()

	return handleTokenResponse(response, s.dpop != nil)
}

// handleTokenResponse parses a token response. dpopSent says whether the
// request carried a DPoP proof: only then may the token be DPoP-bound. An
// authorization server that got a proof may still issue a bearer token (RFC
// 9449 §5), which is then used as one.
func handleTokenResponse(response *http.Response, dpopSent bool) (*authTokenResponse, error) {
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read Token Response body: %v", err)
	}

	if response.StatusCode == http.StatusBadRequest {
		var errResponse oauth2.ErrorResponse
		err := json.NewDecoder(bytes.NewReader(responseBody)).Decode(&errResponse)
		if err != nil {
			return nil, fmt.Errorf("failed to decode Token Response error: %v", err)
		}
		return nil, &oauth2.TokenError{
			StatusCode:       response.StatusCode,
			ErrorCode:        errResponse.Error,
			ErrorDescription: errResponse.ErrorDescription,
			ErrorUri:         errResponse.ErrorUri,
		}
	}

	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("unexpected status code: %d", response.StatusCode)
	}

	var tokenResponse oauth2.TokenResponse
	err = json.NewDecoder(bytes.NewReader(responseBody)).Decode(&tokenResponse)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Token Response: %v", err)
	}

	// Validate the access token
	if tokenResponse.AccessToken == "" {
		return nil, fmt.Errorf("token response did not contain an access token")
	}
	switch {
	case strings.EqualFold(tokenResponse.TokenType, "bearer"):
	case dpopSent && strings.EqualFold(tokenResponse.TokenType, oauth2.TokenTypeDPoP):
	default:
		return nil, fmt.Errorf("token response did not contain a valid token type: %q", tokenResponse.TokenType)
	}

	return &authTokenResponse{
		permissionGranted: true,
		token:             &tokenResponse,
	}, nil
}
