package openid4vci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"runtime/debug"
	"strings"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc/typemetadata"
	"github.com/privacybydesign/irmago/eudi/credentials/vcdm"
	"github.com/privacybydesign/irmago/eudi/credentials/vcdmsdjwt"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/services"
)

// SdJwtVcStorageClient is the interface that the openid4vci client requires for
// verifying and storing SD-JWT VCs. Implementations are provided by the outer client layer.
type SdJwtVcStorageClient interface {
	VerifyAndStoreSdJwts(sdjwts []sdjwtvc.SdJwtVcKb, validateUniqueKeyBindingConfirmations bool) error
}

type Client struct {
	Configuration  *eudi.Configuration
	httpClient     *http.Client
	currentSession *session
	holderVerifier *sdjwtvc.HolderVerificationProcessor

	// vcdmHolderVerifier verifies received SD-JWT-secured VCDM credentials. The
	// registry's parsers hold it; the client keeps it to apply
	// SetAllowInsecureHttp.
	vcdmHolderVerifier *vcdmsdjwt.HolderVerificationProcessor

	// formats is the per-format registry: how each credential format is
	// verified, which keys it is bound to, and where it is stored. Sessions look
	// their format up here by the credential configuration's format identifier.
	formats services.CredentialFormats

	// currentLocale drives which translations are resolved into DTOs and
	// which logo is downloaded during issuance. Sessions snapshot it at flow
	// start, so a mid-flow locale change does not affect a running session.
	currentLocale *clientmodels.CurrentLocale

	// clientAttester gets wallet instance attestations for authorization
	// servers that authenticate clients with one; nil when the wallet has no
	// way to get one.
	clientAttester ClientAttester

	// Allow non-HTTPS for testing purposes
	allowInsecureHttp bool
}

// NewClient builds an OpenID4VCI client over the given per-format registry.
// Build the registry with services.NewCredentialFormats, which derives every
// supported format in one place; a registry missing a format fails that
// format's issuance at runtime, so an empty one is refused here.
func NewClient(httpClient *http.Client,
	config *eudi.Configuration,
	holderVerifier *sdjwtvc.HolderVerificationProcessor,
	vcdmHolderVerifier *vcdmsdjwt.HolderVerificationProcessor,
	formats services.CredentialFormats,
	currentLocale *clientmodels.CurrentLocale,
	clientAttester ClientAttester,
) (*Client, error) {
	if config == nil {
		return nil, fmt.Errorf("configuration cannot be nil")
	}
	if len(formats) == 0 {
		return nil, fmt.Errorf("no credential formats registered")
	}
	for format, support := range formats {
		if support.Parser == nil || support.Keys == nil || support.Store == nil {
			return nil, fmt.Errorf("credential format %q is registered incompletely", format)
		}
	}
	return &Client{
		httpClient:         httpClient,
		Configuration:      config,
		holderVerifier:     holderVerifier,
		vcdmHolderVerifier: vcdmHolderVerifier,
		formats:            formats,
		currentLocale:      currentLocale,
		clientAttester:     clientAttester,
	}, nil
}

// SetAllowInsecureHttp selects whether plain-HTTP credential issuers, VCT URLs
// and did:web issuers are accepted. Only developer mode should turn this on.
// Sessions snapshot the setting when they start, so a session already running
// keeps the value it began with.
func (client *Client) SetAllowInsecureHttp(allow bool) {
	client.allowInsecureHttp = allow
	client.holderVerifier.SetAllowInsecureDidWeb(allow)
	client.vcdmHolderVerifier.SetAllowInsecureDidWeb(allow)
}

// NewSession starts an OpenID4VCI issuance session. `redirectUri` is the OAuth
// `redirect_uri` value the wallet will send to the issuer's authorization
// server in both the authorize request (auth-code flow) and the token request
// (both auth-code and pre-authorized-code flows). The mobile wallet derives it
// from the host of the inbound universal link that started the session, so
// staging-host offers result in staging-host callbacks. `knownTransactionCode`
// is empty unless the app already has the offer's transaction code.
func (client *Client) NewSession(ctx context.Context, sessionId int, credentialOfferEndpointUrl string, redirectUri string, knownTransactionCode string, handler Handler) SessionDismisser {
	client.handleSessionAsync(ctx, sessionId, credentialOfferEndpointUrl, redirectUri, knownTransactionCode, handler)
	return client
}

func (client *Client) handleSessionAsync(ctx context.Context, sessionId int, credentialOfferEndpointUrl string, redirectUri string, knownTransactionCode string, handler Handler) {
	go func() {
		// This goroutine is owned by irmago, so the app bridge's own recover
		// does not cover it: an unrecovered panic here aborts the whole host
		// process instead of ending the session. Turn it into a session failure.
		defer recoverSessionPanic(handler)

		// The locale is fixed for the whole flow. This goroutine spans several
		// network round trips (issuer metadata, VCT resolution, logo downloads);
		// re-reading the live locale at each step would let a SetLocale landing
		// in that window produce a half-translated permission screen, and a logo
		// downloaded for one locale but looked up for another. Read it once here
		// and thread it through — this is the only currentLocale read in the file.
		locale := client.currentLocale.Get()

		credentialOfferJson, err := client.validateCredentialOfferEndpointAndObtainCredentialOfferParameters(credentialOfferEndpointUrl)
		if err != nil {
			handleFailure(handler, "%s", err.Error())
			return
		}

		// Validate the Credential Offer parameters
		credentialOffer, err := client.ParseAndValidateCredentialOffer(credentialOfferJson)
		if err != nil {
			handleFailure(handler, "failed to parse and validate credential offer: %v", err)
			return
		}

		// Obtain Credential Issuer metadata
		credentialIssuerMetadata, err := client.GetAndVerifyCredentialIssuerMetadata(credentialOffer)
		if err != nil {
			handleFailure(handler, "failed to get and verify credential issuer metadata: %v", err)
			return
		}

		if err := validateAgeVerificationOffer(credentialOfferEndpointUrl, credentialOffer, credentialIssuerMetadata); err != nil {
			handleFailure(handler, "%v", err)
			return
		}

		// SD-JWT VC type metadata is the spec-preferred source for credential
		// display/claims (OID4VCI v1.0 § 12.2.4: format-specific mechanisms are
		// "always preferred" over credential_metadata). Snapshot the VCI
		// baseline before resolving so both the pre- and post-issuance merges
		// can fall back per-locale onto the original credential_metadata
		// instead of onto each other's outputs.
		baseline := snapshotCredentialMetadata(credentialIssuerMetadata)

		resolver := typemetadata.NewResolver(client.httpClient)
		client.resolveCredentialMetadataFromVct(ctx, credentialOffer, credentialIssuerMetadata, baseline, resolver)

		// After the VCT enrichment above, which can introduce logos (e.g. via
		// rendering.simple.logo) that weren't in the issuer document.
		client.downloadLogos(ctx, credentialOffer, credentialIssuerMetadata, locale)

		// Everything looks in order; handle the session by starting the Authorization flow (e.g. show UI to user, obtain authorization, etc)
		err = client.handleCredentialOffer(ctx, sessionId, credentialOffer, credentialIssuerMetadata, baseline, resolver, redirectUri, knownTransactionCode, locale, handler)

		if err != nil {
			handleFailure(handler, "failed to handle credential offer: %v", err)
		}
	}()
}

func (client *Client) handleCredentialOffer(
	ctx context.Context,
	sessionId int,
	credentialOffer *CredentialOffer,
	credentialIssuerMetadata *metadata.CredentialIssuerMetadata,
	originalCredentialMetadata map[string]*metadata.CredentialMetadata,
	vctResolver *typemetadata.Resolver,
	redirectUri string,
	knownTransactionCode string,
	locale string,
	handler Handler,
) error {
	requestorInfo := client.convertToTrustedParty(credentialIssuerMetadata, locale)
	creds, err := client.convertToCredentialInfoList(credentialOffer.CredentialConfigurationIds, credentialIssuerMetadata, requestorInfo.Name, locale)
	if err != nil {
		return fmt.Errorf("failed to convert credential info list: %v", err)
	}

	client.currentSession = &session{
		ctx:                        ctx,
		id:                         sessionId,
		credentialOffer:            credentialOffer,
		credentialIssuerMetadata:   credentialIssuerMetadata,
		requestorInfo:              requestorInfo,
		credentials:                creds,
		handler:                    handler,
		httpClient:                 client.httpClient,
		holderVerifier:             client.holderVerifier,
		storage:                    client.Configuration.Storage,
		formats:                    client.formats,
		vctResolver:                vctResolver,
		allowInsecureHttp:          client.allowInsecureHttp,
		originalCredentialMetadata: originalCredentialMetadata,
		locale:                     locale,
		redirectUri:                redirectUri,
		clientAttester:             client.clientAttester,
		knownTransactionCode:       knownTransactionCode,
	}
	defer func() {
		client.currentSession = nil
	}()

	client.currentSession.perform()
	return nil
}

func (client *Client) validateCredentialOfferEndpointAndObtainCredentialOfferParameters(credentialEndpointUrl string) (string, error) {
	parsedUrl, err := url.Parse(credentialEndpointUrl)
	if err != nil {
		return "", fmt.Errorf("failed to parse credential endpoint URI: %v", err)
	}

	// Find out if the Credential Offer is a URI pointing to the Offer parameters (in case of larger payloads), or the parameters itself
	credentialOffer := parsedUrl.Query().Get("credential_offer")
	credentialOfferUri := parsedUrl.Query().Get("credential_offer_uri")

	if credentialOffer == "" && credentialOfferUri == "" {
		return "", fmt.Errorf("no credential_offer or credential_offer_uri parameter found in credential offer")
	} else if credentialOffer != "" && credentialOfferUri != "" {
		return "", fmt.Errorf("both credential_offer and credential_offer_uri parameters found in credential offer, only one is allowed")
	} else if credentialOfferUri != "" {
		// Perform HTTP GET on the URI to obtain the Credential Offer parameters
		response, err := client.httpClient.Get(credentialOfferUri)
		if err != nil {
			return "", fmt.Errorf("failed to get credential offer from URI: %v", err)
		}
		defer func() {
			if closeErr := response.Body.Close(); closeErr != nil {
				eudi.Logger.Warnf("failed to close credential offer response body: %v", closeErr)
			}
		}()

		if response.StatusCode != http.StatusOK {
			return "", errors.New("credential offer not found or expired")
		}

		credentialOfferBytes, err := io.ReadAll(response.Body)
		if err != nil {
			return "", fmt.Errorf("failed to read credential offer response body: %v", err)
		}
		credentialOffer = string(credentialOfferBytes)
	}

	return credentialOffer, nil
}

const (
	// ageVerificationScheme is the EU age verification profile's own scheme for a
	// credential offer (Annex A).
	ageVerificationScheme  = "av-vci"
	ageVerificationDoctype = "eu.europa.ec.av.1"
)

// validateAgeVerificationOffer refuses an av-vci:// link that offers anything but
// proof of age. Offers under any other scheme pass.
func validateAgeVerificationOffer(offerUrl string, offer *CredentialOffer, issuerMetadata *metadata.CredentialIssuerMetadata) error {
	parsedUrl, err := url.Parse(offerUrl)
	if err != nil {
		return fmt.Errorf("failed to parse credential offer link: %w", err)
	}
	if parsedUrl.Scheme != ageVerificationScheme {
		return nil
	}
	for _, id := range offer.CredentialConfigurationIds {
		if doctype := issuerMetadata.CredentialConfigurationsSupported[id].Doctype; doctype != ageVerificationDoctype {
			return fmt.Errorf("an %s link may only offer %s, but %q has doctype %q", ageVerificationScheme, ageVerificationDoctype, id, doctype)
		}
	}
	return nil
}

func (client *Client) ParseAndValidateCredentialOffer(credentialOfferJson string) (*CredentialOffer, error) {
	var credentialOffer CredentialOffer
	err := json.Unmarshal([]byte(credentialOfferJson), &credentialOffer)

	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential offer: %v", err)
	}

	// Validate the Credential Issuer
	parsedCredentialIssuerUri, err := url.Parse(credentialOffer.CredentialIssuer)
	if err != nil {
		return nil, fmt.Errorf("failed to parse credential issuer URI: %v", err)
	}

	if !client.allowInsecureHttp && parsedCredentialIssuerUri.Scheme != "https" {
		return nil, fmt.Errorf("credential issuer URI (%s) is not HTTPS", credentialOffer.CredentialIssuer)
	}

	if parsedCredentialIssuerUri.RawQuery != "" || parsedCredentialIssuerUri.Fragment != "" {
		return nil, fmt.Errorf("credential issuer URI contains query or fragment, which is not allowed")
	}

	// Validate that at least one Credential Configuration ID is present
	if len(credentialOffer.CredentialConfigurationIds) == 0 {
		return nil, fmt.Errorf("no credential_configuration_ids found in credential offer")
	}

	// Validate all requested Credential Configuration IDs are unique
	if !metadata.IsUniqueStrings(credentialOffer.CredentialConfigurationIds, true) {
		return nil, fmt.Errorf("credential_configuration_ids in credential offer are not unique")
	}

	// grants is OPTIONAL per OID4VCI v1.0 § 4.1.1, so an absent, null or empty
	// member is not a validation error: the grant type is then derived from the
	// authorization server metadata in configureIssuerSettings, which is the
	// first point where that metadata is available.

	return &credentialOffer, nil
}

func (client *Client) GetAndVerifyCredentialIssuerMetadata(credentialOffer *CredentialOffer) (*metadata.CredentialIssuerMetadata, error) {
	parsedCredentialIssuerUri, err := url.Parse(credentialOffer.CredentialIssuer)
	if err != nil {
		return nil, fmt.Errorf("failed to parse credential issuer URI: %v", err)
	}

	credentialIssuerMetadataUrl := constructCredentialIssuerMetadataUrl(*parsedCredentialIssuerUri)

	req, err := http.NewRequest("GET", credentialIssuerMetadataUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request for credential issuer metadata: %v", err)
	}

	eudi.Logger.Infof("Fetching Credential Issuer metadata from %s", credentialIssuerMetadataUrl)

	// Explicitly ask for JSON response, so we do not get signed JWT metadata response
	req.Header.Set("Accept", "application/json")

	// TODO: set Accept-Language as per user/app preference

	response, err := client.httpClient.Do(req)

	// TODO: add caching of metadata response (Cache-Control and Expires headers) ?
	if err != nil {
		return nil, fmt.Errorf("failed to get credential issuer metadata from: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		// Retry on a different (non-compliant) well-known URL for Credential Issuer metadata
		eudi.Logger.Infof("Fetching Credential Issuer metadata from %s", credentialOffer.CredentialIssuer+"/.well-known/openid-credential-issuer")
		response, err = client.httpClient.Get(credentialOffer.CredentialIssuer + "/.well-known/openid-credential-issuer")
		if err != nil {
			return nil, fmt.Errorf("failed to get credential issuer metadata: server returned status code %d", response.StatusCode)
		}
	}

	// TODO: handle charset in Content-Type header ?
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		return nil, fmt.Errorf("failed to get credential issuer metadata: server returned unexpected Content-Type %s", response.Header.Get("Content-Type"))
	}

	credentialIssuerMetadataBytes, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read credential issuer metadata response body: %v", err)
	}

	var credentialIssuerMetadata metadata.CredentialIssuerMetadata
	err = json.Unmarshal(credentialIssuerMetadataBytes, &credentialIssuerMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential issuer metadata: %v", err)
	}

	// Validate the Credential Issuer metadata against the spec
	validator := CredentialIssuerMetadataValidator{
		allowInsecureHttp: client.allowInsecureHttp,
	}
	err = validator.Verify(credentialIssuerMetadata)
	if err != nil {
		return nil, fmt.Errorf("failed to validate credential issuer metadata: %v", err)
	}

	// Validate the metadata against the offered credentials in the Credential Offer
	// This way, any unsupported credential configurations will be filtered and don't raise a validation error
	err = validator.ValidateAgainstCredentialOffer(&credentialIssuerMetadata, credentialOffer)
	if err != nil {
		return nil, fmt.Errorf("failed to validate credential issuer metadata against credential offer: %v", err)
	}

	return &credentialIssuerMetadata, nil
}

// Dismiss only logs: it does not stop the issuance it claims to stop, and reports
// no terminal state. client/session_handler.go's dismissal backstop reports
// Dismissed on its behalf, and finish there deliberately lets the later Success
// through, because issuance runs on and stores the credential regardless.
//
// TODO: actually cancel. Unlike openid4vp this cannot be one channel send — the
// session parks at three separate channels and spends long stretches in HTTP
// round trips, so it needs a context threaded through the grant handlers plus a
// decision on what a mid-flight dismissal does with credentials already fetched.
func (client *Client) Dismiss() {
	eudi.Logger.Info("openid4vci: session dismissed")
}

func constructCredentialIssuerMetadataUrl(credentialIssuer url.URL) string {
	url := &url.URL{
		Scheme: credentialIssuer.Scheme,
		Host:   credentialIssuer.Host,
		Path:   path.Join("/.well-known/openid-credential-issuer", credentialIssuer.Path), // In case the Credential Issuer has multiple tenants, make sure to include the path
	}
	return url.String()
}

func (client *Client) convertToCredentialInfoList(
	requestedCredentialConfigs []string,
	credentialIssuerMetadata *metadata.CredentialIssuerMetadata,
	issuerName string,
	locale string,
) ([]*clientmodels.CredentialDescriptor, error) {
	result := make([]*clientmodels.CredentialDescriptor, 0, len(requestedCredentialConfigs))
	for _, configID := range requestedCredentialConfigs {
		if config, ok := credentialIssuerMetadata.CredentialConfigurationsSupported[configID]; ok {
			if config.Format != metadata.CredentialFormatIdentifier_SdJwtVc &&
				config.Format != metadata.CredentialFormatIdentifier_SdJwtVcdm &&
				config.Format != metadata.CredentialFormatIdentifier_MsoMdoc {
				continue
			}

			// Credential metadata is optional in the issuer metadata
			// TODO: we might be able to get it from the /.well-known/jwt-vc-issuer endpoint
			if config.CredentialMetadata == nil {
				return nil, nil
			}

			displays := metadata.ToTranslateableList(config.CredentialMetadata.Display)
			name := clientmodels.Resolve(metadata.ConvertDisplayToTranslatedString(displays), locale)

			credentialLogoManager := client.Configuration.Storage.FileSystem().Credentials().ImageManager()
			image := services.LoadResolvedLogo(credentialLogoManager,
				metadata.LogoURIsByLanguage(config.CredentialMetadata.Display), locale)

			result = append(result, &clientmodels.CredentialDescriptor{
				CredentialId: credentialConfigurationTypeIdentity(config),
				Name:         name,
				Issuer: clientmodels.TrustedParty{
					Name: issuerName,
				},
				Attributes: convertClaimsToAttributes(config.CredentialMetadata.Claims, locale),
				Image:      image,
				Format:     clientmodels.CredentialFormat(config.Format),
			})
		}
	}
	return result, nil
}

// credentialConfigurationTypeIdentity returns the credential type identity a
// configuration advertises: the `vct` for an IETF SD-JWT VC, or the
// @context+type composite for an SD-JWT-secured VCDM credential. This is
// display-only: after issuance the verified credential's own type claims are
// authoritative (see buildOfferedCredentials).
func credentialConfigurationTypeIdentity(config metadata.CredentialConfiguration) string {
	if config.VerifiableCredentialType != "" {
		return config.VerifiableCredentialType
	}
	if config.CredentialDefinition != nil {
		return vcdm.TypeIdentity(config.CredentialDefinition.Context, config.CredentialDefinition.Type)
	}
	return ""
}

func convertClaimsToAttributes(claims []metadata.ClaimsDescription, locale string) []clientmodels.Attribute {
	attrs := []clientmodels.Attribute{}
	for _, claim := range claims {
		displays := metadata.ToTranslateableList(claim.Display)
		displayName := clientmodels.ResolvePtr(metadata.ConvertDisplayToTranslatedString(displays), locale)

		attrs = append(attrs, clientmodels.Attribute{
			ClaimPath:   claim.Path,
			DisplayName: displayName,
		})
	}
	return attrs
}

func (client *Client) convertToTrustedParty(credentialIssuerMetadata *metadata.CredentialIssuerMetadata, locale string) *clientmodels.TrustedParty {
	// TODO: we need to use the signed metadata here, so we can get the requestor data from our certificate (at least, everything that is missing in the metadata)
	displays := metadata.ToTranslateableList(credentialIssuerMetadata.Display)

	issuerLogoManager := client.Configuration.Storage.FileSystem().Issuers().ImageManager()
	issuerImage := services.LoadResolvedLogo(issuerLogoManager,
		metadata.LogoURIsByLanguage(credentialIssuerMetadata.Display), locale)

	return &clientmodels.TrustedParty{
		Id:    credentialIssuerMetadata.CredentialIssuer,
		Name:  clientmodels.Resolve(metadata.ConvertDisplayToTranslatedString(displays), locale),
		Image: issuerImage,
		// Deliberately false, unlike the per-credential issuer elsewhere. This
		// party is built from the issuer's metadata document, which is fetched over
		// TLS and is not signed: nothing binds this name or logo to the document
		// signer whose certificate the credentials are checked against. Saying
		// "verified" here would vouch for branding the wallet has not
		// authenticated. The TODO above is what would change that.
		Verified: false,
	}
}

func handleFailure(handler Handler, message string, fmtArgs ...any) {
	eudi.Logger.Errorf(message, fmtArgs...)
	handler.Failure(&clientmodels.SessionError{
		WrappedError: fmt.Sprintf(message, fmtArgs...),
	})
}

// recoverSessionPanic reports a panic on the session goroutine as a session
// failure. It has to be deferred from the goroutine's own function body, since
// recover only sees panics of the goroutine it runs on.
func recoverSessionPanic(handler Handler) {
	e := recover()
	if e == nil {
		return
	}

	stack := string(debug.Stack())
	eudi.Logger.Errorf("recovering from panic: %v\nstack trace:\n%v", e, stack)
	message := fmt.Sprintf("openid4vci session panicked: %v", e)
	handler.Failure(&clientmodels.SessionError{
		// Same shape the legacy irmaclient session uses for a recovered panic:
		// error type irma.ErrorPanic (the string "panic"), and the message
		// followed by the stack in Info (irma/irmaclient/session.go). Info is
		// filled as well as Stack so the app's panic screen shows the same detail
		// for both paths, whichever of the two fields it reads.
		ErrorType:    "panic",
		WrappedError: message,
		Info:         message + "\n\n" + stack,
		Stack:        stack,
	})
}

// snapshotCredentialMetadata captures the VCI-advertised
// credential_metadata pointer for each configuration so a later VCT
// merge can recover the pre-merge baseline. The values are pointer
// copies — VCT resolution replaces the live map entry's pointer with a
// new CredentialMetadata, leaving the snapshotted pointer untouched.
func snapshotCredentialMetadata(issuerMetadata *metadata.CredentialIssuerMetadata) map[string]*metadata.CredentialMetadata {
	snapshot := make(map[string]*metadata.CredentialMetadata, len(issuerMetadata.CredentialConfigurationsSupported))
	for configID, config := range issuerMetadata.CredentialConfigurationsSupported {
		snapshot[configID] = config.CredentialMetadata
	}
	return snapshot
}

// resolveCredentialMetadataFromVct fetches SD-JWT VC type metadata for each
// offered credential configuration whose vct value is an absolute HTTPS URL
// (or HTTP when allowInsecureHttp is set). On success, the config's
// CredentialMetadata is replaced with Merge(resolved, baseline[configID]) —
// VCT translations win per OID4VCI v1.0 § 12.2.4 while VCI fills the
// locales VCT does not cover. On any failure (URL not fetchable, network
// error, parse error, extends cycle, extends-integrity mismatch, depth
// overflow), the existing CredentialMetadata is left as-is so consumers
// fall back to the issuer metadata's credential_metadata.
func (client *Client) resolveCredentialMetadataFromVct(
	ctx context.Context,
	offer *CredentialOffer,
	issuerMetadata *metadata.CredentialIssuerMetadata,
	baseline map[string]*metadata.CredentialMetadata,
	resolver *typemetadata.Resolver,
) {
	for _, configID := range offer.CredentialConfigurationIds {
		config, ok := issuerMetadata.CredentialConfigurationsSupported[configID]
		if !ok {
			continue
		}
		// VCT type metadata only exists for the IETF SD-JWT VC data model.
		if config.Format != metadata.CredentialFormatIdentifier_SdJwtVc {
			continue
		}
		// vct can legally be a non-URL string identifier; if so, there's
		// nothing to fetch — silently leave CredentialMetadata alone.
		if !vctLooksFetchable(config.VerifiableCredentialType, client.allowInsecureHttp) {
			continue
		}

		resolved, err := resolver.Resolve(ctx, config.VerifiableCredentialType, client.allowInsecureHttp)
		if err != nil {
			eudi.Logger.Infof("vct type metadata resolution failed for %q (vct=%q): %v; falling back to credential_metadata", configID, config.VerifiableCredentialType, err)
			continue
		}

		merged := Merge(resolved, baseline[configID])
		config.CredentialMetadata = &merged
		issuerMetadata.CredentialConfigurationsSupported[configID] = config
	}
}

// downloadLogos caches the issuer logo and, for each offered credential
// configuration, the credential logo that resolves for the given locale. Call
// it after resolveCredentialMetadataFromVct so VCT-derived logos (e.g. from
// rendering.simple.logo) are picked up too. Logos for other languages are
// fetched lazily by the backfill sweep when the locale changes.
func (client *Client) downloadLogos(
	ctx context.Context,
	offer *CredentialOffer,
	issuerMetadata *metadata.CredentialIssuerMetadata,
	locale string,
) {
	fs := client.Configuration.Storage.FileSystem()
	fetcher := services.ImageFetcher{HTTPClient: client.httpClient, AllowInsecureHTTP: client.allowInsecureHttp}
	fetcher.FetchIfMissing(ctx, fs.Issuers().ImageManager(),
		clientmodels.Resolve(metadata.LogoURIsByLanguage(issuerMetadata.Display), locale))

	for _, configID := range offer.CredentialConfigurationIds {
		config, ok := issuerMetadata.CredentialConfigurationsSupported[configID]
		if !ok || config.CredentialMetadata == nil {
			continue
		}
		fetcher.FetchIfMissing(ctx, fs.Credentials().ImageManager(),
			clientmodels.Resolve(metadata.LogoURIsByLanguage(config.CredentialMetadata.Display), locale))
	}
}

// vctLooksFetchable returns true if vct uses a scheme this wallet will attempt
// to fetch. Avoids spurious Resolve() error logs for non-URL vct identifiers.
func vctLooksFetchable(vct string, allowInsecureHttp bool) bool {
	if strings.HasPrefix(vct, "https://") {
		return true
	}
	if allowInsecureHttp && strings.HasPrefix(vct, "http://") {
		return true
	}
	return false
}
