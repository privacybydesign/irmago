package openid4vci

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/credentials/proofs"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc/typemetadata"
	"github.com/privacybydesign/irmago/eudi/internal/httpext"
	eudi_jwt "github.com/privacybydesign/irmago/eudi/jwt"
	"github.com/privacybydesign/irmago/eudi/metadata"
	"github.com/privacybydesign/irmago/eudi/oauth2"
	"github.com/privacybydesign/irmago/eudi/services"
	"github.com/privacybydesign/irmago/eudi/storage"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"gorm.io/datatypes"
)

type session struct {
	// ctx is the session's context, which the key binders need when minting
	// holder keys takes asking the user something first.
	ctx                      context.Context
	id                       int
	credentialOffer          *CredentialOffer
	credentialIssuerMetadata *metadata.CredentialIssuerMetadata
	requestorInfo            *clientmodels.TrustedParty
	credentials              []*clientmodels.CredentialDescriptor
	httpClient               *http.Client
	handler                  Handler
	storage                  storage.Storage
	holderVerifier           *sdjwtvc.HolderVerificationProcessor

	// knownTransactionCode is used when the issuer asks for a transaction code;
	// empty when the user has to enter it.
	knownTransactionCode string

	// formats is the per-format registry: parser, key binder and store per
	// credential format, looked up by the credential configuration's format.
	formats services.CredentialFormats

	// vctResolver provides cached raw bytes of fetched SD-JWT VC type
	// metadata documents so the post-issuance integrity check (verifyVctIntegrity)
	// can hash them against vct#integrity claims on issued JWTs.
	vctResolver *typemetadata.Resolver

	// allowInsecureHttp mirrors the client setting so post-issuance VCT
	// resolution can fall back to http:// URLs in test/dev mode.
	allowInsecureHttp bool

	// originalCredentialMetadata snapshots the VCI-advertised
	// credential_metadata for each offered credential configuration before
	// any VCT-driven merge mutates the live issuer-metadata tree. Both the
	// pre-issuance and post-issuance VCT merges read from this map, so the
	// post-issuance pass always merges its (authoritative) VCT against the
	// immutable VCI baseline rather than against the pre-issuance pass's
	// output — that pass may have used a different (or stale) VCT.
	originalCredentialMetadata map[string]*metadata.CredentialMetadata

	// locale is the wallet locale snapshotted at flow start; an in-flight
	// session keeps resolving text and logos with it even when the app
	// changes language mid-flow.
	locale string

	redirectUri string

	issuerSettings openid4vciSessionIssuerSettings

	// dpop binds this session's access token to a key of its own, when the
	// authorization server supports DPoP; nil otherwise. See oauth2.DPoP for
	// why the key is a fresh software key per session.
	dpop *oauth2.DPoP
	// accessTokenType is the token_type of the session's access token, which
	// decides how the credential endpoint is presented with it.
	accessTokenType string

	// clientAttester gets the wallet instance attestation, and
	// clientAttestation holds it once the session has one.
	clientAttester    ClientAttester
	clientAttestation *clientAttestation
}

// openid4vciSessionIssuerSettings contains all settings related to the Credential Issuer and Credential Offer that are required to perform the session, extracted from the Credential Offer and Credential Issuer metadata
type openid4vciSessionIssuerSettings struct {
	grantType                   Grant
	authorizationServer         string
	authorizationServerMetadata *oauth2.AuthorizationServerMetadata

	// useClientAttestation: the session authenticates to the authorization
	// server with a wallet instance attestation.
	useClientAttestation bool

	useCredentialRequestEncryption        bool
	credentialRequestContentEncryptionAlg *jwa.ContentEncryptionAlgorithm
	credentialRequestEncryptionKey        *jwk.Key
}

// maxBatchInstances bounds how many instances of one credential this wallet will
// ask for in a single issuance, whatever the issuer's ceiling is.
//
// Thirty, following the EU Age Verification Blueprint: "It is recommended that
// each batch consist of thirty (30) attestations." A recommendation rather than a
// requirement — unlike the accompanying "An Age Verification App SHALL use a
// Proof of Age attestation only once and then remove it from the batch", which is
// what makes a batch necessary in the first place. Paired with the profile's
// three-month maximum validity, thirty is about one presentation every three
// days.
//
// It has to be the wallet's number rather than the issuer's, because the cost is
// the wallet's: every instance is a keypair generated and stored on the device,
// and once issuance mints in hardware, a Secure Enclave or StrongBox operation
// each. The EUDI reference issuer advertises 100, which is its ceiling and not a
// demand; taking it literally meant a hundred enclave keygens in one issuance,
// and an issuer advertising an implausible ceiling could ask for arbitrarily many
// — a denial of service at issuance from a party the wallet trusts for credential
// content and not for arithmetic.
//
// Raising it does not buy more privacy. The batch defeats collusion between
// relying parties, and it does that per presentation rather than per batch; a
// bigger batch only means refilling less often, which the issuer sees either way.
// What the number has to cover is the presentations expected before the next
// renewal.
const maxBatchInstances uint = 30

// batchInstancesToRequest decides how many instances to ask for, given what the
// issuer's metadata advertises.
//
// batch_size is the issuer's *maximum* — the largest `proofs` array it will
// accept in a Credential Request — and not an instruction to fill it. Requesting
// fewer is ordinary, which is what makes taking the minimum both safe and
// correct; treating the advertised value as the count meant always minting the
// most any issuer would allow.
//
// A zero or one advertised value yields one instance, matching the non-batch
// case. Metadata validation already refuses batch_size <= 1 outright, so that is
// belt-and-braces rather than a second policy.
func batchInstancesToRequest(advertised uint) uint {
	if advertised < 1 {
		return 1
	}
	return min(advertised, maxBatchInstances)
}

// sessionCredentialRequestPreferences contains wallet-based preferences related to the credential that will be requested
// We define this struct, so that we apply logic to the credential metadata, and choose the preferences from the available options, in case multiple options are offered by the issuer metadata (e.g. multiple supported encryption algorithms, or multiple supported key binding methods)
type sessionCredentialRequestPreferences struct {
	cryptographicBindingMethod *proofs.CryptographicBindingMethod
	proofSigningAlg            jwa.SignatureAlgorithm
	// proofType is the proof type the request sends.
	proofType metadata.ProofTypeIdentifier
	// keyAttestation is the issuer's key attestation requirement for that
	// proof type, nil when no key attestation is sent.
	keyAttestation *metadata.KeyAttestationRequirement
}

func (s *session) perform() {
	// TODO: validate all session properties are correctly set

	// Determine all settings for the session based on the Credential Offer and Credential Issuer metadata
	err := s.configureIssuerSettings()
	if err != nil {
		s.handler.Failure(&clientmodels.SessionError{
			WrappedError: fmt.Sprintf("could not configure the session: %v", err),
		})
		return
	}

	// Before the user is asked anything: can the keys be attested the way the
	// issuer requires?
	if err := s.checkKeyAttestations(); err != nil {
		s.handler.Failure(&clientmodels.SessionError{
			WrappedError: fmt.Sprintf("could not configure the session: %v", err),
		})
		return
	}

	// Based on the grant type, perform the appropriate flow
	var grantHandler GrantHandler
	switch s.issuerSettings.grantType.GetGrantType() {
	case GrantType_AuthorizationCode:
		grantHandler = &AuthorizationCodeFlowHandler{
			httpClient: s.httpClient,
			dpop:       s.dpop,
		}
	case GrantType_PreAuthorizedCode:
		grantHandler = &PreAuthorizedCodeFlowHandler{}
	default:
		s.handler.Failure(&clientmodels.SessionError{
			ErrorType:    "invalidRequest",
			WrappedError: "unsupported grant_type",
		})
		return
	}

	// Await permission and access token
	permission, err := grantHandler.HandleGrant(s)
	if err != nil {
		s.handler.Failure(&clientmodels.SessionError{
			WrappedError: fmt.Sprintf("could not continue issuance session: %v", err),
		})
		return
	}

	// Check if permission was granted
	if permission == nil || !permission.PermissionGranted() {
		s.handler.Cancelled()
		return
	}

	// Fetch and verify credentials (but do not store yet).
	s.accessTokenType = permission.GetTokenType()
	fetched, err := s.obtainCredentials(permission.GetAccessToken())
	if err != nil {
		eudi.Logger.Infof("error obtaining credentials: %v", err)
		s.handler.Failure(&clientmodels.SessionError{
			WrappedError: err.Error(),
		})
		return
	}

	// Resolve SD-JWT VC type metadata using each verified JWT's actual `vct`
	// claim. Catches issuers whose well-known document advertises a non-URL
	// `vct` (e.g. veramo's "unknown" placeholder) but whose issued credentials
	// still carry a fetchable VCT URL. Must run before verifyVctIntegrity so
	// the integrity check has a cached document to hash against, and before
	// buildOfferedCredentials so the user-facing display reflects the
	// VCT-derived view.
	if err := s.enrichMetadataFromFetchedVct(context.Background(), fetched); err != nil {
		for _, fc := range fetched {
			fc.cleanupKeys()
		}
		s.handler.Failure(&clientmodels.SessionError{
			ErrorType:    "integrity_failed",
			WrappedError: err.Error(),
		})
		return
	}

	// Verify vct#integrity claims (post-issuance trust hardening) before
	// showing the credential to the user. A failed integrity check is treated
	// as an active deception signal and rejects the credential outright; see
	// verifyVctIntegrity for the absence/algorithm/mismatch policy.
	if err := s.verifyVctIntegrity(fetched); err != nil {
		for _, fc := range fetched {
			fc.cleanupKeys()
		}
		s.handler.Failure(&clientmodels.SessionError{
			ErrorType:    "integrity_failed",
			WrappedError: err.Error(),
		})
		return
	}

	// Download the credentials' own images for the permission screen.
	s.fetchDocumentImages(fetched)

	// Build offered credentials with actual attribute values from the verified SD-JWTs.
	offeredCredentials := s.buildOfferedCredentials(fetched)

	// Ask user for permission to add the offered credentials to the wallet.
	permissionChannel := make(chan bool, 1)
	s.handler.RequestPermission(
		offeredCredentials,
		s.requestorInfo,
		PermissionHandler(func(proceed bool) {
			permissionChannel <- proceed
		}),
	)

	permissionGranted := <-permissionChannel
	if !permissionGranted {
		for _, fc := range fetched {
			fc.cleanupKeys()
		}
		s.handler.Cancelled()
		return
	}

	// Permission granted — store the fetched credentials.
	if err := s.storeCredentials(fetched); err != nil {
		s.handler.Failure(&clientmodels.SessionError{
			WrappedError: fmt.Sprintf("could not store credentials: %v", err),
		})
		return
	}

	s.handler.Success("openid4vci session completed", offeredCredentials)
}

// fetchedCredential holds the result of fetching and verifying credentials
// for a single credential configuration, before they are stored. A batch is
// homogeneous: all instances are copies of one logical credential, parsed by
// the configuration's format.
type fetchedCredential struct {
	credentialConfigurationId      string
	parsedCredentials              []*services.ParsedCredential
	requireCryptographicKeyBinding bool
	publicKeyIdentifiers           []models.PublicHolderBindingKey
	// support is the format bundle the credentials were obtained with: its Keys
	// minted publicKeyIdentifiers and roll them back, its Store persists them.
	support services.CredentialFormatSupport
}

// sdJwtVcsOf extracts the SdJwtVc field from every parsed credential that
// has one set, skipping formats (e.g. mso_mdoc) that don't. Used by the
// VCT-specific code paths (enrichMetadataFromFetchedVct, verifyVctIntegrity)
// that have no equivalent concept for other formats.
func sdJwtVcsOf(parsed []*services.ParsedCredential) []*sdjwtvc.VerifiedSdJwtVc {
	result := make([]*sdjwtvc.VerifiedSdJwtVc, 0, len(parsed))
	for _, p := range parsed {
		if p.SdJwtVc != nil {
			result = append(result, p.SdJwtVc)
		}
	}
	return result
}

func (fc *fetchedCredential) cleanupKeys() {
	if fc.requireCryptographicKeyBinding {
		removeHolderKeys(fc.support, fc.publicKeyIdentifiers)
	}
}

// removeHolderKeys deletes holder binding keys minted for a credential the
// wallet does not keep.
func removeHolderKeys(support services.CredentialFormatSupport, keys []models.PublicHolderBindingKey) {
	if len(keys) == 0 || support.Keys == nil {
		return
	}
	keyIds := make([]datatypes.UUID, len(keys))
	for i, key := range keys {
		keyIds[i] = key.ID
	}
	if err := support.Keys.RemoveKeys(keyIds); err != nil {
		eudi.Logger.Warnf("failed to remove holder binding keys: %v", err)
	}
}

func (s *session) obtainCredentials(accessToken string) ([]*fetchedCredential, error) {
	var cNonce *string
	if s.credentialIssuerMetadata.NonceEndpoint != "" {
		cNonceValue, err := s.requestNonce()
		if err != nil {
			return nil, err
		}
		cNonce = &cNonceValue
	}

	// TODO: handle in parallel
	var result []*fetchedCredential
	for _, credentialConfigurationId := range s.credentialOffer.CredentialConfigurationIds {
		fc, err := s.obtainCredential(credentialConfigurationId, cNonce, accessToken)
		if err != nil {
			for _, prev := range result {
				prev.cleanupKeys()
			}
			return nil, fmt.Errorf("could not obtain credential %q: %v", credentialConfigurationId, err)
		}
		result = append(result, fc)
	}
	return result, nil
}

// enrichMetadataFromFetchedVct resolves SD-JWT VC type metadata using the vct
// claim of each verified SD-JWT and replaces config.CredentialMetadata with
// Merge(resolved, baseline). The JWT's vct claim is authoritative (it is
// what was signed into the credential), so we always trust it as the
// type-metadata source even when the issuer's well-known document carries
// a non-URL placeholder (e.g. veramo's "unknown"). Per-URL resolution is
// cached by the resolver, so configurations already resolved at offer time
// are a no-op here.
//
// The baseline used for the merge is the VCI snapshot taken before any
// pre-issuance merge mutated the issuer metadata. This keeps the post-
// issuance merge from inheriting locales contributed by a stale pre-
// issuance VCT — the post-issuance VCT may legitimately disagree with it.
//
// Logos introduced by the type metadata (top-level display.logo or
// rendering.simple.logo) are downloaded inline so the logo lookup in
// buildOfferedCredentials finds them. Failures fall back silently to the
// existing credential_metadata.
func (s *session) enrichMetadataFromFetchedVct(ctx context.Context, fetched []*fetchedCredential) error {
	if s.vctResolver == nil {
		return nil
	}
	logoManager := s.storage.FileSystem().Credentials().ImageManager()
	for _, fc := range fetched {
		sdJwtVcs := sdJwtVcsOf(fc.parsedCredentials)
		if len(sdJwtVcs) == 0 {
			continue
		}
		vctURL := sdJwtVcs[0].IssuerSignedJwtPayload.VerifiableCredentialType
		// Within a single credential configuration, every issued VC must
		// declare the same vct. Heterogeneous vcts in one batch would mean
		// we resolve only [0]'s metadata, then verifyVctIntegrity later
		// fails for [1..n] with a confusing "no type metadata was fetched"
		// — better to reject the whole session up front.
		for i, vc := range sdJwtVcs[1:] {
			if vc.IssuerSignedJwtPayload.VerifiableCredentialType != vctURL {
				return fmt.Errorf(
					"credential %q batch is heterogeneous: vc[0].vct=%q vs vc[%d].vct=%q",
					fc.credentialConfigurationId, vctURL, i+1, vc.IssuerSignedJwtPayload.VerifiableCredentialType,
				)
			}
		}
		if !vctLooksFetchable(vctURL, s.allowInsecureHttp) {
			continue
		}
		config, ok := s.credentialIssuerMetadata.CredentialConfigurationsSupported[fc.credentialConfigurationId]
		if !ok {
			continue
		}
		resolved, err := s.vctResolver.Resolve(ctx, vctURL, s.allowInsecureHttp)
		if err != nil {
			eudi.Logger.Infof("post-issuance vct resolution failed for %q (config=%q): %v; falling back to credential_metadata", vctURL, fc.credentialConfigurationId, err)
			continue
		}
		merged := Merge(resolved, s.originalCredentialMetadata[fc.credentialConfigurationId])
		config.CredentialMetadata = &merged
		s.credentialIssuerMetadata.CredentialConfigurationsSupported[fc.credentialConfigurationId] = config

		uri := clientmodels.Resolve(metadata.LogoURIsByLanguage(merged.Display), s.locale)
		s.logoFetcher().FetchIfMissing(ctx, logoManager, uri)
	}
	return nil
}

// documentImagesBudget is how long the permission screen waits for images.
const documentImagesBudget = 10 * time.Second

// fetchDocumentImages downloads the images of each fetched credential's first
// instance. A failed download shows the metadata's logo or the URL instead,
// and the logo backfill tries it again.
func (s *session) fetchDocumentImages(fetched []*fetchedCredential) {
	ctx, cancel := context.WithTimeout(context.Background(), documentImagesBudget)
	defer cancel()
	credentialLogos := s.storage.FileSystem().Credentials().ImageManager()
	issuerLogos := s.storage.FileSystem().Issuers().ImageManager()
	for _, fc := range fetched {
		if len(fc.parsedCredentials) == 0 {
			continue
		}
		fc.parsedCredentials[0].Document().FetchImages(ctx, credentialLogos, issuerLogos, s.logoFetcher())
	}
}

// logoFetcher downloads logos as this session may.
func (s *session) logoFetcher() services.ImageFetcher {
	return services.ImageFetcher{HTTPClient: s.httpClient, AllowInsecureHTTP: s.allowInsecureHttp}
}

// verifyVctIntegrity checks each fetched credential's vct#integrity claim
// against the raw bytes of the type-metadata document fetched (and cached)
// pre-issuance. Policy (per Q6a-C):
//   - claim absent on the JWT → skip (baseline HTTPS trust)
//   - claim present but not a non-empty string → reject (issuer bug or
//     downgrade attempt; the claim has a defined string shape)
//   - claim present, no cached document → reject (the issuer asserted
//     integrity but we have nothing to verify against)
//   - claim present with unrecognized algorithm prefix → reject
//   - claim present with hash mismatch → reject
//   - claim present with matching hash → accept
//
// Verification is across all batches of all fetched credentials; any single
// failing batch fails the whole session.
func (s *session) verifyVctIntegrity(fetched []*fetchedCredential) error {
	if s.vctResolver == nil {
		// Defensive: if resolution wasn't wired (shouldn't happen in
		// production), skip — the existing HTTPS-trust baseline still
		// covers credential_metadata.
		return nil
	}
	for _, fc := range fetched {
		for _, vc := range sdJwtVcsOf(fc.parsedCredentials) {
			integrity, present, err := sdjwtvc.LookupVctIntegrityClaim(vc.ProcessedSdJwtPayload)
			if err != nil {
				return fmt.Errorf("vct#integrity on credential %q: %w", fc.credentialConfigurationId, err)
			}
			if !present {
				continue
			}
			rawBytes, ok := s.vctResolver.RawDocument(vc.IssuerSignedJwtPayload.VerifiableCredentialType)
			if !ok {
				return fmt.Errorf("vct#integrity present on credential %q but no type metadata was fetched for vct %q", fc.credentialConfigurationId, vc.IssuerSignedJwtPayload.VerifiableCredentialType)
			}
			if err := typemetadata.VerifyIntegrity(rawBytes, integrity); err != nil {
				return fmt.Errorf("vct#integrity verification failed for credential %q: %w", fc.credentialConfigurationId, err)
			}
		}
	}
	return nil
}

func (s *session) storeCredentials(fetched []*fetchedCredential) error {
	for _, fc := range fetched {
		err := fc.support.Store.Store(
			fc.parsedCredentials,
			fc.credentialConfigurationId,
			*s.credentialIssuerMetadata,
			fc.requireCryptographicKeyBinding,
			fc.publicKeyIdentifiers,
		)
		if err != nil {
			fc.cleanupKeys()
			return fmt.Errorf("failed to store credentials for %q: %v", fc.credentialConfigurationId, err)
		}
	}
	return nil
}

// buildOfferedCredentials creates Credential instances for the permission dialog
// by combining issuer metadata (display names, claim paths) with actual attribute
// values from the fetched and verified SD-JWT VCs.
func (s *session) buildOfferedCredentials(fetched []*fetchedCredential) []*clientmodels.Credential {
	result := make([]*clientmodels.Credential, 0, len(fetched))

	for _, fc := range fetched {
		config, ok := s.credentialIssuerMetadata.CredentialConfigurationsSupported[fc.credentialConfigurationId]
		if !ok || len(fc.parsedCredentials) == 0 {
			continue
		}

		// A credential whose configuration carries no display metadata at all is
		// still offered: it is shown with a fallback name (below) and no
		// attributes, rather than silently dropped from the permission screen
		// while it is nonetheless fetched and stored.
		var credentialDisplay metadata.CredentialDisplays
		claims := []metadata.ClaimsDescription{}
		if config.CredentialMetadata != nil {
			credentialDisplay = config.CredentialMetadata.Display
			claims = config.CredentialMetadata.Claims
		}

		// Use the first credential in the batch as source of attribute values.
		first := fc.parsedCredentials[0]
		attrs := first.Attributes(claims, s.locale, s.storage.FileSystem().Credentials().ImageManager())
		// The credential's own display wins over the metadata's.
		documentDisplay := first.Document().Display()

		displays := metadata.ToTranslateableList(credentialDisplay)
		names := metadata.ConvertDisplayToTranslatedString(displays)
		name := clientmodels.Resolve(names, s.locale)
		if documentName := clientmodels.Resolve(documentDisplay.CredentialNames, s.locale); documentName != "" {
			name = documentName
		}

		issuerDisplays := metadata.ToTranslateableList(s.credentialIssuerMetadata.Display)
		issuerName := clientmodels.Resolve(metadata.ConvertDisplayToTranslatedString(issuerDisplays), s.locale)
		if documentIssuerName := clientmodels.Resolve(documentDisplay.IssuerNames, s.locale); documentIssuerName != "" {
			issuerName = documentIssuerName
		}

		credentialLogoManager := s.storage.FileSystem().Credentials().ImageManager()
		image := services.LoadDocumentLogo(credentialLogoManager, documentDisplay.CredentialImage,
			metadata.LogoURIsByLanguage(credentialDisplay), s.locale)

		issuerLogoManager := s.storage.FileSystem().Issuers().ImageManager()
		issuerImage := services.LoadDocumentLogo(issuerLogoManager, documentDisplay.IssuerImage,
			metadata.LogoURIsByLanguage(s.credentialIssuerMetadata.Display), s.locale)

		// How many instances were actually obtained, not how many the issuer said it
		// would allow.
		//
		// This read the advertised batch_credential_issuance.batch_size, which is the
		// issuer's *ceiling* — the largest `proofs` array it will accept — and not
		// what this wallet asked for. batchInstancesToRequest caps a request at
		// maxBatchInstances, so against the EUDI reference issuer the permission
		// screen promised 100 instances and the credential list showed 30 the moment
		// it was stored, since storage records len(parsedCredentials). Reported on a
		// phone on 2026-08-26.
		//
		// Counting the fetched credentials is the same expression storage uses, so
		// the two cannot drift apart again.
		//
		// Left nil for a single instance, matching services.batchInstanceCountsRemaining,
		// which returns nil when BatchSize <= 1 because one instance is a reusable
		// credential with no count to spend down. Setting it unconditionally traded
		// one offer-versus-list disagreement for another: the screen would say 1
		// where the list says nil, and it broke the assertion that pins that rule
		// (openid4vci/sdjwtvc/pre-authorized/batch size 1 has nil remaining count).
		// The two conditions line up exactly, since storage records BatchSize as this
		// same len(parsedCredentials).
		instances := uint(len(fc.parsedCredentials))
		var batchSize *uint
		if instances > 1 {
			batchSize = &instances
		}

		issuanceDate, expiryDate := first.IssuedAt, first.ExpiresAt

		// The issued credential is authoritative for the credential id — it is
		// what was signed and what the stored batch is keyed by. Every format
		// parser populates ParsedCredential.VerifiableCredentialType with it:
		// the vct claim for dc+sd-jwt, the @context+type identity for
		// SD-JWT-secured VCDM, the docType out of the signed MSO for mso_mdoc.
		//
		// The issuer's well-known document is only a fallback, and a weak one.
		// For dc+sd-jwt it may carry a placeholder (e.g. veramo's "unknown"),
		// and an mso_mdoc configuration has no vct field at all to carry —
		// which is why reading it there yielded an empty id, leaving both the
		// permission dialog and the issuance log naming nothing.
		credentialId := credentialConfigurationTypeIdentity(config)
		if first.VerifiableCredentialType != "" {
			credentialId = first.VerifiableCredentialType
		}

		// Never offer a nameless credential: fall back to the credential id (the
		// vct) so the permission screen and the resulting card have a label.
		if name == "" {
			name = credentialId
		}

		cred := clientmodels.Credential{
			CredentialId: credentialId,
			Name:         name,
			Issuer: clientmodels.TrustedParty{
				Id:    s.credentialIssuerMetadata.CredentialIssuer,
				Name:  issuerName,
				Image: issuerImage,
				// These credentials have been fetched and verified — an issuer whose
				// signature or chain did not check out fails the session before this
				// is built — so the issuance log records an authenticated issuer
				// rather than leaving the flag at its zero value.
				Verified: true,
			},
			Image:                 image,
			CredentialInstanceIds: map[clientmodels.CredentialFormat]string{},
			BatchInstanceCountsRemaining: map[clientmodels.CredentialFormat]*uint{
				clientmodels.CredentialFormat(first.Format): batchSize,
			},
			Attributes:   attrs,
			IssuanceDate: issuanceDate,
			ExpiryDate:   expiryDate,
		}

		result = append(result, &cred)
	}
	return result
}

func (s *session) configureIssuerSettings() error {
	// Determine which grant-type to use. This can leave grantType nil: the
	// offer's grants member is OPTIONAL, and deriving the grant type from the
	// authorization server metadata has to wait until that metadata is fetched
	// below.
	grantType, err := selectOfferedGrant(s.credentialOffer.Grants)
	if err != nil {
		return err
	}
	s.issuerSettings.grantType = grantType

	// Determine authorization server to use and fetch its metadata
	authorizationServer, err := s.getAuthorizationServer()
	if err != nil {
		return fmt.Errorf("could not determine authorization server to use: %v", err)
	}
	asMetadata, err := oauth2.TryFetchAuthorizationServerMetadata(authorizationServer)
	if err != nil {
		return fmt.Errorf("could not fetch authorization server metadata: %v", err)
	}
	s.issuerSettings.authorizationServer = authorizationServer
	s.issuerSettings.authorizationServerMetadata = asMetadata

	if s.issuerSettings.grantType == nil {
		grantType, err := deriveGrantFromAuthorizationServerMetadata(asMetadata)
		if err != nil {
			return err
		}
		eudi.Logger.Infof("credential offer has no grants; using the %s grant type advertised by authorization server %s", grantType.GetGrantType(), authorizationServer)
		s.issuerSettings.grantType = grantType
	}

	// TODO: verify AS supports the required features and to extract endpoints

	if err := s.configureClientAttestation(); err != nil {
		return err
	}

	if asMetadata.SupportsDPoP() {
		s.dpop, err = oauth2.NewDPoP()
		if err != nil {
			return err
		}
	}

	// Determine if we need to use Credential Request Encryption
	s.issuerSettings.useCredentialRequestEncryption = false
	if s.credentialIssuerMetadata.CredentialRequestEncryption != nil {
		requestEncryption := *s.credentialIssuerMetadata.CredentialRequestEncryption

		if requestEncryption.EncryptionRequired {
			s.issuerSettings.useCredentialRequestEncryption = true

			// Determine which encryption algorithm to use: the first one the issuer
			// supports that is on the wallet's allow-list.
			for _, algName := range requestEncryption.EncValuesSupported {
				if alg, ok := eudi_jwt.LookupSupportedContentEncryptionAlgorithm(algName); ok {
					s.issuerSettings.credentialRequestContentEncryptionAlg = &alg
					break
				}
			}
			if s.issuerSettings.credentialRequestContentEncryptionAlg == nil {
				return fmt.Errorf("no supported encryption algorithm found for credential request encryption")
			}

			// Get a key from the JWKS to use for encryption: the first encryption key
			// whose alg is a key encryption algorithm on the wallet's allow-list.
			for i := 0; i < requestEncryption.Jwks.Len(); i++ {
				if key, found := requestEncryption.Jwks.Key(i); found {
					keyUsage, keyUsagePresent := key.KeyUsage()
					if !keyUsagePresent || keyUsage != "enc" {
						continue
					}
					keyAlg, keyAlgPresent := key.Algorithm()
					if !keyAlgPresent {
						continue
					}
					if _, ok := eudi_jwt.SupportedKeyEncryptionAlgorithm(keyAlg); !ok {
						continue
					}
					s.issuerSettings.credentialRequestEncryptionKey = &key
					break
				}
			}
			if s.issuerSettings.credentialRequestEncryptionKey == nil {
				return fmt.Errorf("no suitable key found in jwks for credential request encryption")
			}
		}
	}

	return nil
}

// selectOfferedGrant picks the grant to use from the offer's grants member,
// preferring the Pre-Authorized Code grant over the Authorization Code grant.
// It returns a nil grant when the offer names no grant type at all, in which
// case OID4VCI v1.0 § 4.1.1 requires the wallet to determine the grant type
// from the authorization server metadata instead. An offer that does name grant
// types, but only ones this wallet does not implement, is an error: the issuer
// stated which grants it is prepared to process for this offer.
func selectOfferedGrant(grants *Grants) (Grant, error) {
	if grants.IsEmpty() {
		return nil, nil
	}
	if grants.PreAuthorizedCodeGrant != nil {
		return grants.PreAuthorizedCodeGrant, nil
	}
	if grants.AuthorizationCodeGrant != nil {
		return grants.AuthorizationCodeGrant, nil
	}
	return nil, fmt.Errorf("no supported grant type found in credential offer, which only offers %s", strings.Join(grants.UnsupportedGrantTypes, ", "))
}

// deriveGrantFromAuthorizationServerMetadata determines the grant type to use
// for an offer without a grants member, which OID4VCI v1.0 § 4.1.1 requires the
// wallet to take from the authorization server metadata. Only the Authorization
// Code grant can be derived: the Pre-Authorized Code flow needs a
// pre-authorized_code, and that value exists only in the offer. The derived
// grant carries no issuer_state and no authorization_server hint, both of which
// are grant members and therefore also absent.
func deriveGrantFromAuthorizationServerMetadata(asMetadata *oauth2.AuthorizationServerMetadata) (Grant, error) {
	if !asMetadata.SupportsGrantType(oauth2.GrantTypeAuthorizationCode) {
		supported := "none"
		if len(asMetadata.GrantTypesSupported) > 0 {
			supported = strings.Join(asMetadata.GrantTypesSupported, ", ")
		}
		return nil, fmt.Errorf(
			"credential offer has no grants and the authorization server does not support the %s grant type, it supports %s",
			oauth2.GrantTypeAuthorizationCode,
			supported,
		)
	}
	return &AuthorizationCodeGrant{}, nil
}

func (s *session) getAuthorizationServer() (string, error) {
	if len(s.credentialIssuerMetadata.AuthorizationServers) == 0 {
		// Use the credential issuer as the authorization server if no authorization servers are listed in the metadata
		return s.credentialOffer.CredentialIssuer, nil
	} else {
		// The authorization_server hint is a grant member, so an offer without
		// grants gives none: fall back to the first advertised server, the same
		// way an offered grant without the hint does.
		var credentialOfferedAuthServer *string
		if s.issuerSettings.grantType != nil {
			credentialOfferedAuthServer = s.issuerSettings.grantType.GetAuthorizationServer()
		}

		// Try to match the authorization server from the offer to the metadata, or just pick the first one if no hint is given in the offer
		if credentialOfferedAuthServer == nil {
			return s.credentialIssuerMetadata.AuthorizationServers[0], nil
		}

		for _, authServer := range s.credentialIssuerMetadata.AuthorizationServers {
			if authServer == *credentialOfferedAuthServer {
				return authServer, nil
			}
		}
	}
	return "", fmt.Errorf("no valid authorization server found in credential issuer metadata")
}

// obtainCredential requests and verifies a credential for a given configuration
// ID without storing it. The caller stores via storeCredentials or cleans up via cleanupKeys.
func (s *session) obtainCredential(credentialConfigurationId string, cNonce *string, accessToken string) (*fetchedCredential, error) {
	if s.credentialIssuerMetadata.NonceEndpoint != "" && cNonce == nil {
		return nil, fmt.Errorf("credential request requires nonce but none was provided")
	}

	credentialConfig, ok := s.credentialIssuerMetadata.CredentialConfigurationsSupported[credentialConfigurationId]
	if !ok {
		return nil, fmt.Errorf("credential configuration %q not found in issuer metadata", credentialConfigurationId)
	}

	credentialConfigurationValidator := CredentialConfigurationValidator{}
	credentialRequestPreferences, err := credentialConfigurationValidator.ValidateAndGetSupportedFeatures(&credentialConfig)
	if err != nil {
		return nil, fmt.Errorf("credential configuration %q is not supported: %v", credentialConfigurationId, err)
	}

	requireCryptographicKeyBinding := credentialRequestPreferences.cryptographicBindingMethod != nil

	request := &CredentialRequest{
		CredentialConfigurationId: &credentialConfigurationId,
	}

	// Everything format-specific about this credential — how its keys are
	// minted, how it is verified, where it is stored — comes from one registry
	// entry, so the three cannot be wired for different formats.
	support, ok := s.formats[models.CredentialFormat(credentialConfig.Format)]
	if !ok {
		return nil, fmt.Errorf("no credential format registered for format %q", credentialConfig.Format)
	}

	var publicKeyIdentifiers []models.PublicHolderBindingKey
	obtained := false
	if requireCryptographicKeyBinding {
		num := uint(1)
		if s.credentialIssuerMetadata.BatchCredentialIssuance != nil {
			num = batchInstancesToRequest(s.credentialIssuerMetadata.BatchCredentialIssuance.BatchSize)
		}

		// The issuer should be equal to the client ID registered with the authorization server
		// TODO: omit the issuer, in case the access token being used, was obtained via Pre-Authorized Code flow
		issuer := YiviClientId
		proofBuilder := proofs.NewJwtProofBuilder(issuer, s.credentialIssuerMetadata.CredentialIssuer, credentialRequestPreferences.proofSigningAlg, cNonce, eudi_jwt.NewSystemClock(), *credentialRequestPreferences.cryptographicBindingMethod)

		var proofs []string
		var err error

		// A key attestation is only asked for when the issuer requires one
		// (checked before consent, in checkKeyAttestations): the wallet
		// provider signs it with a status index of its own, which it keeps
		// for a year.
		var attest *services.KeyAttestationOptions
		if credentialRequestPreferences.keyAttestation != nil {
			attest = &services.KeyAttestationOptions{
				AsProof: credentialRequestPreferences.proofType == metadata.ProofTypeIdentifier_Attestation,
			}
			if cNonce != nil {
				attest.Nonce = *cNonce
			}
		}

		publicKeyIdentifiers, proofs, err = support.Keys.CreateKeyPairsWithProofs(s.ctx, num, proofBuilder, attest)
		if err != nil {
			return nil, fmt.Errorf("could not create key pairs: %v", err)
		}
		// A credential that is refused from here on, by the issuer or by its
		// verification, binds none of these keys: remove them.
		defer func() {
			if !obtained {
				removeHolderKeys(support, publicKeyIdentifiers)
			}
		}()

		x := make([]any, len(proofs))
		for i, v := range proofs {
			x[i] = v
		}

		request.Proofs = &metadata.Proofs{
			credentialRequestPreferences.proofType: x,
		}
	}

	var requestBody []byte
	var contentType string
	if s.issuerSettings.useCredentialRequestEncryption {
		contentType = "application/jwt"

		encryptionKey := *s.issuerSettings.credentialRequestEncryptionKey
		keyAlgName, _ := encryptionKey.Algorithm()
		alg, ok := eudi_jwt.SupportedKeyEncryptionAlgorithm(keyAlgName)
		if !ok {
			return nil, fmt.Errorf("credential request encryption key alg %v is not supported", keyAlgName)
		}
		key, err := encryptionKey.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("failed to get the public credential request encryption key: %v", err)
		}
		encryptOptions := []jwt.EncryptOption{jwt.WithEncryptOption(jwe.WithKey(alg, key))}
		if encAlg := s.issuerSettings.credentialRequestContentEncryptionAlg; encAlg != nil {
			encryptOptions = append(encryptOptions, jwt.WithEncryptOption(jwe.WithContentEncryption(*encAlg)))
		}

		token, err := jwt.NewBuilder().
			Claim("credential_configuration_id", request.CredentialConfigurationId).
			Claim("proofs", request.Proofs).
			Build()

		if err != nil {
			return nil, fmt.Errorf("failed to build jwt for credential request: %v", err)
		}

		encryptedToken, err := jwt.NewSerializer().
			Encrypt(encryptOptions...).
			Serialize(token)

		requestBody = encryptedToken

		if err != nil {
			return nil, fmt.Errorf("failed to encrypt jwt for credential request: %v", err)
		}
	} else {
		jsonRequest, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}

		contentType = "application/json"
		requestBody = jsonRequest
	}

	// A DPoP-bound token is presented with the DPoP scheme and a proof over
	// it; a bearer token without one, even in a session that sent proofs to
	// the authorization server.
	scheme, dpop := "Bearer", (*oauth2.DPoP)(nil)
	if strings.EqualFold(s.accessTokenType, oauth2.TokenTypeDPoP) {
		scheme, dpop = oauth2.TokenTypeDPoP, s.dpop
	}
	resp, err := dpop.Do(s.httpClient, accessToken, func() (*http.Request, error) {
		req, err := http.NewRequest("POST", s.credentialIssuerMetadata.CredentialEndpoint, bytes.NewBuffer(requestBody))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", scheme+" "+accessToken)
		req.Header.Set("Content-Type", contentType)
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	deferredResponse := false
	if resp.StatusCode == http.StatusAccepted {
		return nil, fmt.Errorf("wallet does not accept deferred credential responses for now")
	} else if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		challengeHeader := resp.Header.Get("WWW-Authenticate")

		challenges, err := httpext.ParseWWWAuthenticate(challengeHeader)
		if err != nil {
			return nil, fmt.Errorf("failed to parse WWW-Authenticate header: %v", err)
		}

		// We'll assume only one challenge is present, and that it contains the error details as parameters. In practice, there should only be one challenge, since multiple challenges are typically used to indicate support for multiple authentication schemes, which is not the case here since the request already included an access token.
		if len(challenges) == 0 {
			return nil, fmt.Errorf("credential request unauthorized")
		}

		challenge := challenges[0]

		var errMsg, errDesc, errUri, scope string
		for key, value := range challenge.Params {
			switch strings.ToLower(key) {
			case "error":
				errMsg = value
			case "error_description":
				errDesc = value
			case "scope":
				scope = value
			case "error_uri":
				errUri = value
			}
		}

		if errMsg != "" {
			errLog := fmt.Sprintf("credential request failed with error %q", errMsg)
			if errDesc != "" {
				errLog += fmt.Sprintf(": %s", errDesc)
			}
			if errUri != "" {
				errLog += fmt.Sprintf(" (see %s)", errUri)
			}
			if scope != "" {
				errLog += fmt.Sprintf(" (required scope: %s)", scope)
			}
			return nil, fmt.Errorf("%s", errLog)
		}
		return nil, fmt.Errorf("credential request unauthorized")
	} else if resp.StatusCode == http.StatusBadRequest {
		var errorResponse CredentialErrorResponse
		err = json.NewDecoder(resp.Body).Decode(&errorResponse)
		if err != nil {
			return nil, fmt.Errorf("could not decode credential error response: %v", err)
		}
		return nil, fmt.Errorf("credential request failed with error %q: %s", errorResponse.Error, errorResponse.ErrorDescription)
	} else if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("credential request failed: %s", resp.Status)
	}

	var credentialResponse CredentialResponse
	err = json.NewDecoder(resp.Body).Decode(&credentialResponse)
	if err != nil {
		return nil, fmt.Errorf("could not decode credential response: %v", err)
	}

	err = credentialResponse.Validate(deferredResponse)
	if err != nil {
		return nil, fmt.Errorf("invalid credential response: %v", err)
	}

	parser := support.Parser
	parsedCredentials := make([]*services.ParsedCredential, len(credentialResponse.Credentials))
	for i, cred := range credentialResponse.Credentials {
		parsed, err := parser.ParseAndVerify(cred.Credential, s.credentialIssuerMetadata.CredentialIssuer, requireCryptographicKeyBinding)
		if err != nil {
			return nil, fmt.Errorf("failed to verify credential: %v", err)
		}
		if err := requireMdocDocTypeMatchesMetadata(&credentialConfig, parsed); err != nil {
			return nil, fmt.Errorf("credential %d of configuration %q: %v", i+1, credentialConfigurationId, err)
		}
		if err := requireVcdmTypeMatchesMetadata(&credentialConfig, parsed); err != nil {
			return nil, fmt.Errorf("credential %d of configuration %q: %v", i+1, credentialConfigurationId, err)
		}
		if err := requireMandatoryMdocElements(&credentialConfig, parsed); err != nil {
			return nil, fmt.Errorf("credential %d of configuration %q: %v", i+1, credentialConfigurationId, err)
		}
		parsedCredentials[i] = parsed
	}

	err = parser.CheckBatch(parsedCredentials)
	if err != nil {
		return nil, fmt.Errorf("credential batch rejected: %v", err)
	}

	obtained = true
	return &fetchedCredential{
		credentialConfigurationId:      credentialConfigurationId,
		parsedCredentials:              parsedCredentials,
		requireCryptographicKeyBinding: requireCryptographicKeyBinding,
		publicKeyIdentifiers:           publicKeyIdentifiers,
		support:                        support,
	}, nil
}

// requireMdocDocTypeMatchesMetadata binds what the issuer signed to what it
// advertised, refusing an mdoc whose MSO docType is not the doctype its
// credential configuration declares.
//
// The MSO's docType is signed, but by the issuer — so on its own it says only
// "this is what I chose to send", never "this is what you asked for". Nothing
// else in the issuance path compares the two: the parser is selected by format
// alone, so an issuer answering a request for one docType with another was
// stored under the docType it sent, and DCQL doctype_value matching and
// relying-party authorization then key off that. The EKU check upstream
// establishes that the signer may sign mdocs at all; it is docType-agnostic by
// design (one document signer serves every docType an issuer mints), so it
// cannot express this.
//
// Guarded on the format because obtainCredential is shared: Doctype is empty
// for dc+sd-jwt, whose own cross-instance vct consistency check lives in
// storeCredentials.
//
// Not reachable through the EUDI reference issuer, which derives both values
// from one field — mdocFormatter is called with
// doctype=credential_metadata["doctype"], the same field the metadata document
// advertises, so the two cannot disagree there however the configuration is
// edited. Measured against the container on 2026-08-31. Build the mismatch with
// mdoc.TestIssuer.Issue, as the tests here do.
func requireMdocDocTypeMatchesMetadata(config *metadata.CredentialConfiguration, parsed *services.ParsedCredential) error {
	if models.CredentialFormat(config.Format) != models.CredentialFormatMsoMdoc {
		return nil
	}
	if parsed.VerifiableCredentialType != config.Doctype {
		return fmt.Errorf(
			"was issued with docType %q but the issuer's metadata declares doctype %q",
			parsed.VerifiableCredentialType, config.Doctype,
		)
	}
	return nil
}

// requireVcdmTypeMatchesMetadata is requireMdocDocTypeMatchesMetadata for
// SD-JWT-secured VCDM: it refuses a credential whose `type` lacks a type, or
// whose `@context` lacks a context, that its configuration's
// credential_definition declares. Otherwise an issuer asked for one credential
// could deliver another, stored under the configuration's name and logo, while
// DCQL matching and relying-party authorization key off the type it sent.
//
// The credential may carry more types and contexts than declared: a VCDM type
// is a set, and a credential of a subtype is still of the declared type.
func requireVcdmTypeMatchesMetadata(config *metadata.CredentialConfiguration, parsed *services.ParsedCredential) error {
	if models.CredentialFormat(config.Format) != models.CredentialFormatSdJwtVcdm || config.CredentialDefinition == nil || parsed.SdJwtVcdm == nil {
		return nil
	}
	document := parsed.SdJwtVcdm.Document
	types := document.Types()
	for _, want := range config.CredentialDefinition.Type {
		if !slices.Contains(types, want) {
			return fmt.Errorf("was issued with type %q, which lacks the type %q the issuer's metadata declares", types, want)
		}
	}
	contexts := document.Contexts()
	for _, want := range config.CredentialDefinition.Context {
		if !slices.Contains(contexts, any(want)) {
			return fmt.Errorf("was issued with @context %v, which lacks the context %q the issuer's metadata declares", contexts, want)
		}
	}
	return nil
}

// requireMandatoryMdocElements refuses an mdoc that omits an element the
// issuer's own metadata marks mandatory.
//
// OpenID4VCI lets a credential configuration mark a claim `mandatory`, and the
// AV profile uses it: eu.europa.ec.av.1 marks age_over_18 mandatory and every
// other age_over_NN optional. Until now the wallet parsed that field, merged it
// across VCT and VCI metadata and stored it on the batch, but never checked it —
// so an issuer could advertise age_over_18 as mandatory and mint a credential
// without it, and the wallet would store an age-verification attestation that
// verifies nobody's age.
//
// Keyed on the metadata rather than on the docType on purpose. Reading
// "docType == eu.europa.ec.av.1 therefore age_over_18" would be the first
// docType-specific rule in a package that is deliberately general mso_mdoc, and
// it would cover exactly one profile. The issuer already states which elements
// it considers mandatory; taking it at its word covers PID, mDL and every
// docType nobody has minted yet, and says the same thing for AV.
//
// Silent for issuers that publish no mandatory claims: the field defaults to
// false (see CredentialConfigurationValidator), so this rejects nothing an
// issuer did not first promise.
func requireMandatoryMdocElements(config *metadata.CredentialConfiguration, parsed *services.ParsedCredential) error {
	if models.CredentialFormat(config.Format) != models.CredentialFormatMsoMdoc ||
		config.CredentialMetadata == nil {
		return nil
	}

	var mandatory []string
	for _, claim := range config.CredentialMetadata.Claims {
		if claim.Mandatory == nil || !*claim.Mandatory {
			continue
		}
		// Only two-component [namespace, elementIdentifier] paths address an
		// mdoc element. A one-component path is the namespace-less form some
		// issuers publish; it names an element but not where it lives, so it
		// cannot be checked against the payload's namespace map without
		// guessing, and guessing wrong would reject a valid credential.
		if len(claim.Path) != 2 {
			continue
		}
		namespace, nsOk := claim.Path[0].(string)
		element, elOk := claim.Path[1].(string)
		if !nsOk || !elOk {
			continue
		}
		mandatory = append(mandatory, namespace+"/"+element)
	}
	if len(mandatory) == 0 {
		return nil
	}

	if parsed.Mdoc == nil {
		return fmt.Errorf("could not read the issued mdoc's elements to check the mandatory ones: the credential was not parsed as an mdoc")
	}
	resolved := parsed.Mdoc.Namespaces

	var missing []string
	for _, path := range mandatory {
		namespace, element, _ := strings.Cut(path, "/")
		if _, ok := resolved[namespace][element]; !ok {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf(
			"the issuer's metadata marks %s mandatory for docType %q, but the credential it signed does not contain %s",
			strings.Join(mandatory, ", "), config.Doctype, strings.Join(missing, ", "),
		)
	}
	return nil
}

// requestNonce requests a fresh nonce from the issuer's nonce endpoint. The
// request carries no DPoP proof, since the endpoint takes no access token, but
// its response may hand out the DPoP nonce for the credential endpoint.
func (s *session) requestNonce() (string, error) {
	req, err := http.NewRequest("POST", s.credentialIssuerMetadata.NonceEndpoint, bytes.NewBuffer([]byte{}))
	if err != nil {
		return "", err
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	s.dpop.ObserveNonce(resp)

	if !(resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK) {
		return "", fmt.Errorf("nonce request failed: %s", resp.Status)
	}

	var nonceResponse NonceResponse
	err = json.NewDecoder(resp.Body).Decode(&nonceResponse)
	if err != nil {
		return "", fmt.Errorf("could not decode nonce response: %v", err)
	}

	return nonceResponse.Nonce, nil
}

// extractScopesFromCredentialOffer finds the scopes in the issuer metadata, for the requested credential configurations from the credential offer.
func (s *session) extractScopesFromCredentialOffer() []string {
	// Start with the scopes which are supported by the AS in general, and then add any additional scopes that are needed for the specific credential configurations in the offer, which might not be included in the AS metadata as supported scopes, but are still needed to be included in the authorization request for the AS to issue the credentials.
	scopes := slices.Clone(s.issuerSettings.authorizationServerMetadata.ScopesSupported)
	for _, configId := range s.credentialOffer.CredentialConfigurationIds {
		config := s.credentialIssuerMetadata.CredentialConfigurationsSupported[configId]
		if config.Scope != nil && !slices.Contains(scopes, *config.Scope) {
			scopes = append(scopes, *config.Scope)
		}
	}
	return scopes
}

// extractAuthorizationDetailsJson extracts the authorization details from the credential offer and issuer metadata, and returns it as a JSON string to be included in the authorization request, if needed. If no authorization details are needed, it returns nil.
func (s *session) extractAuthorizationDetailsJson() (*string, error) {
	authDetails := make([]oauth2.AuthorizationDetailsRequestRecord, 0, len(s.credentialOffer.CredentialConfigurationIds))
	for _, credential := range s.credentialOffer.CredentialConfigurationIds {
		authDetail := oauth2.AuthorizationDetailsRequestRecord{
			Type:                      "openid_credential",
			CredentialConfigurationId: credential,
		}

		if len(s.credentialIssuerMetadata.AuthorizationServers) > 0 {
			authDetail.Locations = []string{
				s.credentialOffer.CredentialIssuer,
			}
		}

		authDetails = append(authDetails, authDetail)
	}
	authDetailsJsonBytes, err := json.Marshal(authDetails)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal authorization details: %v", err)
	}

	authDetailsJson := string(authDetailsJsonBytes)
	return &authDetailsJson, nil
}

// checkKeyAttestations checks, before the user is asked anything, that every
// offered credential whose proof type requires a key attestation can get one
// that meets the requirement: its keys are minted by a wallet provider with an
// active wallet unit, whose key attestations claim a protection level the
// issuer accepts. A configuration this wallet cannot request for another
// reason is left for obtainCredential to report, as before.
func (s *session) checkKeyAttestations() error {
	validator := CredentialConfigurationValidator{}
	for _, id := range s.credentialOffer.CredentialConfigurationIds {
		config, ok := s.credentialIssuerMetadata.CredentialConfigurationsSupported[id]
		if !ok {
			continue
		}
		preferences, err := validator.ValidateAndGetSupportedFeatures(&config)
		if err != nil || preferences.keyAttestation == nil {
			continue
		}
		support, ok := s.formats[models.CredentialFormat(config.Format)]
		if !ok || support.Keys == nil {
			continue
		}
		protection, ok := support.Keys.KeyProtection(s.ctx)
		if !ok {
			return fmt.Errorf("credential %q requires a key attestation, which only keys held by an active wallet unit can have", id)
		}
		if !satisfiesKeyAttestationRequirement(preferences.keyAttestation, protection.KeyStorage, protection.UserAuthentication) {
			return fmt.Errorf("credential %q requires key storage %v and user authentication %v, and this wallet's keys are attested as %v and %v",
				id, preferences.keyAttestation.KeyStorage, preferences.keyAttestation.UserAuthentication, protection.KeyStorage, protection.UserAuthentication)
		}
	}
	return nil
}
