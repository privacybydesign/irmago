package client

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/go-co-op/gocron/v2"

	"github.com/privacybydesign/irmago/client/clientsettings"
	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/credentials/bitstringstatus"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc"
	"github.com/privacybydesign/irmago/eudi/credentials/sdjwtvc/typemetadata"
	"github.com/privacybydesign/irmago/eudi/credentials/statuslist"
	"github.com/privacybydesign/irmago/eudi/credentials/vcdmsdjwt"
	eudi_jwt "github.com/privacybydesign/irmago/eudi/jwt"
	"github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/privacybydesign/irmago/eudi/openid4vp"
	"github.com/privacybydesign/irmago/eudi/openid4vp/dcql"
	"github.com/privacybydesign/irmago/eudi/openid4vp/irma_sdjwt_dcql"
	"github.com/privacybydesign/irmago/eudi/openid4vp/mdoc_dcql"
	"github.com/privacybydesign/irmago/eudi/openid4vp/sdjwtvc_dcql"
	"github.com/privacybydesign/irmago/eudi/openid4vp/sdjwtvcdm_dcql"
	"github.com/privacybydesign/irmago/eudi/sdjwt"
	"github.com/privacybydesign/irmago/eudi/services"
	"github.com/privacybydesign/irmago/eudi/storage"
	"github.com/privacybydesign/irmago/eudi/storage/db"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"github.com/privacybydesign/irmago/eudi/storage/sqlcipherstorage"
	"github.com/privacybydesign/irmago/internal/clientstorage"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/internal/crypto/encryption"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/irmaclient"
)

type Client struct {
	storage           *clientstorage.Storage
	eudiStorage       storage.Storage
	irmaSdjwtStorage  irmaclient.SdJwtVcStorage
	openid4vpClient   *openid4vp.Client
	openid4vciClient  *openid4vci.Client
	irmaClient        *irmaclient.IrmaClient
	keyBinder         sdjwt.KeyBinder
	didValidator      *openid4vp.DidVerifierValidator
	scheduler         gocron.Scheduler
	sessionManager    sessionManager
	credentialFormats services.CredentialFormats
	revocationService *services.RevocationService

	// handler is how the wallet wakes the app when what it has already rendered
	// went stale. Required: IrmaClient calls it unguarded too, so a nil one
	// cannot survive a session.
	handler ClientHandler

	// appHandler is the handler the app gave, without the reconcile pass that
	// handler adds after CredentialsChanged. The pass itself signals through
	// this one.
	appHandler ClientHandler

	// notificationsMutex lets one notification reconcile pass run at a time.
	notificationsMutex sync.Mutex

	// clock replaces time.Now for what depends on expiry dates; nil outside
	// tests.
	clock func() time.Time

	// currentLocale is the locale used to resolve all app-facing text and
	// logos. The app owns it: it supplies the initial value via New and
	// updates it through SetLocale; irmago does not persist it.
	currentLocale *clientmodels.CurrentLocale

	// imageBackfill fetches the logos the current locale resolves to but that
	// were never downloaded, in the background. Closed before eudiStorage.
	imageBackfill *services.ImageBackfiller
	// TODO: move preferences from IrmaClient to here
	//Preferences      clientsettings.Preferences
}

func New(
	storagePath string,
	irmaConfigurationPath string,
	eudiAppDataPath string,
	handler ClientHandler,
	sessionHandler clientmodels.SessionHandler,
	signer irmaclient.Signer,
	aesKey [32]byte,
	locale string,
) (*Client, error) {
	// Required: the wallet calls it from background jobs and from IrmaClient
	// without a nil guard, so a nil one would panic on a goroutine no caller
	// can recover from. Fail here instead, where the app can see it.
	if handler == nil {
		return nil, fmt.Errorf("handler is required")
	}
	// From here on handler is the app's handler plus the notification pass
	// after every CredentialsChanged; appHandler stays the app's own.
	appHandler := handler
	reconciling := &reconcilingHandler{ClientHandler: appHandler}
	handler = reconciling
	if err := common.AssertPathExists(storagePath); err != nil {
		return nil, err
	}
	if err := common.AssertPathExists(irmaConfigurationPath); err != nil {
		return nil, err
	}
	if err := common.EnsureDirectoryExists(eudiAppDataPath); err != nil {
		return nil, err
	}

	// Load IRMA + EUDI configuration
	irmaConf, err := irma.NewConfiguration(
		filepath.Join(storagePath, "irma_configuration"),
		irma.ConfigurationOptions{Assets: irmaConfigurationPath, IgnorePrivateKeys: true},
	)
	if err != nil {
		return nil, fmt.Errorf("instantiating configuration failed: %v", err)
	}

	eudi.Logger = irma.Logger

	currentLocale := clientmodels.NewCurrentLocale(locale)

	// Create the encryption middleware, used by the IRMA classic clientstorage so all data is encrypted at rest.
	// The EUDI storage layer derives its own AES middleware (and a separate filename-MAC sub-key) directly from the aesKey.
	encryptionMiddleware := encryption.NewAESEncryptionMiddleware(aesKey)

	// Create the EUDI storage (will be used by both the OpenID4VP and OpenID4VCI clients later)
	dbPath := filepath.Join(eudiAppDataPath, storage.DbFilename)
	eudiStorage, err := sqlcipherstorage.New(aesKey, dbPath, eudiAppDataPath)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate eudi storage: %v", err)
	}

	eudiConf, err := eudi.NewConfiguration(eudiStorage)
	if err != nil {
		return nil, fmt.Errorf("instantiating eudi configuration failed: %v", err)
	}

	// Initialize DB storage
	s := clientstorage.NewStorage(storagePath, encryptionMiddleware)
	irmaStorage := irmaclient.NewIrmaStorage(s, irmaConf)

	// Ensure storage path exists, and populate it with necessary files
	if err = s.Open(); err != nil {
		return nil, fmt.Errorf("failed to open irma storage: %v", err)
	}

	keyBindingStorage := irmaclient.NewBboltKeyBindingStorage(s)
	irmaKeyBinder := sdjwt.NewDefaultKeyBinder(keyBindingStorage)

	sdjwtCredentialStore := db.NewSdJwtVcStore(eudiStorage.Db())
	mdocCredentialStore := db.NewMdocStore(eudiStorage.Db())

	// Token Status List checker + the single revocation service built on it.
	// The checker is also shared with the holder-side verifiers
	// (sdJwtVcVerificationContext below, and the mdoc verifier built inside
	// services.NewCredentialFormats). The revocation service is the one home
	// for revocation across every credential format: the background sweep,
	// the credential list's flags, and the OpenID4VP disclosure planner's
	// cached Revoked flag all go through it.
	statusListCache := db.NewStatusListCacheStore(eudiStorage.Db())
	statusChecker := statuslist.NewChecker(statuslist.VerificationContext{
		X509Context: &eudiConf.Issuers,
		Clock:       eudi_jwt.NewSystemClock(),
	}, statusListCache)

	// SD-JWT-secured VCDM credentials can name either Token Status List or W3C
	// Bitstring Status List; the latter's checker trusts the same issuers.
	bitstringStatusChecker := bitstringstatus.NewChecker(bitstringstatus.VerificationContext{
		X509Context: &eudiConf.Issuers,
		Clock:       eudi_jwt.NewSystemClock(),
	})
	vcdmCredentialStore := db.NewVcdmStore(eudiStorage.Db())
	revocationService := services.NewRevocationService(statusChecker, bitstringStatusChecker, sdjwtCredentialStore, mdocCredentialStore, vcdmCredentialStore)

	// Rewrite any credential hash still computed under an older definition, and
	// drop the duplicates that older definition let in. Runs before
	// the wallet can be asked about its credentials, because a stale hash makes a
	// re-issuance look like a credential the wallet does not hold, which would
	// silently store a second copy. Idempotent, so it costs one query on a wallet
	// that is already current; a failure here is not fatal, since the wallet works
	// with old-style hashes and only its duplicate detection is degraded.
	if err := services.MigrateCredentialHashes(sdjwtCredentialStore, db.NewEudiLogStore(eudiStorage.Db())); err != nil {
		common.Logger.Warnf("could not migrate credential hashes: %v", err)
	}

	// Verifier verification checks if the verifier is trusted
	x509Validator := openid4vp.NewRequestorCertificateStoreVerifierValidator(&eudiConf.Verifiers, &openid4vp.DefaultQueryValidatorFactory{})
	didValidator := openid4vp.NewDidVerifierValidator(false)
	verifierValidator := openid4vp.NewCompositeVerifierValidator(x509Validator, didValidator)
	irmaSdJwtStorage := irmaclient.NewBboltSdJwtVcStorage(s)

	// Register the EUDI SD-JWT handler for credentials issued via OID4VCI.
	// The fetchers describe credentials the wallet has never seen so the
	// frontend can tell the user what is missing instead of stalling on a
	// blank permission prompt.
	eudiKeyBinder := sdjwt.NewDefaultKeyBinder(services.NewHolderBindingKeyService(eudiStorage.Db()))
	sdJwtVcDcqlHandler := sdjwtvc_dcql.New(
		eudiStorage,
		sdjwtCredentialStore,
		typemetadata.NewDefaultVctFetcher(nil),
		typemetadata.NewDefaultIssuerFetcher(nil),
		eudiKeyBinder,
		currentLocale,
		revocationService,
	)
	// The VCDM handler serves vc+sd-jwt queries (SD-JWT-secured W3C VCDM 2.0)
	// from the VCDM tables, while the SD-JWT VC handler above serves dc+sd-jwt.
	// It shares the storage and key binder; the holder key was linked at receipt.
	sdJwtVcdmDcqlHandler := sdjwtvcdm_dcql.New(
		eudiStorage,
		vcdmCredentialStore,
		eudiKeyBinder,
		currentLocale,
		revocationService,
	)
	irmaSdJwtDcqlHandler := irma_sdjwt_dcql.New(irmaSdJwtStorage, irmaConf, irmaKeyBinder, currentLocale)

	// Register the mso_mdoc handler for credentials issued via OID4VCI (e.g. the AV
	// Blueprint's proof_of_age credential). No fetchers here (unlike the SD-JWT
	// handler above): there's no standardized online discovery document for an mdoc
	// doctype to describe credentials the wallet has never seen.
	// The device key binder is the software one: it reads the PKCS#8 key issuance
	// stored. Replacing it with a StrongBox / Secure Enclave implementation is the
	// one change needed to keep mdoc device keys out of this process.
	mdocDcqlHandler := mdoc_dcql.New(eudiStorage, mdocCredentialStore, currentLocale,
		services.NewMdocDeviceKeyBinder(db.NewMdocDeviceKeyStore(eudiStorage.Db())), revocationService)

	openid4vpClient, err := openid4vp.NewClient(eudiConf, []dcql.DcqlCredentialQueryHandler{irmaSdJwtDcqlHandler, sdJwtVcDcqlHandler, sdJwtVcdmDcqlHandler, mdocDcqlHandler}, verifierValidator, currentLocale)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate new openid4vp client: %v", err)
	}

	// SD-JWT verification checks if the SD-JWT (and the issuing party) can be trusted
	sdJwtVcVerificationContext := sdjwtvc.SdJwtVcVerificationContext{
		X509VerificationContext: &eudiConf.Issuers,
		Clock:                   eudi_jwt.NewSystemClock(),
		JwtVerifier:             sdjwt.NewJwxJwtVerifier(),
		VerifyVerifiableCredentialTypeInRequestorInfo: true,
		StatusChecker: statusChecker,
	}

	irmaClient, err := irmaclient.NewIrmaClient(irmaConf, newIrmaHandler(handler), signer, irmaStorage, sdJwtVcVerificationContext, irmaSdJwtStorage, irmaKeyBinder)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate irma client: %v", err)
	}

	// The developer mode preference is persisted, so a client that starts up
	// with it already enabled never passes through SetPreferences. Apply the
	// same relaxations here, or a restart silently returns the wallet to
	// production-strict behaviour. The configuration half goes before the
	// Reload below: that is what validates the stored chains.
	developerMode := irmaClient.Preferences.DeveloperMode
	setDeveloperModeOnConfiguration(eudiConf, developerMode)

	if err := openid4vpClient.Configuration.Reload(); err != nil {
		return nil, fmt.Errorf("reloading eudi configuration failed: %v", err)
	}

	scheduler, err := gocron.NewScheduler()
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate new scheduler: %v", err)
	}
	scheduler.Start()

	// Fow now, create a new SD-JWT verification context, which skips the VCT check against the requestor info
	sdJwtVcVerificationContextOpenID4VCI := sdjwtvc.SdJwtVcVerificationContext{
		X509VerificationContext: &eudiConf.Issuers,
		Clock:                   eudi_jwt.NewSystemClock(),
		JwtVerifier:             sdjwt.NewJwxJwtVerifier(),
		VerifyVerifiableCredentialTypeInRequestorInfo: false,
		StatusChecker: statusChecker,
	}

	// SD-JWT-secured VCDM (vc+sd-jwt) credentials share the issuer trust anchors
	// and clock with the SD-JWT VC (dc+sd-jwt) context.
	vcdmVerificationContextOpenID4VCI := vcdmsdjwt.VerificationContext{
		X509VerificationContext: &eudiConf.Issuers,
		Clock:                   eudi_jwt.NewSystemClock(),
		StatusChecker:           statusChecker,
		BitstringStatusChecker:  bitstringStatusChecker,
	}

	// The per-format registry: how each credential format is verified, which
	// keys it is bound to, and where it is stored. Derived in one place
	// (services.NewCredentialFormats), so adding a format is one entry there and
	// nothing to register here.
	holderVerifier := sdjwtvc.NewHolderVerificationProcessor(sdJwtVcVerificationContextOpenID4VCI)
	vcdmHolderVerifier := vcdmsdjwt.NewHolderVerificationProcessor(vcdmVerificationContextOpenID4VCI)
	credentialFormats := services.NewCredentialFormats(eudiConf, holderVerifier, vcdmHolderVerifier, statusChecker, eudiStorage.Db(), eudiStorage.FileSystem(), revocationService, currentLocale)
	openid4vciClient, err := openid4vci.NewClient(
		common.HTTPClient,
		eudiConf,
		holderVerifier,
		vcdmHolderVerifier,
		credentialFormats,
		currentLocale,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to instantiate openid4vci client: %v", err)
	}

	setDeveloperModeOnClients(openid4vciClient, didValidator, developerMode)

	// When IRMA issuance sessions are done, an inprogress OpenID4VP session
	// should again ask for verification permission,
	// so we do this by listening for session-done events
	irmaClient.SetOnSessionDoneCallback(openid4vpClient.RefreshPendingPermissionRequest)

	client := &Client{
		storage:           s,
		irmaSdjwtStorage:  irmaSdJwtStorage,
		eudiStorage:       eudiStorage,
		openid4vpClient:   openid4vpClient,
		openid4vciClient:  openid4vciClient,
		irmaClient:        irmaClient,
		keyBinder:         irmaKeyBinder,
		didValidator:      didValidator,
		scheduler:         scheduler,
		handler:           handler,
		appHandler:        appHandler,
		currentLocale:     currentLocale,
		credentialFormats: credentialFormats,
		revocationService: revocationService,
		sessionManager: sessionManager{
			Sessions:       map[int]*session{},
			SessionHandler: sessionHandler,
		},
	}

	client.sessionManager.Client = client
	reconciling.client.Store(client)

	// A scheme update can change what the app shows for credentials it already has: their
	// names and logos, and whether the issuer withdrew the key that signed them. Added here,
	// after the schemes were read at startup, so that only later changes reach the app.
	irmaConf.UpdateListeners = append(irmaConf.UpdateListeners, func(*irma.Configuration) {
		client.handler.CredentialsChanged()
	})
	client.imageBackfill = services.NewImageBackfiller(eudiStorage, common.HTTPClient, func(cached int) {
		// Re-read the credentials the app has already rendered, but only when
		// the sweep put new logos on disk — nothing new, nothing to redraw.
		if cached > 0 {
			client.handler.CredentialsChanged()
		}
	})
	client.imageBackfill.SetAllowInsecureHttp(developerMode)

	// IRMA sessions log to the SQL log, which holds every protocol's
	// activity; the IRMA logs written before it are moved there once. A
	// failure leaves them in bbolt for the next start, so the wallet still
	// opens, with an activity log that misses them until then.
	irmaClient.SetLogSink(irmaLogSink{client: client})
	if err := client.migrateIrmaLogs(); err != nil {
		common.Logger.Warnf("could not move the IRMA logs: %v", err)
	}
	if err := client.backfillLogHashes(); err != nil {
		common.Logger.Warnf("could not match older log entries to their cards: %v", err)
	}

	// Startup backfill: fetch logos that resolve for the current locale but
	// are missing from the cache (credentials issued before the wallet became
	// locale-aware, or whose issuance-time download failed).
	client.imageBackfill.Request(currentLocale.Get())

	return client, nil
}

// SetLocale changes the locale used to resolve all app-facing text and logos.
// Non-blocking: text resolves offline from stored metadata on the next pull;
// logos missing for the new locale are fetched by a background backfill that
// signals ClientHandler.CredentialsChanged on completion. Re-setting the locale
// the wallet already uses does nothing.
func (client *Client) SetLocale(locale string) {
	if client.currentLocale.Set(locale) {
		client.imageBackfill.Request(client.currentLocale.Get())
	}
}

// locale returns the current locale for resolving app-facing text and logos.
func (client *Client) locale() string {
	return client.currentLocale.Get()
}

func (client *Client) Close() error {
	// Before the stores close under it, so Close is deterministic and a sweep
	// cannot outlive the database it reads.
	client.imageBackfill.Close()
	client.scheduler.Shutdown()
	client.irmaClient.Close()
	client.eudiStorage.Close()
	return client.storage.Close()
}

// RefreshStatuses re-fetches the status lists of every stored credential,
// checks each instance, and stores its batch's status on every instance of the
// batch (see services.RevocationService.RefreshStatuses).
// Use this on app resume or when the UI exposes an explicit refresh action.
// Errors during the sweep are logged; the previous LastKnownStatus persists for
// any URI that fails to refresh.
//
// A status change signals ClientHandler.CredentialsChanged, on the calling
// goroutine — for the scheduled sweep, the job's own, so a handler that blocks
// delays the next sweep. Re-confirming a status the wallet already had is
// silent.
//
// A cancelled ctx cuts the sweep short but does not suppress the signal: what
// the sweep wrote back before it stopped is committed, and a later sweep sees a
// re-confirmation, so a change dropped here is a change the app never hears
// about. It is signalled even though the caller gave up, and err reports the
// cancellation.
func (client *Client) RefreshStatuses(ctx context.Context) error {
	changed, err := client.revocationService.RefreshStatuses(ctx)
	if changed > 0 {
		client.handler.CredentialsChanged()
	}
	return err
}

type SessionRequestData struct {
	irma.Qr
	Protocol               clientmodels.Protocol `json:"protocol,omitempty"`
	ContinueOnSecondDevice bool                  `json:"continue_on_second_device"`
	// OpenID4VCIRedirectUri is the OAuth `redirect_uri` to use for this
	// OpenID4VCI session. The wallet derives it from the host of the inbound
	// universal link (production vs staging). Required when Protocol is
	// OpenID4VCI; ignored otherwise.
	OpenID4VCIRedirectUri string `json:"openid4vci_redirect_uri,omitempty"`
	// DcApi carries an OpenID4VP request the platform delivered through the W3C
	// Digital Credentials API rather than through a URL. When set, Protocol must be
	// OpenID4VP and URL is ignored; the resulting Authorization Response is
	// reported back on SessionState.DcApiResponse instead of being transmitted by
	// the wallet.
	DcApi *openid4vp.DcApiRequest `json:"dc_api,omitempty"`
}

func (client *Client) DeleteKeyshareTokens() {
	client.irmaClient.DeleteKeyshareTokens()
}

func (client *Client) GetIrmaConfiguration() *irma.Configuration {
	return client.irmaClient.Configuration
}

func (client *Client) GetEudiConfiguration() *eudi.Configuration {
	return client.openid4vciClient.Configuration
}

func (client *Client) UnenrolledSchemeManagers() []irma.SchemeManagerIdentifier {
	return client.irmaClient.UnenrolledSchemeManagers()
}

func (client *Client) EnrolledSchemeManagers() []irma.SchemeManagerIdentifier {
	return client.irmaClient.EnrolledSchemeManagers()
}

func sdjwtvcBatchMetadataToIrmaCredentialInfo(metadata irmaclient.SdJwtVcBatchMetadata) *irma.CredentialInfo {
	return metadata.CredentialInfo()
}

func (client *Client) getIrmaCredentialInfoList() irma.CredentialInfoList {
	sdjwtvcs := client.irmaSdjwtStorage.GetCredentialMetdataList()
	idemix := client.irmaClient.CredentialInfoList()

	result := irma.CredentialInfoList{}

	for _, sdjwtvcMeta := range sdjwtvcs {
		result = append(result, sdjwtvcBatchMetadataToIrmaCredentialInfo(sdjwtvcMeta))
	}

	result = append(result, idemix...)

	return result
}

func (client *Client) KeyshareVerifyPin(
	pin string,
	schemeid irma.SchemeManagerIdentifier,
) (success bool, triesRemaing int, blockedSecs int, err error) {
	return client.irmaClient.KeyshareVerifyPin(pin, schemeid)
}

func (client *Client) KeyshareChangePin(oldPin, newPin string) {
	client.irmaClient.KeyshareChangePin(oldPin, newPin)
}

func (client *Client) KeyshareEnroll(manager irma.SchemeManagerIdentifier, email *string, pin string, lang string) {
	client.irmaClient.KeyshareEnroll(manager, email, pin, lang)
}

func hashAttributesAndCredType(info *irma.CredentialInfo) (string, error) {
	return irmaclient.CardHash(info)
}

func sameCredentialAndAttributesCombi(creds []*irma.CredentialInfo) (bool, error) {
	typeAndAttrsHashes := map[string]struct{}{}

	for _, c := range creds {
		hash, err := hashAttributesAndCredType(c)
		if err != nil {
			return false, err
		}
		typeAndAttrsHashes[hash] = struct{}{}
	}
	return len(typeAndAttrsHashes) == 1, nil
}

func (client *Client) RemoveCredentialsByHash(hashByFormat map[clientmodels.CredentialFormat]string) error {
	// Partition hashes into those found in IRMA storage vs those in EUDI storage.
	allIrmaCreds := client.getIrmaCredentialInfoList()
	irmaRelevantCreds := []*irma.CredentialInfo{}
	eudiHashes := map[clientmodels.CredentialFormat]string{}

	for format, hash := range hashByFormat {
		idx := slices.IndexFunc(allIrmaCreds, func(info *irma.CredentialInfo) bool {
			return info.Hash == hash
		})
		if idx >= 0 {
			irmaRelevantCreds = append(irmaRelevantCreds, allIrmaCreds[idx])
		} else {
			eudiHashes[format] = hash
		}
	}

	if len(irmaRelevantCreds) == 0 && len(eudiHashes) == 0 {
		return fmt.Errorf("trying to delete credential that doesn't exist")
	}

	// Validate that all IRMA-side credentials refer to the same credential+attributes combo.
	if len(irmaRelevantCreds) > 0 {
		if same, err := sameCredentialAndAttributesCombi(irmaRelevantCreds); !same || err != nil {
			if !same {
				return fmt.Errorf("deleting two different credential instances at once is not supported")
			}
			return fmt.Errorf("error while comparing credential attributes: %v", err)
		}
	}

	// Delete IRMA credentials (existing path).
	irmaFormats := []clientmodels.CredentialFormat{}
	for format, hash := range hashByFormat {
		if _, isEudi := eudiHashes[format]; isEudi {
			continue
		}
		irmaFormats = append(irmaFormats, format)
		if format == clientmodels.Format_Idemix {
			if err := client.irmaClient.RemoveCredentialByHash(hash); err != nil {
				return err
			}
		}
		if format == clientmodels.Format_SdJwtVc {
			holderPubKeys, err := client.irmaSdjwtStorage.RemoveCredentialByHash(hash)
			if err != nil {
				return fmt.Errorf("error while deleting sdjwtvc credential: %v", err)
			}
			if err = client.keyBinder.RemovePrivateKeys(holderPubKeys); err != nil {
				return fmt.Errorf("failed to remove holder private keys: %v", err)
			}
		}
	}

	// Delete EUDI credentials. The removal log is best-effort: the metadata read
	// only enriches the log, and a corrupt credential — the very case that makes
	// deletion necessary — is exactly what can make that read fail. A failed or
	// empty log must never block the deletion itself.
	if len(eudiHashes) > 0 {
		allEudiCreds, err := client.listEudiCredentials()
		if err != nil {
			irma.Logger.Warnf("could not read eudi credentials for removal log; deleting without it: %v", err)
			allEudiCreds = nil
		}

		// Find the credentials being deleted.
		hashSet := map[string]struct{}{}
		for _, h := range eudiHashes {
			hashSet[h] = struct{}{}
		}
		var removedCreds []clientmodels.LogCredential
		for _, c := range allEudiCreds {
			if _, ok := hashSet[c.Hash]; ok {
				removedCreds = append(removedCreds, clientmodels.CredentialToLogCredential(c))
			}
		}

		// Create removal log before deleting, so the log service can still
		// look up batch metadata to resolve the credential logo filename. A
		// failure here must not block deletion either.
		if len(removedCreds) > 0 {
			if err := client.logService().AddRemovalLog(removedCreds); err != nil {
				irma.Logger.Warnf("failed to create eudi removal log; deleting anyway: %v", err)
			}
		}

		for format, hash := range eudiHashes {
			support, ok := client.credentialFormats[models.CredentialFormat(format)]
			if !ok {
				return fmt.Errorf("error while deleting eudi credential: no storage for format %q", format)
			}
			if err := support.Store.DeleteByHash(hash); err != nil {
				return fmt.Errorf("error while deleting eudi credential: %v", err)
			}
		}
	}

	// The card is gone, and its notification goes with it. The app drives a
	// deletion itself, so nothing else signals here.
	client.reconcileNotifications(false)

	// Create removal log for IRMA credentials.
	if len(irmaRelevantCreds) > 0 {
		return client.addIrmaRemovalLog(irmaRelevantCreds[0], irmaFormats)
	}

	return nil
}

// addIrmaRemovalLog logs the removal of an IRMA credential, with its card
// hash and its attributes by claim path.
func (client *Client) addIrmaRemovalLog(info *irma.CredentialInfo, formats []clientmodels.CredentialFormat) error {
	conf := client.GetIrmaConfiguration()
	cred := clientmodels.LogCredential{
		CredentialId: info.Identifier().String(),
		Name:         info.Identifier().String(),
		Issuer:       clientmodels.TrustedParty{Id: info.Identifier().IssuerIdentifier().String()},
		Attributes:   []clientmodels.Attribute{},
	}
	// A credential whose type is not in the configuration (a
	// ProblematicCredential being cleaned up) is logged with its identifiers
	// only; the removal itself must still be logged.
	if conf.CredentialTypes[info.Identifier()] != nil {
		if creds, err := issuedCredentialsToLogCredentials(conf, irma.CredentialInfoList{info}, client.locale()); err == nil && len(creds) == 1 {
			cred = creds[0]
		}
	}
	cred.Formats = formats
	if hash, err := hashAttributesAndCredType(info); err == nil {
		cred.Hash = hash
	}
	return client.logService().AddLog(services.LogWrite{
		Type: clientmodels.LogType_CredentialRemoval,
		Credentials: []services.LogWriteCredential{{
			LogCredential: cred,
			Role:          clientmodels.LogRole_Removed,
			Texts:         irmaCredentialTexts(conf, cred.CredentialId),
		}},
	})
}

func (client *Client) UpdateSchemes() {
	client.irmaClient.Configuration.UpdateSchemes()
}

func (client *Client) RemoveScheme(id irma.SchemeManagerIdentifier) error {
	return client.irmaClient.RemoveScheme(id)
}

func (client *Client) RemoveRequestorScheme(id irma.RequestorSchemeIdentifier) error {
	return client.irmaClient.RemoveRequestorScheme(id)
}

func (client *Client) InstallScheme(url string, publickey []byte) error {
	return client.irmaClient.Configuration.InstallScheme(url, publickey)
}

func (client *Client) RemoveStorage() error {
	if err := client.irmaSdjwtStorage.RemoveAll(); err != nil {
		return fmt.Errorf("failed to remove sdjwtvc storage: %v", err)
	}
	if err := client.keyBinder.RemoveAllPrivateKeys(); err != nil {
		return fmt.Errorf("failed to remove all holder private keys: %v", err)
	}
	if err := client.eudiStorage.RemoveAll(); err != nil {
		return fmt.Errorf("failed to remove eudi storage: %v", err)
	}

	client.sessionManager.Clear()

	return client.irmaClient.RemoveStorage()
}

// setDeveloperModeOnConfiguration brings the certificate checks in line with
// the developer mode preference. It is separate from setDeveloperModeOnClients
// because New has to call the two at different points: these settings must be
// in place before Configuration.Reload validates the stored chains, while the
// OpenID4VCI client the other half needs is only constructed after that reload.
//
// The trust anchors themselves only follow on the next Reload.
func setDeveloperModeOnConfiguration(conf *eudi.Configuration, enabled bool) {
	mode := eudi.StrictCertificateVerification
	if enabled {
		mode = eudi.DeveloperModeCertificateVerification
	}
	conf.SetCertificateVerificationMode(mode)
	conf.SetUseStagingTrustAnchors(enabled)
}

// setDeveloperModeOnClients brings the transport checks in line with the
// developer mode preference: plain-HTTP OpenID4VCI issuers and insecure did:web
// verifiers.
func setDeveloperModeOnClients(vciClient *openid4vci.Client, didValidator *openid4vp.DidVerifierValidator, enabled bool) {
	vciClient.SetAllowInsecureHttp(enabled)
	didValidator.SetAllowInsecureDidWeb(enabled)
}

// SetPreferences stores prefs and brings the developer mode relaxations in line
// with it, in both directions. The trust models are rebuilt when the developer
// mode preference changed, not on every preference write.
func (client *Client) SetPreferences(prefs clientsettings.Preferences) {
	developerModeChanged := client.irmaClient.Preferences.DeveloperMode != prefs.DeveloperMode
	client.irmaClient.SetPreferences(prefs)

	// Both directions have to take effect: every relaxation developer mode
	// makes is undone when it is switched off, so the wallet does not keep
	// accepting plain HTTP and staging chains until the process restarts.
	// Kept in step with New, which applies the same for the preference that is
	// already set at startup.
	setDeveloperModeOnConfiguration(client.openid4vpClient.Configuration, prefs.DeveloperMode)
	setDeveloperModeOnClients(client.openid4vciClient, client.didValidator, prefs.DeveloperMode)
	client.imageBackfill.SetAllowInsecureHttp(prefs.DeveloperMode)

	if !developerModeChanged {
		return
	}

	// Reload rebuilds both trust models from the anchors the new setting
	// selects: switching developer mode on adds the staging chains, switching
	// it off drops them again.
	if err := client.openid4vpClient.Configuration.Reload(); err != nil {
		common.Logger.Warnf("error while reloading eudi config: %v", err)
	}
	// Only the staging anchors bring distribution points whose CRLs the wallet
	// has not downloaded yet, so this is needed on the way in, not on the way
	// out: the production CRLs were already on disk for the Reload above.
	if prefs.DeveloperMode {
		if err := client.openid4vpClient.Configuration.UpdateCertificateRevocationLists(); err != nil {
			common.Logger.Warnf("error while updating CRLs: %v", err)
		}
	}
}

func (client *Client) GetPreferences() clientsettings.Preferences {
	return client.irmaClient.Preferences
}

func (client *Client) InitJobs(eudiCrlUpdateInterval, statusTokenListRefreshInterval, notificationsInterval time.Duration) {
	// Future TODO: add Context so we can check for cancellation of the job ?
	_, err := client.scheduler.NewJob(
		gocron.DurationJob(eudiCrlUpdateInterval),
		gocron.NewTask(client.openid4vpClient.Configuration.UpdateCertificateRevocationLists),
		gocron.WithStartAt(gocron.WithStartImmediately()),
	)

	if err != nil {
		common.Logger.Warnf("failed to create new cron job for updating CRLs: %v", err)
	}

	// Periodically re-fetch referenced status lists and update every instance's
	// LastKnownStatus with its batch's status (a batch is revoked all at once,
	// so one revoked instance revokes the whole batch). Skipped
	// when the interval is non-positive. The sweep is fail-soft: per-URI errors
	// are logged inside RefreshStatuses and the previous status is kept. A sweep
	// that finds a status change signals the app through RefreshStatuses.
	if statusTokenListRefreshInterval > 0 {
		_, err = client.scheduler.NewJob(
			gocron.DurationJob(statusTokenListRefreshInterval),
			gocron.NewTask(func() {
				if err := client.RefreshStatuses(context.Background()); err != nil {
					common.Logger.Warnf("scheduled status refresh failed: %v", err)
				}
			}),
			gocron.WithStartAt(gocron.WithStartImmediately()),
		)
		if err != nil {
			common.Logger.Warnf("failed to create new cron job for refreshing credential statuses: %v", err)
		}
	}

	// Bring the notifications in step with the cards: once now, for what
	// happened while the wallet was not running, and then on the interval, for
	// a card that crosses an expiry line while the app stays open. The pass
	// only reads local data. Skipped when the interval is non-positive. A
	// failing pass reports through ClientHandler.ReportError.
	if notificationsInterval > 0 {
		_, err = client.scheduler.NewJob(
			gocron.DurationJob(notificationsInterval),
			gocron.NewTask(func() { _ = client.ReconcileNotifications() }),
			gocron.WithStartAt(gocron.WithStartImmediately()),
		)
		if err != nil {
			common.Logger.Warnf("failed to create new cron job for reconciling notifications: %v", err)
		}
	}
}
