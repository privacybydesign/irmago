package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/eudi/isomdoc"
	"github.com/privacybydesign/irmago/eudi/openid4vci"
	"github.com/privacybydesign/irmago/eudi/openid4vp"
	"github.com/privacybydesign/irmago/eudi/openid4vp/dcql"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/irmaclient"
)

type session struct {
	State                       *clientmodels.SessionState
	handler                     clientmodels.SessionHandler
	permissionHandler           irmaclient.PermissionHandler
	pinHandler                  irmaclient.PinHandler
	client                      *Client
	dismisser                   irmaclient.SessionDismisser
	chained                     bool
	authCodeHandler             openid4vci.AuthCodeHandler
	preAuthorizedCodeHandler    openid4vci.TokenPermissionHandler
	openid4vciPermissionHandler openid4vci.PermissionHandler
	openid4vpPermissionHandler  openid4vp.PermissionHandler
	openid4vpQueryIds           []dcql.ChoiceQueryIds // per plan pick-one: credential hash → DCQL query id
	// Hashes of credentials that already existed when the disclosure plan was first created.
	// Used to exclude pre-existing credentials from WrongCredentialIssued detection.
	preExistingCredentialHashes map[string]struct{}
	// Terminal state finish last dispatched, so a repeat of it can be dropped.
	dispatched clientmodels.SessionStatus
	// IRMA disclosure/signature request we're currently asking the user to satisfy.
	// Held so choicesToAnswer can re-sort the user's selected AttributePaths back into
	// the order the request asked for (the IRMA proof verifier matches j-th disclosed
	// against j-th requested by position).
	irmaDiscloseRequest irma.AttributeConDisCon
	// isoMdocSession drives an org-iso-mdoc exchange, set only for that protocol.
	// It parks for consent itself rather than through a PermissionHandler, because
	// the ISO exchange runs to completion inside one blocking call; the handler
	// slots above therefore stay nil for such a session, and HandleUserInteraction
	// checks this one first.
	isoMdocSession *isoMdocSession
}

func (s *session) dispatchState() {
	s.handler.UpdateSession(*s.State)
}

// snapshotPreExistingCredentials records the hashes of all credentials that exist
// before issuance-during-disclosure begins. Only called once per session; subsequent
// calls are no-ops so the snapshot reflects the state at plan creation time.
func (s *session) snapshotPreExistingCredentials(credentials []*clientmodels.Credential) {
	if s.preExistingCredentialHashes != nil {
		return
	}
	s.preExistingCredentialHashes = make(map[string]struct{}, len(credentials))
	for _, c := range credentials {
		s.preExistingCredentialHashes[c.Hash] = struct{}{}
	}
}

func (s *session) error(err error) {
	s.State.Status = clientmodels.Status_Error
	if irmaErr, ok := errors.AsType[*irma.SessionError](err); ok {
		s.State.Error = newSessionError(irmaErr)
	} else {
		s.State.Error = newSessionError(&irma.SessionError{Err: err, ErrorType: irma.ErrorApi, Info: err.Error()})
	}
	s.finish()
}

// finish dispatches the session's final state and evicts the session from the
// manager, so the Sessions map does not grow unboundedly. A repeat of the same
// state is dropped: HandleUserInteraction's dismissal backstop and a protocol's
// own Cancelled both report Dismissed. Best-effort, not a guarantee — dispatched,
// like the State.Status it is compared against, is written from both the UI and
// protocol goroutines without synchronisation. A *different* later state is not — the
// backstop is a guess, and OpenID4VCI's Dismiss only logs, so issuance runs on
// and stores the credential. Swallowing that Success would tell the user their
// wallet did nothing.
func (s *session) finish() {
	if s.dispatched == s.State.Status {
		return
	}
	s.dispatched = s.State.Status
	s.dispatchState()
	s.client.sessionManager.DeleteSession(s.State.Id)
}

func newSessionError(err *irma.SessionError) *clientmodels.SessionError {
	var remoteError *clientmodels.RemoteError
	if err.RemoteError != nil {
		remoteError = &clientmodels.RemoteError{
			Status:      err.RemoteError.Status,
			ErrorName:   err.RemoteError.ErrorName,
			Description: err.RemoteError.Description,
			Message:     err.RemoteError.Message,
			Stacktrace:  err.RemoteError.Stacktrace,
		}
	}
	return &clientmodels.SessionError{
		ErrorType:    string(err.ErrorType),
		WrappedError: err.WrappedError(),
		Info:         err.Info,
		RemoteError:  remoteError,
		RemoteStatus: err.RemoteStatus,
		Stack:        err.Stack(),
	}
}

type sessionManager struct {
	mu             sync.Mutex
	Sessions       map[int]*session
	SessionHandler clientmodels.SessionHandler
	Client         *Client
}

func (m *sessionManager) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Sessions = map[int]*session{}
}

func (m *sessionManager) DeleteSession(id int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.Sessions, id)
}

func (m *sessionManager) GetSession(id int) (*session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.Sessions[id]
	return s, ok
}

// NewSession registers a session under the caller-supplied id. The id is
// allocated by the Dart client so the mobile UI can route state events to the
// right screen without waiting for Go to respond. If the id is already in use
// — which happens on Flutter hot-reload, where the Dart isolate's counter
// resets while the Go-side Sessions map still holds prior ids — the existing
// entry is evicted and replaced; its handlers reference the now-dead Dart
// isolate, so dropping it is the correct behavior. Panics on id == 0, which
// the old auto-incrementer never produced and which downstream code may treat
// as a sentinel.
func (m *sessionManager) NewSession(id int) *session {
	if id == 0 {
		panic("client: session id must be non-zero")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.Sessions[id]; exists {
		irma.Logger.Warnf("client: session id %d already in use; evicting stale entry", id)
	}
	s := &session{
		State: &clientmodels.SessionState{
			Id: id,
		},
		handler: m.SessionHandler,
		client:  m.Client,
	}
	m.Sessions[id] = s
	return s
}

func requestorInfoToTrustedParty(info *irma.RequestorInfo, locale string) clientmodels.TrustedParty {
	var image *clientmodels.Image
	if info.LogoPath != nil {
		image = clientmodels.ImageFromFile(*info.LogoPath)
	}
	return clientmodels.TrustedParty{
		Id:       info.ID.String(),
		Name:     clientmodels.Resolve(clientmodels.TranslatedString(info.Name), locale),
		Image:    image,
		Parent:   nil,
		Verified: !info.Unverified,
	}
}

func requestorInfoToTrustedPartyPtr(info *irma.RequestorInfo, locale string) *clientmodels.TrustedParty {
	if info == nil {
		return nil
	}
	tp := requestorInfoToTrustedParty(info, locale)
	return &tp
}

// filterRandomBlindAttributes removes random blind attributes from offered credentials.
// These attributes are generated by the issuance protocol and have no user-meaningful value
// at issuance permission time.
func filterRandomBlindAttributes(irmaConfig *irma.Configuration, credentials []*clientmodels.Credential) {
	for _, cred := range credentials {
		credTypeID := irma.NewCredentialTypeIdentifier(cred.CredentialId)
		credType, ok := irmaConfig.CredentialTypes[credTypeID]
		if !ok {
			continue
		}
		randomBlindIDs := make(map[string]struct{})
		for _, at := range credType.AttributeTypes {
			if at.RandomBlind {
				randomBlindIDs[clientmodels.ClaimPathKey([]any{at.ID})] = struct{}{}
			}
		}
		if len(randomBlindIDs) == 0 {
			continue
		}
		filtered := make([]clientmodels.Attribute, 0, len(cred.Attributes))
		for _, attr := range cred.Attributes {
			if _, isBlind := randomBlindIDs[clientmodels.ClaimPathKey(attr.ClaimPath)]; !isBlind {
				filtered = append(filtered, attr)
			}
		}
		cred.Attributes = filtered
	}
}

func findCredential(credentials []*clientmodels.Credential, hash string) *clientmodels.SelectableCredentialInstance {
	for _, c := range credentials {
		// each format has its own hash for the corresponding instance
		for format, h := range c.CredentialInstanceIds {
			if h == hash {
				return &clientmodels.SelectableCredentialInstance{
					CredentialId:                c.CredentialId,
					Hash:                        h,
					Image:                       c.Image,
					Name:                        c.Name,
					Issuer:                      c.Issuer,
					Format:                      format,
					BatchInstanceCountRemaining: c.BatchInstanceCountsRemaining[format],
					Attributes:                  c.Attributes,
					IssuanceDate:                c.IssuanceDate,
					ExpiryDate:                  c.ExpiryDate,
					Revoked:                     c.Revoked,
					RevocationSupported:         c.RevocationSupported,
					IssueURL:                    c.IssueURL,
					Deprecated:                  c.Deprecated,
				}
			}
		}
	}
	return nil
}

func createIssuanceSteps(
	irmaConfig *irma.Configuration,
	credentials []*clientmodels.Credential,
	candidates [][]irmaclient.DisclosureCandidates,
	locale string,
) ([]clientmodels.IssuanceStep, error) {
	// for each disjunction that is not satisfiable we need to give the user the option to select
	// from any of the options (inner cons) beloning to that disjunction
	unsatisfiedDisjunctionIndices := []int{}
	result := []clientmodels.IssuanceStep{}

	for i, discon := range candidates {
		disconSatisfied := false
		for _, con := range discon {
			conSatisfied := true
			for _, attr := range con {
				if findCredential(credentials, attr.CredentialHash) == nil {
					conSatisfied = false
				}
			}
			if conSatisfied {
				disconSatisfied = true
			}
		}
		if !disconSatisfied {
			unsatisfiedDisjunctionIndices = append(unsatisfiedDisjunctionIndices, i)
		}
	}

	for _, i := range unsatisfiedDisjunctionIndices {
		discon := candidates[i]
		options := []*clientmodels.IssuanceBundle{}
		for _, con := range discon {
			bundle, err := createIssuanceBundle(irmaConfig, con, locale)
			if err != nil {
				return nil, err
			}
			options = append(options, bundle)
		}
		result = append(result, clientmodels.IssuanceStep{
			Options: options,
		})
	}

	return result, nil
}

// createDisclosureChoicesOverview turns the IRMA-layer candidate sets into a
// frontend-facing DisclosurePickOne per discon. Each inner con (a single
// satisfying combination of attributes) produces exactly one DisclosureBundle
// in OwnedOptions, holding the SelectableCredentialInstances — with only that
// con's attrs on each — that together satisfy the con. A con that cannot be
// fully satisfied with owned credentials does NOT emit a bundle; its missing
// credential types feed ObtainableOptions instead (deduplicated by credential
// id across the discon).
func createDisclosureChoicesOverview(
	irmaConfig *irma.Configuration,
	credentials []*clientmodels.Credential,
	candidates [][]irmaclient.DisclosureCandidates,
	locale string,
) ([]clientmodels.DisclosurePickOne, error) {
	result := []clientmodels.DisclosurePickOne{}

	for _, discon := range candidates {
		choice := clientmodels.DisclosurePickOne{}

		// Obtainable templates dedupe by credentialId across the whole discon.
		choiceTemplates := map[string]*clientmodels.CredentialDescriptor{}

		for _, con := range discon {
			// An empty inner con means the discon is satisfiable by disclosing nothing.
			if len(con) == 0 {
				choice.Optional = true
				continue
			}

			// Per-con bundle build. Track instances by hash so attrs from the
			// same credential within one con get merged onto one instance.
			perCon := map[string]*clientmodels.SelectableCredentialInstance{}
			perConOrder := []string{}
			fullyOwned := true

			for _, attr := range con {
				hash := attr.AttributeIdentifier.CredentialHash

				if hash == "" {
					fullyOwned = false
					t := attr.CredentialIdentifier().Type
					id := t.String()

					if _, ok := choiceTemplates[id]; !ok {
						descriptor, err := getCredentialDescriptor(irmaConfig, t, locale)
						if err != nil {
							return nil, err
						}
						choiceTemplates[id] = descriptor
						choice.ObtainableOptions = append(choice.ObtainableOptions, descriptor)
					}

					attrName := attr.AttributeIdentifier.Type.Name()
					for i := range choiceTemplates[id].Attributes {
						if clientmodels.ClaimPathKey(choiceTemplates[id].Attributes[i].ClaimPath) == clientmodels.ClaimPathKey([]any{attrName}) {
							requestedValue := &clientmodels.AttributeValue{
								Type: clientmodels.AttributeType_String,
							}
							if attr.Value != nil {
								if v, ok := attr.Value["en"]; ok {
									requestedValue.String = &v
								} else if v, ok := attr.Value[""]; ok {
									requestedValue.String = &v
								}
							}
							choiceTemplates[id].Attributes[i].RequestedValue = requestedValue
							break
						}
					}
					continue
				}

				orig := findCredential(credentials, hash)
				if orig == nil {
					return nil, fmt.Errorf("failed to find credential for hash: %v", hash)
				}

				f, ok := perCon[hash]
				if !ok {
					cp := *orig
					f = &cp
					f.Attributes = []clientmodels.Attribute{}
					perCon[hash] = f
					perConOrder = append(perConOrder, hash)
				}

				attrID := attr.AttributeIdentifier
				val, ok := lookupAttrValue(orig, attrID)
				if !ok {
					return nil, fmt.Errorf("credential %s does not contain attribute %v", hash, attrID)
				}

				if attr.Value != nil {
					requestedValue := &clientmodels.AttributeValue{
						Type: clientmodels.AttributeType_String,
					}
					if v, ok := attr.Value["en"]; ok {
						requestedValue.String = &v
					} else if v, ok := attr.Value[""]; ok {
						requestedValue.String = &v
					}
					val.RequestedValue = requestedValue
				}

				f.Attributes = append(f.Attributes, val)
			}

			if !fullyOwned || len(perConOrder) == 0 {
				continue
			}

			// Reorder each credential's attrs to match the credential type's
			// declared display order. The wire order from the verifier's
			// request can be arbitrary; frontends rely on Attributes being in
			// schema order for consistent rendering.
			for _, f := range perCon {
				credType, ok := irmaConfig.CredentialTypes[irma.NewCredentialTypeIdentifier(f.CredentialId)]
				if !ok {
					continue
				}
				f.Attributes = sortAttributesBySchema(f.Attributes, credType)
			}

			bundle := &clientmodels.DisclosureBundle{}
			for _, hash := range perConOrder {
				bundle.Credentials = append(bundle.Credentials, perCon[hash])
			}
			choice.OwnedOptions = append(choice.OwnedOptions, bundle)
		}

		result = append(result, choice)
	}

	return result, nil
}

// sortAttributesBySchema returns attrs reordered to follow credType's declared
// display order. Precedence matches sortedAttributeTypes: DisplayIndex first
// when every type has one, else XML-position Index. Attributes whose first
// claim-path element doesn't resolve to a schema attribute are kept after the
// known ones in their original order.
func sortAttributesBySchema(
	attrs []clientmodels.Attribute,
	credType *irma.CredentialType,
) []clientmodels.Attribute {
	if credType == nil || len(attrs) <= 1 {
		return attrs
	}
	sortedTypes := sortedAttributeTypes(credType.AttributeTypes)
	position := make(map[string]int, len(sortedTypes))
	for i, at := range sortedTypes {
		position[at.ID] = i
	}
	unknown := len(sortedTypes)
	posOf := func(a clientmodels.Attribute) int {
		if len(a.ClaimPath) == 0 {
			return unknown
		}
		name, ok := a.ClaimPath[0].(string)
		if !ok {
			return unknown
		}
		if p, ok := position[name]; ok {
			return p
		}
		return unknown
	}
	out := make([]clientmodels.Attribute, len(attrs))
	copy(out, attrs)
	slices.SortStableFunc(out, func(a, b clientmodels.Attribute) int {
		return posOf(a) - posOf(b)
	})
	return out
}

// returns the list of issued credential ids compared to the steps,
// the most recently issued credential with the right type but wrong attribute values
// (only for unsatisfied steps), and whether the steps are satisfied.
// preExistingHashes contains hashes of credentials that existed before the disclosure session,
// which are excluded from wrong credential detection.
// previousWrongHash is the hash of the wrong credential from the previous plan update,
// used to prefer a newer wrong credential when issuance dates are equal.
func getIssuedSinceOriginalPlan(
	steps []clientmodels.IssuanceStep,
	allCredentials []*clientmodels.Credential,
	preExistingHashes map[string]struct{},
	previousWrongHash string,
) (issued map[string]struct{}, lastWrongCredential *clientmodels.Credential, satisfied bool) {
	issued = map[string]struct{}{}
	numSatisfiedSteps := 0

	for _, step := range steps {
		stepSatisfied := false
		for _, bundle := range step.Options {
			bundleSatisfied := true
			for _, desc := range bundle.Credentials {
				descSatisfied := false
				for _, c := range allCredentials {
					if c.CredentialId != desc.CredentialId {
						continue
					}
					// now check if it satisfies the values specified in the previous issuance step
					attsStatisfied, _ := SatisfiesRequestedAttributes(c.Attributes, desc.Attributes)
					if attsStatisfied {
						descSatisfied = true
						// Surface per-descriptor satisfaction eagerly (independent of
						// whether the whole bundle is satisfied). The frontend uses
						// this to render per-card progress within a multi-credential
						// bundle. Both session-issued and pre-existing satisfying
						// credentials count — from the user's perspective both end
						// up as "this credential is part of the disclosure and is
						// already in your wallet."
						issued[desc.CredentialId] = struct{}{}
						break
					}
					// Skip credentials that existed before the disclosure session started;
					// only credentials issued during this session should be reported as wrong.
					if _, preExisting := preExistingHashes[c.Hash]; preExisting {
						continue
					}
					// A credential with the right type exists but has wrong attribute values.
					// Keep the most recently issued one so the frontend can show it.
					// When issuance dates are equal, prefer a credential that differs from the
					// previously reported wrong credential, as it is more likely to be newly issued.
					if lastWrongCredential == nil || (c.IssuanceDate != nil && lastWrongCredential.IssuanceDate != nil && *c.IssuanceDate > *lastWrongCredential.IssuanceDate) {
						lastWrongCredential = filterCredentialToMismatchedAttributes(c, desc.Attributes)
					} else if c.IssuanceDate != nil && lastWrongCredential.IssuanceDate != nil && *c.IssuanceDate == *lastWrongCredential.IssuanceDate &&
						lastWrongCredential.Hash == previousWrongHash && c.Hash != previousWrongHash {
						lastWrongCredential = filterCredentialToMismatchedAttributes(c, desc.Attributes)
					}
				}
				if !descSatisfied {
					bundleSatisfied = false
					// Keep scanning so we still surface wrong-cred state for the
					// remaining descriptors in this bundle.
				}
			}
			if bundleSatisfied {
				stepSatisfied = true
				break
			}
		}
		if stepSatisfied {
			numSatisfiedSteps += 1
			// Clear the wrong credential if this step is now satisfied
			lastWrongCredential = nil
		}
	}

	satisfied = numSatisfiedSteps == len(steps)
	return
}

// filterCredentialToMismatchedAttributes returns a copy of the credential containing only
// the attributes that have a pre-defined requested value that doesn't match the credential's
// actual value. Each included attribute gets the RequestedValue from the option so the
// frontend can show both the actual and expected values side by side.
func filterCredentialToMismatchedAttributes(cred *clientmodels.Credential, requestedAttrs []clientmodels.Attribute) *clientmodels.Credential {
	requestedByID := make(map[string]*clientmodels.Attribute, len(requestedAttrs))
	for i := range requestedAttrs {
		requestedByID[clientmodels.ClaimPathKey(requestedAttrs[i].ClaimPath)] = &requestedAttrs[i]
	}

	filtered := []clientmodels.Attribute{}
	for _, attr := range cred.Attributes {
		req, ok := requestedByID[clientmodels.ClaimPathKey(attr.ClaimPath)]
		if !ok || req.RequestedValue == nil || !req.RequestedValue.HasValue() {
			continue
		}
		// Check if the actual value doesn't match the requested value
		satisfied, _ := SatisfiesRequestedAttributes(
			[]clientmodels.Attribute{attr},
			[]clientmodels.Attribute{*req},
		)
		if !satisfied {
			filtered = append(filtered, clientmodels.Attribute{
				ClaimPath:      attr.ClaimPath,
				DisplayName:    attr.DisplayName,
				Description:    attr.Description,
				Value:          attr.Value,
				RequestedValue: req.RequestedValue,
			})
		}
	}

	result := *cred
	result.Attributes = filtered
	return &result
}

func createDisclosurePlan(
	oldDisclosurePlan *clientmodels.DisclosurePlan,
	irmaConfig *irma.Configuration,
	credentials []*clientmodels.Credential,
	candidates [][]irmaclient.DisclosureCandidates,
	preExistingCredentialHashes map[string]struct{},
	locale string,
) (*clientmodels.DisclosurePlan, error) {
	newPlan := &clientmodels.DisclosurePlan{}
	// there's no plan yet, so make a new one
	if oldDisclosurePlan == nil {
		issuanceSteps, err := createIssuanceSteps(irmaConfig, credentials, candidates, locale)
		if err != nil {
			return nil, fmt.Errorf("failed to create issuance steps: %w", err)
		}

		// the current disclosure flow is not satisfyable without issuance
		if len(issuanceSteps) != 0 {
			return &clientmodels.DisclosurePlan{
				IssueDuringDisclosure: &clientmodels.IssueDuringDisclosure{
					IssuedCredentialIds: map[string]struct{}{},
					Steps:               issuanceSteps,
				},
			}, nil
		}
	} else {
		// update the existing issuance plan if it exists
		lastIssuancePlan := oldDisclosurePlan.IssueDuringDisclosure
		if lastIssuancePlan != nil {
			var previousWrongHash string
			if lastIssuancePlan.WrongCredentialIssued != nil {
				previousWrongHash = lastIssuancePlan.WrongCredentialIssued.Hash
			}
			issued, lastWrongCredential, satisfied := getIssuedSinceOriginalPlan(
				lastIssuancePlan.Steps, credentials, preExistingCredentialHashes, previousWrongHash,
			)
			newPlan.IssueDuringDisclosure = &clientmodels.IssueDuringDisclosure{
				Steps:                 lastIssuancePlan.Steps,
				IssuedCredentialIds:   issued,
				WrongCredentialIssued: lastWrongCredential,
			}

			// still not satisfied, so no disclosure overview should be made
			// return the old issuance steps with the credentials issued since starting the session
			if !satisfied {
				return newPlan, nil
			}
		}
	}

	// if the request is satisfiable we can continue to the next stage: picking disclosure choices
	disclosureChoices, err := createDisclosureChoicesOverview(irmaConfig, credentials, candidates, locale)
	if err != nil {
		return nil, fmt.Errorf("failed to create disclosure choices overview: %w", err)
	}
	newPlan.DisclosureChoicesOverview = disclosureChoices
	return newPlan, nil
}

func lookupAttrValue(orig *clientmodels.SelectableCredentialInstance, id *irma.AttributeIdentifier) (clientmodels.Attribute, bool) {
	index := slices.IndexFunc(orig.Attributes, func(att clientmodels.Attribute) bool {
		return clientmodels.ClaimPathKey(att.ClaimPath) == clientmodels.ClaimPathKey([]any{id.Type.Name()})
	})
	if index >= 0 {
		return orig.Attributes[index], true
	}
	return clientmodels.Attribute{}, false
}

// =====================================================================================

func choicesToAnswer(choices []clientmodels.DisclosureDisconSelection, request irma.AttributeConDisCon) (*irma.DisclosureChoice, error) {
	result := &irma.DisclosureChoice{
		Attributes: [][]*irma.AttributeIdentifier{},
	}

	for choiceIdx, choice := range choices {
		attrs := []*irma.AttributeIdentifier{}
		for _, cred := range choice.Credentials {
			for _, attr := range cred.AttributePaths {
				attrs = append(attrs, &irma.AttributeIdentifier{
					// this for now assumes only a single claim path item
					Type: irma.NewAttributeTypeIdentifier(
						fmt.Sprintf("%s.%s", cred.CredentialId, attr[0].(string)),
					),
					CredentialHash: cred.CredentialHash,
				})
			}
		}
		// The IRMA proof verifier matches the j-th disclosed attribute
		// against the j-th requested attribute by position
		// (irma.AttributeCon.Satisfy in irma/requests.go). Frontends are
		// allowed to send AttributePaths in any order — usually display order,
		// which createDisclosureChoicesOverview now sets to schema order.
		// Re-sort each choice's attrs back to whichever request con they
		// satisfy so the proof verifies.
		if choiceIdx < len(request) {
			attrs = sortAttrsToMatchRequestCon(attrs, request[choiceIdx])
		}
		result.Attributes = append(result.Attributes, attrs)
	}

	return result, nil
}

// sortAttrsToMatchRequestCon reorders attrs so that, for some con in discon
// they fully satisfy, position matches that con's. If no con matches (the
// frontend selected something unsatisfiable, or the discon is empty), attrs
// is returned unchanged — the verifier will reject it, which is the right
// failure mode.
func sortAttrsToMatchRequestCon(attrs []*irma.AttributeIdentifier, discon irma.AttributeDisCon) []*irma.AttributeIdentifier {
	if len(attrs) == 0 || len(discon) == 0 {
		return attrs
	}
	for _, con := range discon {
		if len(con) != len(attrs) {
			continue
		}
		// Try to map each request entry to a disclosed attr (by Type).
		used := make([]bool, len(attrs))
		ordered := make([]*irma.AttributeIdentifier, 0, len(attrs))
		matched := true
		for _, ar := range con {
			found := -1
			for i, a := range attrs {
				if used[i] {
					continue
				}
				if a.Type == ar.Type {
					found = i
					break
				}
			}
			if found < 0 {
				matched = false
				break
			}
			used[found] = true
			ordered = append(ordered, attrs[found])
		}
		if matched {
			return ordered
		}
	}
	return attrs
}

// =====================================================================================

func (client *Client) HandleUserInteraction(userInteraction clientmodels.SessionUserInteraction) error {
	session, ok := client.sessionManager.GetSession(userInteraction.SessionId)
	if !ok {
		return fmt.Errorf("no session with id %v", userInteraction.SessionId)
	}
	switch userInteraction.Type {
	case clientmodels.UI_Permission:
		payload := userInteraction.Payload.(clientmodels.SessionPermissionInteractionPayload)
		if session.isoMdocSession != nil {
			// org-iso-mdoc flow: the choices go back unconverted, because the ISO
			// session maps them to DCQL queries itself — it holds the query ids from
			// the plan it built and needs them again after the user answers.
			session.isoMdocSession.answer(consentVerdictFrom(payload.Granted), payload.DisclosureChoices)
		} else if session.openid4vpPermissionHandler != nil {
			// OpenID4VP flow: convert UI selections to DisclosureSelections
			selections := disclosureChoicesToOpenID4VPSelections(payload.DisclosureChoices, session.openid4vpQueryIds)
			session.openid4vpPermissionHandler(payload.Granted, selections)
		} else if session.openid4vciPermissionHandler != nil {
			// OpenID4VCI flow: no disclosure choices needed
			session.openid4vciPermissionHandler(payload.Granted)
		} else {
			// IRMA flow
			choices, err := choicesToAnswer(payload.DisclosureChoices, session.irmaDiscloseRequest)
			if err != nil {
				return err
			}
			session.permissionHandler(payload.Granted, choices)
		}
	case clientmodels.UI_EnteredPin:
		payload := userInteraction.Payload.(clientmodels.PinInteractionPayload)
		session.pinHandler(payload.Proceed, payload.Pin)
	case clientmodels.UI_DismissSession:
		session.dismisser.Dismiss()
		// Mark dismissed regardless of protocol: OpenID4VCI's Dismiss does not report
		// it at all, OpenID4VP's only once its goroutine unwinds. finish drops the repeat.
		session.State.Status = clientmodels.Status_Dismissed
		session.finish()
	case clientmodels.UI_PreAuthorizedCode:
		payload := userInteraction.Payload.(clientmodels.SessionPreAuthorizedCodeInteractionPayload)
		session.preAuthorizedCodeHandler(payload.Proceed, payload.TransactionCode)
	case clientmodels.UI_AuthorizationCode:
		payload := userInteraction.Payload.(clientmodels.SessionAuthCodeInteractionPayload)
		// The openid4vci client parses the callback URL; a denial (Proceed=false)
		// passes a nil URL and is handled there before any parsing.
		session.authCodeHandler(payload.Proceed, payload.CallbackURL)
	}

	return nil
}

// NewSession starts a new session, using a caller-supplied id so that the
// mobile UI can mount its session screen synchronously without waiting for
// the first state event.
func (client *Client) NewSession(id int, sessionrequest string) {
	session := client.sessionManager.NewSession(id)
	state := session.State

	var sessionReq SessionRequestData
	err := json.Unmarshal([]byte(sessionrequest), &sessionReq)
	if err != nil {
		irma.Logger.Errorf("failed to parse session request: %v\n", err)
		session.error(err)
		return
	}

	state.Protocol = sessionReq.Protocol
	state.ContinueOnSecondDevice = sessionReq.ContinueOnSecondDevice

	switch sessionReq.Type {
	case irma.ActionDisclosing:
		state.Type = clientmodels.Type_Disclosure
	case irma.ActionIssuing:
		state.Type = clientmodels.Type_Issuance
	case irma.ActionSigning:
		state.Type = clientmodels.Type_Signature
	}

	switch sessionReq.Protocol {
	case clientmodels.Protocol_OpenID4VP:
		switch {
		case sessionReq.DcApi == nil:
			session.dismisser = client.openid4vpClient.NewSession(sessionReq.URL, &openid4vpSessionAdapter{session: session})

		// One app-level entry point, two unrelated exchanges. The app reports
		// whatever protocol identifier the platform handed it and does not have to
		// know which of them carries OpenID4VP — so the branch is on the DC API's
		// own protocol member, not on anything the app decided. See
		// client/isomdoc_session.go.
		case sessionReq.DcApi.Protocol == isomdoc.DcApiProtocolIsoMdoc:
			state.Protocol = clientmodels.Protocol_ISO18013_5
			if sessionReq.DcApi.Origin == "" {
				session.error(fmt.Errorf(
					"org-iso-mdoc session request is missing the caller origin: the platform must supply the origin it authenticated, and the session transcript binds to it"))
				return
			}
			session.dismisser = client.newIsoMdocSession(
				sessionReq.DcApi.Data, sessionReq.DcApi.Origin, session)

		default:
			session.dismisser = client.openid4vpClient.NewDcApiSession(sessionReq.DcApi, &openid4vpSessionAdapter{session: session})
		}
	case clientmodels.Protocol_OpenID4VCI:
		if sessionReq.OpenID4VCIRedirectUri == "" {
			session.error(fmt.Errorf("OpenID4VCI session request is missing openid4vci_redirect_uri"))
			return
		}
		session.dismisser = client.openid4vciClient.NewSession(id, sessionReq.URL, sessionReq.OpenID4VCIRedirectUri, &openid4vciSessionAdapter{session: session})
	default:
		session.dismisser = client.irmaClient.NewSession(sessionrequest, &irmaSessionAdapter{session: session})
	}
}
