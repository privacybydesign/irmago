package client

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/privacybydesign/irmago/common/clientmodels"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/irmaclient"
)

func (client *Client) GetCredentialStore() ([]*clientmodels.CredentialStoreItem, error) {
	irmaConfig := client.irmaClient.Configuration
	locale := client.locale()
	result := []*clientmodels.CredentialStoreItem{}

	for _, cred := range irmaConfig.CredentialTypes {
		if !cred.IsInCredentialStore {
			continue
		}
		// Adding one would only lead to an issuer that no longer issues it.
		if irmaConfig.CredentialTypeDeprecated(cred.Identifier()) {
			continue
		}

		issuerId := cred.IssuerIdentifier()
		issuer, ok := irmaConfig.Issuers[issuerId]

		if !ok {
			return nil, fmt.Errorf("failed to get issuer info for %s", issuerId.String())
		}

		if cred.IssueURL == nil {
			return nil, fmt.Errorf("encountered credential store item without issue url: %s", issuerId.String())
		}

		attributes := []clientmodels.Attribute{}

		for _, attr := range sortedAttributeTypes(cred.AttributeTypes) {
			if attr.RevocationAttribute {
				continue
			}
			dn, _ := attr.ResolveTexts(locale)
			attributes = append(attributes, clientmodels.Attribute{
				ClaimPath:   []any{attr.ID},
				DisplayName: dn,
				Value: &clientmodels.AttributeValue{
					Type:        displayHintToAttributeType(attr.DisplayHint),
					DisplayHint: displayHintPtr(attr.DisplayHint),
				},
			})
		}

		name, category, issueURL := cred.ResolveTexts(locale)

		// The FAQ is its own text bundle: one language for all four fields.
		introTS, purposeTS := cred.FAQIntro.ToClientmodels(), cred.FAQPurpose.ToClientmodels()
		contentTS, howtoTS := cred.FAQContent.ToClientmodels(), cred.FAQHowto.ToClientmodels()
		faqLang := clientmodels.BundleLanguage(locale, introTS, purposeTS, contentTS, howtoTS)

		result = append(result, &clientmodels.CredentialStoreItem{
			Credential: clientmodels.CredentialDescriptor{
				CredentialId: cred.Identifier().String(),
				Name:         name,
				Issuer:       issuer.ToTrustedParty(irmaConfig, locale),
				IssueURL:     issueURL,
				Category:     category,
				Image:        clientmodels.ImageFromFile(cred.Logo(irmaConfig)),
				Attributes:   attributes,
			},
			Faq: clientmodels.Faq{
				Intro:   clientmodels.PtrIfNonEmpty(introTS[faqLang]),
				Purpose: clientmodels.PtrIfNonEmpty(purposeTS[faqLang]),
				Content: clientmodels.PtrIfNonEmpty(contentTS[faqLang]),
				HowTo:   clientmodels.PtrIfNonEmpty(howtoTS[faqLang]),
			},
		})
	}

	return result, nil
}

// createIssuanceBundle builds an IssuanceBundle from one inner con. Attrs from
// the con are grouped by credential type — each unique credential type yields
// one CredentialDescriptor in the bundle. Credential types the user already
// has in the wallet (i.e., every attr's CredentialHash is non-empty) are
// filtered out: the bundle represents the credentials the user must still
// issue to satisfy this option. A partially-owned con therefore yields a
// bundle holding only the missing credentials.
func createIssuanceBundle(
	irmaConfig *irma.Configuration,
	attrs []*irmaclient.DisclosureCandidate,
	locale string,
) (*clientmodels.IssuanceBundle, error) {
	// Group attrs by credential type identifier, preserving first-seen order.
	byType := map[string][]*irmaclient.DisclosureCandidate{}
	order := []string{}
	for _, a := range attrs {
		id := a.Type.CredentialTypeIdentifier().String()
		if _, exists := byType[id]; !exists {
			order = append(order, id)
		}
		byType[id] = append(byType[id], a)
	}

	descriptors := []*clientmodels.CredentialDescriptor{}
	for _, id := range order {
		attrsForType := byType[id]

		// Skip credential types whose attrs all reference an existing wallet
		// credential (non-empty CredentialHash). The user already has these;
		// they don't need to be re-issued.
		needsIssuance := false
		for _, a := range attrsForType {
			if a.CredentialHash == "" {
				needsIssuance = true
				break
			}
		}
		if !needsIssuance {
			continue
		}

		desc, err := createCredentialDescriptor(irmaConfig, attrsForType, locale)
		if err != nil {
			return nil, err
		}
		descriptors = append(descriptors, desc)
	}

	return &clientmodels.IssuanceBundle{Credentials: descriptors}, nil
}

// createCredentialDescriptor builds a descriptor for the first credential type
// in attrs. All attrs must belong to that credential type — group inputs by
// type beforehand (see createIssuanceBundle).
func createCredentialDescriptor(
	irmaConfig *irma.Configuration,
	attrs []*irmaclient.DisclosureCandidate,
	locale string,
) (*clientmodels.CredentialDescriptor, error) {
	id := attrs[0].Type.CredentialTypeIdentifier()
	info, ok := irmaConfig.CredentialTypes[id]

	if !ok {
		return nil, fmt.Errorf("failed to find credential info for %s", id.String())
	}

	issuerId := info.IssuerIdentifier()
	issuer := irmaConfig.Issuers[issuerId]
	attributes := []clientmodels.Attribute{}

	// only put the requested attributes in the descriptor
	for _, at := range attrs {
		for _, a := range info.AttributeTypes {
			if a.GetAttributeTypeIdentifier() == at.Type {
				requestedValue := &clientmodels.AttributeValue{
					Type: clientmodels.AttributeType_String,
				}
				if at.Value != nil {
					s := at.Value["en"]
					if s == "" {
						s = at.Value[""]
					}
					requestedValue.String = &s
				}
				dn, _ := a.ResolveTexts(locale)
				attributes = append(attributes, clientmodels.Attribute{
					ClaimPath:      []any{a.ID},
					DisplayName:    dn,
					RequestedValue: requestedValue,
				})
			}
		}
	}

	// Display in schema order rather than the verifier's request order.
	attributes = sortAttributesBySchema(attributes, info)

	name, category, issueURL := info.ResolveTexts(locale)
	return &clientmodels.CredentialDescriptor{
		CredentialId: info.Identifier().String(),
		Name:         name,
		Issuer:       issuer.ToTrustedParty(irmaConfig, locale),
		Category:     category,
		Image:        clientmodels.ImageFromFile(info.Logo(irmaConfig)),
		Attributes:   attributes,
		IssueURL:     issueURLUnlessDeprecated(irmaConfig, id, issueURL),
	}, nil
}

// issueURLUnlessDeprecated returns issueURL, or nil when the scheme no longer
// issues the credential type: its issue URL can outlive the issuer behind it, as
// iDIN's did. Without an issue URL the app offers no way to obtain it.
func issueURLUnlessDeprecated(irmaConfig *irma.Configuration, id irma.CredentialTypeIdentifier, issueURL *string) *string {
	if irmaConfig.CredentialTypeDeprecated(id) {
		return nil
	}
	return issueURL
}

func getCredentialDescriptor(irmaConfig *irma.Configuration, id irma.CredentialTypeIdentifier, locale string) (*clientmodels.CredentialDescriptor, error) {
	info, ok := irmaConfig.CredentialTypes[id]

	if !ok {
		return nil, fmt.Errorf("failed to find credential info for %s", id.String())
	}

	issuerId := info.IssuerIdentifier()
	issuer := irmaConfig.Issuers[issuerId]
	attributes := []clientmodels.Attribute{}

	for _, at := range sortedAttributeTypes(info.AttributeTypes) {
		if at.RevocationAttribute {
			continue
		}
		dn, _ := at.ResolveTexts(locale)
		attributes = append(attributes, clientmodels.Attribute{
			ClaimPath:   []any{at.ID},
			DisplayName: dn,
			Value: &clientmodels.AttributeValue{
				Type: clientmodels.AttributeType_String,
			},
		})
	}

	name, category, issueURL := info.ResolveTexts(locale)
	return &clientmodels.CredentialDescriptor{
		CredentialId: info.Identifier().String(),
		Name:         name,
		Issuer:       issuer.ToTrustedParty(irmaConfig, locale),
		Category:     category,
		Image:        clientmodels.ImageFromFile(info.Logo(irmaConfig)),
		Attributes:   attributes,
		IssueURL:     issueURLUnlessDeprecated(irmaConfig, id, issueURL),
	}, nil
}

// credentialInfoListToSchemaless converts IRMA credential instances to the
// schemaless client model. It is resilient by design: a single credential whose
// type is no longer in the configuration, or that cannot be hashed, is isolated
// as a ProblematicCredential (which still carries its storage hash, so it can be
// deleted) instead of failing the whole list. One corrupt credential must never
// blank the overview.
func credentialInfoListToSchemaless(irmaConfig *irma.Configuration, creds irma.CredentialInfoList, locale string) ([]*clientmodels.Credential, []*clientmodels.ProblematicCredential) {
	result := []*clientmodels.Credential{}
	intermediateResult := map[string]*clientmodels.Credential{}
	problematic := []*clientmodels.ProblematicCredential{}
	problematicByHash := map[string]*clientmodels.ProblematicCredential{}

	// addProblematic records a credential that could not be loaded. When instanceKey
	// is non-empty, instances of the same logical credential in different formats
	// are merged into one entry (all their hashes kept, so all are deletable).
	addProblematic := func(instanceKey string, format clientmodels.CredentialFormat, hash, credId, reason string) {
		if instanceKey != "" {
			if p, ok := problematicByHash[instanceKey]; ok {
				p.CredentialInstanceIds[format] = hash
				return
			}
		}
		p := &clientmodels.ProblematicCredential{
			CredentialInstanceIds: map[clientmodels.CredentialFormat]string{format: hash},
			Reason:                reason,
			CredentialId:          credId,
		}
		if instanceKey != "" {
			problematicByHash[instanceKey] = p
		}
		problematic = append(problematic, p)
	}

	// loop over all credentials and immediately combine them when they're the same
	// attributes + credential ID in different credential formats
	for _, cred := range creds {
		format := clientmodels.CredentialFormat(cred.CredentialFormat)
		id := cred.Identifier()

		instanceHash, err := hashAttributesAndCredType(cred)
		if err != nil {
			addProblematic("", format, cred.Hash, id.String(),
				fmt.Sprintf("failed to hash attributes and cred type: %v", err))
			continue
		}

		// if there's an existing instance we just add some format specific info
		// and combine the two formats into a single credential result
		if existing, ok := intermediateResult[instanceHash]; ok {
			existing.BatchInstanceCountsRemaining[format] = cred.InstanceCount
			existing.CredentialInstanceIds[format] = cred.Hash
			existing.Revoked = existing.Revoked || cred.Revoked
			existing.RevocationSupported = existing.RevocationSupported || cred.RevocationSupported
		} else
		// if there's no existing one we create a new one
		{
			info, ok := irmaConfig.CredentialTypes[id]

			if !ok {
				addProblematic(instanceHash, format, cred.Hash, id.String(),
					fmt.Sprintf("unknown credential type %s", id.String()))
				continue
			}

			issuerId := info.IssuerIdentifier()
			issuer := irmaConfig.Issuers[issuerId]
			attributes := []clientmodels.Attribute{}

			for _, at := range sortedAttributeTypes(info.AttributeTypes) {
				if at.RevocationAttribute {
					continue
				}
				attrValue := cred.Attributes[at.GetAttributeTypeIdentifier()]
				if at.IsOptional() && len(attrValue) == 0 {
					continue
				}
				dn, description := at.ResolveTexts(locale)
				attributes = append(attributes, clientmodels.Attribute{
					ClaimPath:   []any{at.ID},
					DisplayName: dn,
					Description: description,
					Value:       buildAttributeValue(at.DisplayHint, &attrValue),
				})
			}

			name, _, issueURL := info.ResolveTexts(locale)
			newCred := clientmodels.Credential{
				CredentialId: cred.Identifier().String(),
				Hash:         instanceHash,
				Image:        clientmodels.ImageFromFile(info.Logo(irmaConfig)),
				Name:         name,
				Issuer:       issuer.ToTrustedParty(irmaConfig, locale),
				CredentialInstanceIds: map[clientmodels.CredentialFormat]string{
					format: cred.Hash,
				},
				BatchInstanceCountsRemaining: map[clientmodels.CredentialFormat]*uint{
					format: cred.InstanceCount,
				},
				Attributes:          attributes,
				Revoked:             cred.Revoked,
				RevocationSupported: cred.RevocationSupported,
				IssueURL:            issueURLUnlessDeprecated(irmaConfig, cred.Identifier(), issueURL),
				Deprecated:          irmaConfig.CredentialTypeDeprecated(cred.Identifier()),
			}

			issuanceDate := time.Time(cred.SignedOn).Unix()
			newCred.IssuanceDate = &issuanceDate

			expiryDate := time.Time(cred.Expires).Unix()
			newCred.ExpiryDate = &expiryDate

			intermediateResult[instanceHash] = &newCred
		}
	}

	for _, credential := range intermediateResult {
		result = append(result, credential)
	}

	return result, problematic
}

// GetCredentials returns every credential the wallet can render, plus a list of
// the credentials it has stored but cannot load into a full Credential (see
// ProblematicCredential — e.g. an SD-JWT-over-IRMA credential whose type was
// dropped from its scheme). Both come from one pass, so they are a consistent snapshot, and
// each problematic entry carries the storage hash(es) needed to delete it. A
// single bad credential is never fatal; the error is reserved for a total EUDI
// store-read failure, and even then the IRMA credentials that did load are
// returned so a caller can surface the error without blanking the overview.
func (client *Client) GetCredentials() ([]*clientmodels.Credential, []*clientmodels.ProblematicCredential, error) {
	// Get IRMA + SDJWT-over-IRMA credentials, filter out keyshare credentials
	creds := client.getIrmaCredentialInfoList()
	creds = filterOutKeyshareCredentials(client.irmaClient.Configuration, creds)

	irmaCreds, problematic := credentialInfoListToSchemaless(client.irmaClient.Configuration, creds, client.locale())
	client.markRefusedForIssuerKey(irmaCreds)

	// Get EUDI credentials and convert to the same format, then combine with IRMA credentials.
	oidCreds, err := client.listEudiCredentials()
	if err != nil {
		return irmaCreds, problematic, fmt.Errorf("failed to get OID4VCI credentials from storage: %v", err)
	}

	return append(irmaCreds, oidCreds...), problematic, nil
}

// getCredentialsIncludingKeyshare returns the same credentials as GetCredentials
// but without filtering out keyshare credentials, so they can be considered for
// disclosure during session permission flows. Problematic credentials are dropped
// (they cannot be disclosed), but a single bad IRMA credential no longer fails the
// whole set.
func (client *Client) getCredentialsIncludingKeyshare() ([]*clientmodels.Credential, error) {
	creds := client.getIrmaCredentialInfoList()

	irmaCreds, _ := credentialInfoListToSchemaless(client.irmaClient.Configuration, creds, client.locale())
	client.markRefusedForIssuerKey(irmaCreds)

	oidCreds, err := client.listEudiCredentials()
	if err != nil {
		return nil, fmt.Errorf("failed to get OID4VCI credentials from storage: %v", err)
	}

	return append(irmaCreds, oidCreds...), nil
}

// markRefusedForIssuerKey marks as revoked the credentials whose idemix instance verifiers
// refuse because the issuer withdrew the key that signed it (see
// irma.MetadataAttribute.SignedAfterKeyExpiry). An issuer does that by giving its old keys
// expiry date -1 in a scheme update.
//
// The stored revocation flag is left alone: this is worked out from the scheme on every call,
// so it follows scheme updates in both directions.
func (client *Client) markRefusedForIssuerKey(creds []*clientmodels.Credential) {
	// The credential list only has the hash of each idemix instance. The key counter and
	// signing date are in the attribute list that has that hash.
	refused := map[string]bool{}
	checked := map[irma.CredentialTypeIdentifier]bool{}
	for _, cred := range creds {
		hash, ok := cred.CredentialInstanceIds[clientmodels.Format_Idemix]
		if !ok {
			continue
		}
		credType := irma.NewCredentialTypeIdentifier(cred.CredentialId)
		if !checked[credType] {
			checked[credType] = true
			for i := 0; ; i++ {
				attrs := client.irmaClient.Attributes(credType, i)
				if attrs == nil {
					break
				}
				r, err := attrs.SignedAfterKeyExpiry()
				if err != nil {
					common.Logger.Warnf("could not check the key of credential %s: %v", credType, err)
					continue
				}
				refused[attrs.Hash()] = r
			}
		}
		if refused[hash] {
			cred.Revoked = true
		}
	}
}

// filterOutKeyshareCredentials removes credentials that are used for keyshare server enrollment.
func filterOutKeyshareCredentials(conf *irma.Configuration, creds irma.CredentialInfoList) irma.CredentialInfoList {
	keyshareCredTypes := make(map[irma.CredentialTypeIdentifier]struct{})
	for _, scheme := range conf.SchemeManagers {
		if scheme.KeyshareAttribute != "" {
			credType := irma.NewAttributeTypeIdentifier(scheme.KeyshareAttribute).CredentialTypeIdentifier()
			keyshareCredTypes[credType] = struct{}{}
		}
	}

	filtered := make(irma.CredentialInfoList, 0, len(creds))
	for _, cred := range creds {
		if _, isKeyshare := keyshareCredTypes[cred.Identifier()]; !isKeyshare {
			filtered = append(filtered, cred)
		}
	}
	return filtered
}

func displayHintToAttributeType(s string) clientmodels.AttributeType {
	result := clientmodels.AttributeType_String
	switch s {
	case "portraitPhoto":
		result = clientmodels.AttributeType_Base64Image
	case "yesno":
		result = clientmodels.AttributeType_Bool
	}
	return result
}

func displayHintPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// buildAttributeValue creates an AttributeValue with the value in the correct field
// based on the attribute's display hint.
func buildAttributeValue(displayHint string, rawValue *irma.TranslatedString) *clientmodels.AttributeValue {
	attrType := displayHintToAttributeType(displayHint)
	val := &clientmodels.AttributeValue{Type: attrType, DisplayHint: displayHintPtr(displayHint)}
	if rawValue == nil {
		return val
	}
	s := (*rawValue)["en"]
	if s == "" {
		s = (*rawValue)[""]
	}
	switch attrType {
	case clientmodels.AttributeType_Base64Image:
		val.Base64Image = &s
		val.SetImageMimeType()
	case clientmodels.AttributeType_Bool:
		switch strings.ToLower(s) {
		case "yes":
			t := true
			val.Bool = &t
		case "no":
			f := false
			val.Bool = &f
		default:
			val.Type = clientmodels.AttributeType_String
			val.String = &s
		}
	default:
		val.String = &s
	}
	return val
}

// SatisfiesRequestedAttributes checks that `given` contains everything needed to satisfy `requested`.
// Returns ok + list of issues with paths (e.g. "address.street", "roles[2]").
func SatisfiesRequestedAttributes(given, requested []clientmodels.Attribute) (bool, []string) {
	var issues []string
	checkAttributeList(&issues, "", given, requested)
	return len(issues) == 0, issues
}

func checkAttributeList(issues *[]string, path string, given, requested []clientmodels.Attribute) {
	givenByID := make(map[string]clientmodels.Attribute, len(given))
	for _, g := range given {
		givenByID[clientmodels.ClaimPathKey(g.ClaimPath)] = g
	}

	for _, r := range requested {
		key := clientmodels.ClaimPathKey(r.ClaimPath)
		p := joinPath(path, key)

		g, ok := givenByID[key]
		if !ok {
			*issues = append(*issues, fmt.Sprintf("missing attribute: %s", p))
			continue
		}

		// No requested constraint/value => existence is enough.
		if r.RequestedValue == nil {
			continue
		}

		// If a constraint is requested, we need a given value.
		if g.Value == nil {
			*issues = append(*issues, fmt.Sprintf("missing value for attribute: %s", p))
			continue
		}

		checkValueSatisfies(issues, p, *g.Value, *r.RequestedValue)
	}
}

func checkValueSatisfies(issues *[]string, path string, given clientmodels.AttributeValue, req clientmodels.AttributeValue) {
	// Skip all checks when the requester didn't specify a value. RequestedValue
	// with only Type set is a type *hint* (often filled from the schema) — not
	// a constraint. Only enforce when an actual value is specified.
	if req.String == nil && req.Int == nil && req.Bool == nil &&
		req.ImagePath == nil && req.Base64Image == nil {
		return
	}

	// Enforce type when requested type is set.
	if req.Type != "" && given.Type != req.Type {
		*issues = append(*issues, fmt.Sprintf("type mismatch at %s: have %q want %q", path, given.Type, req.Type))
		return
	}

	switch req.Type {
	case clientmodels.AttributeType_Int:
		if req.Int == nil {
			return
		}
		if given.Int == nil || *given.Int != *req.Int {
			*issues = append(*issues, fmt.Sprintf("int mismatch at %s", path))
		}

	case clientmodels.AttributeType_Bool:
		if req.Bool == nil {
			return
		}
		if given.Bool == nil || *given.Bool != *req.Bool {
			*issues = append(*issues, fmt.Sprintf("bool mismatch at %s", path))
		}

	case clientmodels.AttributeType_String:
		if req.String == nil {
			return
		}
		if given.String == nil {
			*issues = append(*issues, fmt.Sprintf("string missing at %s", path))
			return
		}
		if *given.String != *req.String {
			*issues = append(*issues, fmt.Sprintf("string mismatch at %s", path))
		}

	case clientmodels.AttributeType_Image:
		if req.ImagePath == nil {
			return
		}
		if given.ImagePath == nil || *given.ImagePath != *req.ImagePath {
			*issues = append(*issues, fmt.Sprintf("image mismatch at %s", path))
		}

	case clientmodels.AttributeType_Base64Image:
		if req.Base64Image == nil {
			return
		}
		if given.Base64Image == nil || *given.Base64Image != *req.Base64Image {
			*issues = append(*issues, fmt.Sprintf("base64 image mismatch at %s", path))
		}

	default:
		// Unknown / empty requested type => treat as "presence already checked"
	}
}

func joinPath(prefix, id string) string {
	if prefix == "" {
		return id
	}
	return strings.Join([]string{prefix, id}, ".")
}

// sortedAttributeTypes returns attribute types sorted by DisplayIndex.
// Attributes with a DisplayIndex come first (ordered by index), followed by
// those without (in their original schema order).
func sortedAttributeTypes(attrs []*irma.AttributeType) []*irma.AttributeType {
	sorted := make([]*irma.AttributeType, len(attrs))
	copy(sorted, attrs)
	slices.SortStableFunc(sorted, func(a, b *irma.AttributeType) int {
		aHas := a.DisplayIndex != nil
		bHas := b.DisplayIndex != nil
		if aHas && bHas {
			return *a.DisplayIndex - *b.DisplayIndex
		}
		if aHas {
			return -1
		}
		if bHas {
			return 1
		}
		return 0
	})
	return sorted
}

// listEudiCredentials renders every stored OpenID4VC credential, across formats.
// Each format lists its own storage; the union is ordered by format so the
// result is stable across calls.
func (client *Client) listEudiCredentials() ([]*clientmodels.Credential, error) {
	formats := slices.Sorted(maps.Keys(client.credentialFormats))
	var result []*clientmodels.Credential
	for _, format := range formats {
		creds, err := client.credentialFormats[format].Store.List()
		if err != nil {
			return nil, fmt.Errorf("failed to list %s credentials: %w", format, err)
		}
		result = append(result, creds...)
	}
	return result, nil
}
