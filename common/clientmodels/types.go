package clientmodels

import (
	"encoding/base64"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

const DefaultFallbackLanguage = "en"

// TranslatedString is a map from language code to translated text.
type TranslatedString map[string]string

// TrustedParty represents an issuer, verifier, or scheme manager.
type TrustedParty struct {
	Id string `json:"id"`
	// Display name for the party, resolved to the current locale.
	Name string `json:"name"`
	// Url for the party, resolved to the current locale.
	Url *string `json:"url"`
	// The image data for this party.
	Image *Image `json:"image,omitempty"`
	// The trust chain for this party (if any)
	Parent *TrustedParty `json:"parent"`
	// Whether this party was authenticated, which means something different for
	// each kind of party and is never a scheme-manager assertion:
	//
	//   - a verifier: its authorization request was signed by an end-entity
	//     certificate that chained to a trusted relying-party root, or, over the
	//     Digital Credentials API, false — an unsigned request carries no
	//     certificate to authenticate.
	//   - a credential's issuer: the credential's signature and certificate chain
	//     verified against a trust anchor before it was stored.
	//   - an issuer built from OpenID4VCI metadata: false. That document is
	//     fetched over TLS and unsigned, so nothing binds its name and logo to the
	//     document signer the credentials are checked against, and saying
	//     "verified" would vouch for branding that was never authenticated.
	//
	// It records what was true at the time, and is stored rather than re-derived
	// for anything historical: the certificate that authenticated a past session
	// is not something the wallet keeps.
	Verified bool `json:"verified"`

	// Where the trust in a verified party comes from: a Yivi scheme
	// registration (IRMA), a Yivi-issued relying-party certificate, or a
	// certificate from another anchored CA. Lets the wallet tell "Yivi
	// vouches" apart from "someone else vouches" while both are Verified.
	// Omitted when the party is not verified, or when it is unknown.
	TrustSource TrustSource `json:"trust_source,omitempty"`
	// The display name of the list or authority that vouches, when it is not
	// Yivi (e.g. the organization of the CA that issued the certificate).
	TrustAnchor string `json:"trust_anchor,omitempty"`
	// What the trust rests on, for the wallet's technical details.
	Evidence *TrustEvidence `json:"evidence,omitempty"`
}

// TrustSource is where the trust in a party comes from.
type TrustSource string

const (
	TrustSource_YiviScheme    TrustSource = "yivi_scheme"
	TrustSource_YiviTrustList TrustSource = "yivi_trust_list"
	TrustSource_EuTrustedList TrustSource = "eu_trusted_list"
	TrustSource_Other         TrustSource = "other"
)

// TrustEvidence is what a party's trust rests on: its registration in a Yivi
// scheme, or the certificate it presented. Shown for the curious only.
type TrustEvidence struct {
	// The identifier under which the party is registered (IRMA), e.g.
	// "pbdf-requestors.webshopnoord".
	RegistrationId string `json:"registration_id,omitempty"`
	// The end-entity certificate that authenticated the party (OpenID4VP).
	Certificate *TrustCertificate `json:"certificate,omitempty"`
}

// TrustCertificate describes a certificate by who it names, who issued it and
// until when it is valid (seconds since the epoch).
type TrustCertificate struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer"`
	NotAfter int64  `json:"not_after,omitempty"`
}

type Image struct {
	// Base64-encoded image data
	Base64 string `json:"base64"`
	// The MIME type of the image (e.g. "image/png")
	MimeType *string `json:"mime_type,omitempty"`
}

// ImageFromFile reads an image file from disk and returns it as a base64-encoded Image.
// Returns nil if the path is empty or the file cannot be read.
func ImageFromFile(path string) *Image {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return &Image{Base64: base64.StdEncoding.EncodeToString(data)}
}

// AttributeType indicates the type of an attribute value.
type AttributeType string

const (
	AttributeType_String      AttributeType = "string"
	AttributeType_Bool        AttributeType = "boolean"
	AttributeType_Int         AttributeType = "integer"
	AttributeType_Image       AttributeType = "image"
	AttributeType_Base64Image AttributeType = "base64_image"
)

// AttributeValue holds a single scalar attribute value. Compound types (arrays,
// objects) are represented as multiple Attribute entries with nested claim paths
// instead.
type AttributeValue struct {
	Type AttributeType `json:"type"`

	Int         *int64  `json:"int,omitempty"`
	Bool        *bool   `json:"bool,omitempty"`
	String      *string `json:"string,omitempty"`
	ImagePath   *string `json:"image_path,omitempty"`
	Base64Image *string `json:"base64_image,omitempty"`

	// MimeType is the type of a base64_image, so the app can pick a renderer
	// (an SVG needs another one than a bitmap). Omitted when not recognised.
	MimeType *string `json:"mime_type,omitempty"`

	// DisplayHint is the attribute type's display hint from the scheme, e.g.
	// "yesno" or "currency:EUR", so clients can decide how to render the value.
	// Omitted when the attribute type has no display hint.
	DisplayHint *string `json:"display_hint,omitempty"`
}

// NewAttributeValue converts a scalar Go value into an AttributeValue.
// Only handles scalar types (string, bool, int64, float64). Returns nil for nil
// input. Callers must flatten arrays and objects into separate Attribute entries.
func NewAttributeValue(val any) *AttributeValue {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case string:
		return &AttributeValue{Type: AttributeType_String, String: &v}
	case bool:
		return &AttributeValue{Type: AttributeType_Bool, Bool: &v}
	case int64:
		return &AttributeValue{Type: AttributeType_Int, Int: &v}
	case float64:
		i := int64(v)
		if v == float64(i) {
			return &AttributeValue{Type: AttributeType_Int, Int: &i}
		}
		s := fmt.Sprintf("%g", v)
		return &AttributeValue{Type: AttributeType_String, String: &s}
	default:
		s := fmt.Sprintf("%v", v)
		return &AttributeValue{Type: AttributeType_String, String: &s}
	}
}

// HasValue returns true if this AttributeValue carries an actual value (not just a type constraint).
func (v *AttributeValue) HasValue() bool {
	return v.Int != nil || v.Bool != nil || v.String != nil ||
		v.ImagePath != nil || v.Base64Image != nil
}

// Attribute represents a single claim within a credential.
type Attribute struct {
	// Canonical identifier: the full claim path as an array of strings and integers.
	// Examples:
	//   ["email"]                    — flat IRMA attribute
	//   ["address", "street"]        — nested SD-JWT claim
	//   ["courses", 1]              — specific array element
	//   ["departments", 0, "name"]  — nested object inside array
	//
	// The UI sends this path back verbatim in SelectedCredential.AttributePaths
	// when the user grants disclosure permission.
	ClaimPath []any `json:"claim_path"`

	// Human-readable name for this attribute, resolved to the current locale.
	// Nil for array item attributes where the parent's name serves as the label.
	DisplayName *string `json:"display_name,omitempty"`

	// Optional longer description for this attribute, resolved to the current locale.
	Description *string `json:"description,omitempty"`

	// The actual value of this attribute as provided by the issuer.
	// Nil for section header attributes and unfilled requested attributes.
	Value *AttributeValue `json:"value,omitempty"`

	// The value that a verifier requested for this attribute (if any). The
	// first of RequestedValues; kept until no caller reads it.
	RequestedValue *AttributeValue `json:"requested_value,omitempty"`

	// Every value the verifier allows for this attribute, in request order
	// (DCQL `values`; one for an IRMA required value). Empty when any value
	// will do.
	RequestedValues []AttributeValue `json:"requested_values,omitempty"`

	// IntentToRetain reports whether the verifier declared it will retain this
	// value beyond the transaction (the OpenID4VP mso_mdoc claims parameter of
	// the same name).
	//
	// Set on every mso_mdoc attribute and nil on every other format, rather than
	// set only when true: a declared "will not be retained" is worth showing, and
	// a format with no such concept must not be rendered as though the verifier
	// had declared anything. The distinction is only available through a pointer.
	IntentToRetain *bool `json:"intent_to_retain,omitempty"`

	// SvgId is the SD-JWT VC svg_id the issuer's type metadata gives this
	// claim: the {{placeholder}} name its value fills in the credential's SVG
	// card templates (Credential.Display.SvgTemplates). Empty when none.
	SvgId string `json:"svg_id,omitempty"`
}

// ClaimPathKey produces a deterministic string key from a claim path for use
// in maps. Go slices can't be map keys, so this serializes the path.
//
// Each element is type-prefixed and delimited so different paths can't
// collide via formatting accidents (e.g. ["a b"] vs ["a", "b"]). Whole-value
// float64s — the form JSON unmarshaling produces — are coerced to integer
// form so a JSON-decoded path matches a Go-literal int path. Unknown element
// types fall back to a generic format so callers always get a string.
func ClaimPathKey(path []any) string {
	var sb strings.Builder
	for _, elem := range path {
		sb.WriteByte('|')
		switch v := elem.(type) {
		case nil:
			sb.WriteString("null")
		case string:
			sb.WriteByte('s')
			sb.WriteString(v)
		case float64:
			if !math.IsInf(v, 0) && !math.IsNaN(v) && v == math.Trunc(v) {
				sb.WriteByte('i')
				sb.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
			} else {
				sb.WriteByte('f')
				sb.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
			}
		case int:
			sb.WriteByte('i')
			sb.WriteString(strconv.Itoa(v))
		case int64:
			sb.WriteByte('i')
			sb.WriteString(strconv.FormatInt(v, 10))
		default:
			sb.WriteByte('?')
			fmt.Fprintf(&sb, "%v", v)
		}
	}
	return sb.String()
}

// ClaimPatternKey is ClaimPathKey with every array position (an integer, or
// already null) replaced by the null wildcard: the key of all items alike.
func ClaimPatternKey(path []any) string {
	pattern := make([]any, len(path))
	for i, elem := range path {
		switch v := elem.(type) {
		case int, int64:
			pattern[i] = nil
		case float64:
			if v == math.Trunc(v) {
				pattern[i] = nil
			} else {
				pattern[i] = v
			}
		default:
			pattern[i] = v
		}
	}
	return ClaimPathKey(pattern)
}

// Credential represents a full credential with all its metadata and attribute values.
type Credential struct {
	// The id for this credential. For IRMA/idemix credentials this would look like
	// "pbdf.sidn-pbdf.email", for EUDI credentials this is the VCT URL.
	CredentialId string `json:"credential_id"`
	// Hash over all attribute values and the credential id.
	Hash string `json:"hash"`
	// Base64-encoded image for this credential.
	Image *Image `json:"image,omitempty"`
	// The display name for this credential, resolved to the current locale.
	Name string `json:"name"`
	// All information about the credential issuer.
	Issuer TrustedParty `json:"issuer"`
	// The IDs for all instances of this credential in all different formats.
	CredentialInstanceIds map[CredentialFormat]string `json:"credential_instance_ids"`
	// The number of credential instances left per format (batched issuance).
	BatchInstanceCountsRemaining map[CredentialFormat]*uint `json:"batch_instance_counts_remaining"`
	// All the attributes and their values in this credential.
	// Ordered by the source metadata (IRMA scheme or EUDI issuer metadata).
	// Nested objects and arrays are flattened with full claim paths.
	Attributes []Attribute `json:"attributes"`
	// The date and time (unix format) at which this credential was issued.
	IssuanceDate *int64 `json:"issuance_date"`
	// The date and time (unix format) when this credential expires (0 if no expiry).
	ExpiryDate *int64 `json:"expiry_date"`
	// Whether or not this credential has been revoked.
	Revoked bool `json:"revoked"`
	// Whether or not revocation is supported for this credential.
	RevocationSupported bool `json:"revocation_supported"`
	// Whether this credential is past its expiry date, and whether it is not
	// yet but will be within ExpiringSoonWindow. At most one of the two is
	// true. Both are worked out against the clock when the credential is read
	// for the app (see MarkExpiry), so they are as fresh as that read.
	Expired     bool `json:"expired"`
	ExpiresSoon bool `json:"expires_soon"`
	// URL at which this credential can be issued (if any), resolved to the current locale.
	// Nil when the credential type is Deprecated.
	IssueURL *string `json:"issue_url"`
	// Whether the scheme allows only one credential of this type in the wallet
	// (ShouldBeSingleton): issuing a new one replaces the old one. False for
	// types without a scheme entry.
	IsSingleton bool `json:"is_singleton"`
	// Issuer-provided card styling, resolved to the current locale. Nil when
	// nothing is known.
	Display *CredentialDisplay `json:"display,omitempty"`
	// Whether the scheme no longer issues this credential type, because it or its
	// issuer is deprecated. The credential can still be disclosed, but not obtained
	// again.
	Deprecated bool `json:"deprecated"`
}

// CredentialDisplay is the issuer-provided card styling for a credential:
// colours and background image from the SD-JWT VC "simple" rendering (or
// OpenID4VCI display), SVG card templates, and the dominant colour of the
// credential logo. Every field is optional.
type CredentialDisplay struct {
	// CSS colour as given by the issuer.
	BackgroundColor string `json:"background_color,omitempty"`
	// CSS colour as given by the issuer.
	TextColor string `json:"text_color,omitempty"`
	// Cached background image, base64-encoded like logos.
	BackgroundImage *Image `json:"background_image,omitempty"`
	// "#RRGGBB" dominant colour of the credential logo; empty for SVG or
	// missing logos.
	LogoTint string `json:"logo_tint,omitempty"`
	// Sanitised SVG card templates, in issuer order.
	SvgTemplates []SvgCardTemplate `json:"svg_templates,omitempty"`
}

// IsEmpty reports whether d carries nothing worth sending.
func (d *CredentialDisplay) IsEmpty() bool {
	return d == nil || (d.BackgroundColor == "" && d.TextColor == "" && d.BackgroundImage == nil &&
		d.LogoTint == "" && len(d.SvgTemplates) == 0)
}

// SvgCardTemplate is one SD-JWT VC SVG card template.
type SvgCardTemplate struct {
	// Sanitised SVG source with its {{svg_id}} placeholders intact.
	Svg string `json:"svg"`
	// "portrait" or "landscape".
	Orientation string `json:"orientation,omitempty"`
	// "light" or "dark".
	ColorScheme string `json:"color_scheme,omitempty"`
	// "normal" or "high".
	Contrast string `json:"contrast,omitempty"`
}

// CredentialToLogCredential converts a Credential to a LogCredential, extracting formats
// from CredentialInstanceIds (falling back to BatchInstanceCountsRemaining).
func CredentialToLogCredential(c *Credential) LogCredential {
	formats := make([]CredentialFormat, 0, len(c.CredentialInstanceIds))
	for f := range c.CredentialInstanceIds {
		formats = append(formats, f)
	}
	if len(formats) == 0 {
		for f := range c.BatchInstanceCountsRemaining {
			formats = append(formats, f)
		}
	}
	return LogCredential{
		CredentialId:        c.CredentialId,
		Formats:             formats,
		Image:               c.Image,
		Name:                c.Name,
		Issuer:              c.Issuer,
		Attributes:          c.Attributes,
		IssuanceDate:        c.IssuanceDate,
		ExpiryDate:          c.ExpiryDate,
		Revoked:             c.Revoked,
		RevocationSupported: c.RevocationSupported,
		IssueURL:            c.IssueURL,
		Hash:                c.Hash,
	}
}

// ProblematicCredential describes a stored credential that could not be loaded
// into a full Credential — its metadata failed to resolve (e.g. an SD-JWT-over-IRMA
// credential whose type was dropped from its scheme). It carries just enough
// to show an informative placeholder and, above all, to delete it:
// CredentialInstanceIds maps each format to the storage hash that
// RemoveCredentialsByHash needs, so a credential the wallet cannot render can
// still be removed.
type ProblematicCredential struct {
	// Maps each format this problematic instance exists in to its storage hash,
	// so the wallet can delete it without resolving its metadata.
	CredentialInstanceIds map[CredentialFormat]string `json:"credential_instance_ids"`
	// Human/debug explanation of why the credential could not be loaded.
	Reason string `json:"reason"`
	// The IRMA credential type id the credential was stored under (e.g.
	// "irma-demo.RU.studentCard"). Only IRMA credentials are currently reported
	// as problematic; EUDI credentials degrade per field instead.
	CredentialId string `json:"credential_id,omitempty"`
}

// CredentialDescriptor describes a credential type without any instance-specific values.
// All text fields are resolved to the current locale.
type CredentialDescriptor struct {
	CredentialId string       `json:"credential_id"`
	Name         string       `json:"name"`
	Issuer       TrustedParty `json:"issuer"`
	Category     *string      `json:"category,omitempty"`
	Image        *Image       `json:"image,omitempty"`
	Attributes   []Attribute  `json:"attributes"`
	IssueURL     *string      `json:"issue_url,omitempty"`
	// Whether the scheme allows only one credential of this type in the wallet
	// (ShouldBeSingleton): issuing a new one replaces the old one. False for
	// types without a scheme entry.
	IsSingleton bool `json:"is_singleton"`

	// Format tells the app how to read the claim paths: an mso_mdoc's start
	// with a namespace. Empty when not tied to one format, as for IRMA.
	Format CredentialFormat `json:"format,omitempty"`
}

// CredentialStoreItem is a credential descriptor with FAQ information.
type CredentialStoreItem struct {
	Credential CredentialDescriptor `json:"credential"`
	Faq        Faq                  `json:"faq"`
}

// Faq contains FAQ information for a credential type, resolved to the current locale.
type Faq struct {
	Intro   *string `json:"intro"`
	Purpose *string `json:"purpose"`
	Content *string `json:"content"`
	HowTo   *string `json:"how_to"`
}

// SelectableCredentialInstance represents a single credential instance that
// the user can select for disclosure.
type SelectableCredentialInstance struct {
	// The id for this credential. For IRMA/idemix credentials this would look like
	// "pbdf.sidn-pbdf.email", for EUDI credentials this is the VCT URL.
	CredentialId string `json:"credential_id"`
	// Hash over all attribute values and the credential id.
	Hash string `json:"hash"`
	// Base64-encoded image for this credential.
	Image *Image `json:"image,omitempty"`
	// The display name for this credential, resolved to the current locale.
	Name string `json:"name"`
	// All information about the credential issuer.
	Issuer TrustedParty `json:"issuer"`
	// The credential format for this instance.
	Format CredentialFormat `json:"format"`
	// The number of credential instances left for this credential instance.
	BatchInstanceCountRemaining *uint `json:"batch_instance_count_remaining"`
	// The attributes selectable for disclosure, ordered by source metadata.
	// Requested SD claims appear first (in metadata order), non-SD claims after.
	Attributes []Attribute `json:"attributes"`

	// TODO: IssuanceData + ExpiryDate are mandatory for IRMA credentials, but optional for EUDI credentials.
	// We need to fix this, also in the frontend

	// The date and time (unix format) at which this credential was issued.
	IssuanceDate *int64 `json:"issuance_date"`
	// The date and time (unix format) when this credential expires.
	ExpiryDate *int64 `json:"expiry_date"`
	// Whether or not this credential has been revoked.
	Revoked bool `json:"revoked"`
	// Whether or not revocation is supported for this credential.
	RevocationSupported bool `json:"revocation_supported"`
	// URL at which this credential can be issued (if any), resolved to the current locale.
	// Nil when the credential type is Deprecated.
	IssueURL *string `json:"issue_url"`
	// Whether the scheme allows only one credential of this type in the wallet
	// (ShouldBeSingleton): issuing a new one replaces the old one. False for
	// types without a scheme entry.
	IsSingleton bool `json:"is_singleton"`

	// Whether this card can be shared for this request, as irmago decides it
	// (an IRMA request may accept expired cards, and revocation only counts
	// when a non-revocation proof is asked). Frontends read this rather than
	// deriving it from ExpiryDate or Revoked.
	Usable bool `json:"usable"`
	// Why the card cannot be shared; empty when Usable.
	UnusableReason UnusableReason `json:"unusable_reason"`
	// Whether the scheme no longer issues this credential type, because it or its
	// issuer is deprecated. The credential can still be disclosed, but not obtained
	// again.
	Deprecated bool `json:"deprecated"`
}

// UnusableReason says why a candidate cannot be shared for a request.
type UnusableReason string

const (
	UnusableReason_None    UnusableReason = ""
	UnusableReason_Revoked UnusableReason = "revoked"
	UnusableReason_Expired UnusableReason = "expired"
	UnusableReason_UsedUp  UnusableReason = "used_up"
	// IRMA: the request asks a non-revocation proof for this type and the card
	// was issued without revocation support, so it cannot give one.
	UnusableReason_NotRevocable UnusableReason = "not_revocable"
)

// NewTranslatedString returns a TranslatedString containing the specified string for each supported language,
// or nil when attr is nil.
func NewTranslatedString(value *string) TranslatedString {
	if value == nil {
		return nil
	}
	return map[string]string{
		"":   *value, // raw value
		"en": *value,
		"nl": *value,
	}
}
