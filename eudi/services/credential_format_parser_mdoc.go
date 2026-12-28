package services

import (
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
)

// mdocCredentialFormatParser is the mso_mdoc implementation of
// CredentialFormatParser.
type mdocCredentialFormatParser struct {
	verifier *mdoc.Verifier
}

// NewMdocCredentialFormatParser creates a CredentialFormatParser for
// mso_mdoc credentials, verifying issuerAuth against the given verifier's
// trust roots.
func NewMdocCredentialFormatParser(verifier *mdoc.Verifier) CredentialFormatParser {
	return &mdocCredentialFormatParser{verifier: verifier}
}

func (p *mdocCredentialFormatParser) ParseAndVerify(raw, _ string, holderBindingKeyRequired bool) (*ParsedCredential, error) {
	encoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to base64url-decode mdoc credential: %w", err)
	}
	m, err := decodeIssuedMdoc(encoded)
	if err != nil {
		return nil, err
	}

	resolved, result := p.verifier.VerifyAllDisclosedNamespaces(m)
	if !result.Valid {
		return nil, fmt.Errorf("mdoc verification failed: %s", result.Error)
	}

	// A credential that carries no elements is refused rather than stored.
	//
	// result.Valid does not cover this, and is not meant to: the digest check
	// proves every element present is authentic, which is vacuously true of a
	// document presenting none, and mdoc.VerificationResult.RequireElements
	// exists precisely because "Valid" answers "is what I received genuine",
	// never "did I receive anything". There is no requested element set at
	// issuance to hand RequireElements, but there is still a floor: ISO/IEC
	// 18013-5 has `IssuerNameSpaces = {+ NameSpace => [+ IssuerSignedItemBytes]}`,
	// one or more, so a document with an empty nameSpaces map is malformed.
	//
	// Without this the wallet stored an attribute-less credential: a card with no
	// rows, which no DCQL query can ever match, and no error anywhere saying why.
	if len(resolved) == 0 {
		return nil, fmt.Errorf(
			"mdoc for docType %q discloses no elements; ISO/IEC 18013-5 requires at least one namespace carrying at least one element",
			result.DocType)
	}
	if holderBindingKeyRequired && result.DeviceKey == nil {
		return nil, fmt.Errorf("mdoc has no usable deviceKeyInfo but cryptographic key binding was required")
	}

	// Keep what the CBOR types said across the JSON cache: byte strings become
	// typed data URIs and tagged dates their text, so a portrait renders as a
	// picture and a birth date as a date. See NormalizeMdocClaimValues.
	NormalizeMdocClaimValues(resolved)

	// Then give the values the shapes they will have when read back from the
	// database, so the offer screen (which reads this map) and the credential list
	// (which reads the stored column) cannot disagree: a CBOR integer arrives as
	// uint64, which the attribute converter does not know, and comes back from
	// JSON as float64, which it does. See JSONShapedMdocNamespaces.
	namespaces, err := JSONShapedMdocNamespaces(resolved)
	if err != nil {
		return nil, fmt.Errorf("failed to normalise mdoc element values: %w", err)
	}

	// Store the issuer-signed structure only — DeviceSigned is attached
	// fresh at every presentation (see mdoc_dcql.PrepareDisclosure).
	rawBytes, err := cbor.Marshal(mdoc.MDoc{DocType: m.DocType, IssuerSigned: m.IssuerSigned})
	if err != nil {
		return nil, fmt.Errorf("failed to re-encode mdoc for storage: %w", err)
	}

	parsedMdoc := &ParsedMdoc{
		// result.DocType, not m.DocType: the verifier reports the docType from the
		// signed MSO, while m.DocType is the document envelope's own copy, which no
		// signature covers. The two are now required to be equal for verification to
		// succeed at all, so this is belt-and-braces — but this value becomes the
		// credential's type, which DCQL doctype_value matching and relying-party
		// authorization key off, so it should visibly come from the signed side.
		DocType:         result.DocType,
		Namespaces:      namespaces,
		ValidityInfo:    result.ValidityInfo,
		StatusReference: result.StatusReference,
	}
	if result.DeviceKey != nil {
		thumbprint, err := jwkThumbprintFromECDSAPublicKey(result.DeviceKey)
		if err != nil {
			return nil, fmt.Errorf("failed to compute device key thumbprint: %w", err)
		}
		parsedMdoc.DeviceKey = result.DeviceKey
		parsedMdoc.DeviceKeyThumbprint = thumbprint
	}

	return &ParsedCredential{
		Format:                   models.CredentialFormatMsoMdoc,
		VerifiableCredentialType: result.DocType,
		// result.IssuerIdentifier, not the credentialIssuer parameter: the
		// parameter is the OpenID4VCI issuer the wallet fetched from, which says
		// where the credential arrived from rather than who signed it, and which
		// nothing in the credential attests. result.IssuerIdentifier comes from
		// the document signer certificate whose chain verified above, so it is
		// the issuer identity the credential actually carries — the same rule the
		// SD-JWT VC parser follows, and it feeds the same storage hash.
		IssuerIdentifier:   result.IssuerIdentifier,
		RawCredentialBytes: rawBytes,
		IssuedAt:           unixPtrIfNotZero(result.ValidityInfo.Signed),
		ExpiresAt:          unixPtrIfNotZero(result.ValidityInfo.ValidUntil),
		NotBefore:          unixPtrIfNotZero(result.ValidityInfo.ValidFrom),
		Mdoc:               parsedMdoc,
	}, nil
}

func (p *mdocCredentialFormatParser) CheckBatch(batch []*ParsedCredential) error {
	seen := make(map[string]bool, len(batch))
	for i, pc := range batch {
		if pc.Mdoc == nil {
			return fmt.Errorf("credential %d is not an mdoc (format %q)", i, pc.Format)
		}
		if pc.Mdoc.DeviceKeyThumbprint == "" {
			continue
		}
		if seen[pc.Mdoc.DeviceKeyThumbprint] {
			return fmt.Errorf("credential %d reuses a device key already used earlier in this batch", i)
		}
		seen[pc.Mdoc.DeviceKeyThumbprint] = true
	}
	return requireIdenticalBatchInstances(batch, mdocBatchInstanceContent)
}

func jwkThumbprintFromECDSAPublicKey(pub any) (string, error) {
	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return "", fmt.Errorf("convert ecdsa pub key to jwk: %w", err)
	}
	thumbprintBytes, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("compute thumbprint: %w", err)
	}
	return hex.EncodeToString(thumbprintBytes), nil
}

// unixPtrIfNotZero returns a pointer to t.Unix(), or nil if t is the zero
// time.Time (i.e. the underlying claim was absent).
func unixPtrIfNotZero(t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}
	x := t.Unix()
	return &x
}

// decodeIssuedMdoc reads the credential an issuer returns at the OpenID4VCI
// credential endpoint, which is not one fixed shape in practice.
//
// OpenID4VCI's mso_mdoc profile says the credential is the base64url-encoded
// CBOR of an IssuerSigned structure, and a Document (docType + issuerSigned) is
// the natural thing to send when the docType has to travel with it. The EUDI
// reference issuer sends neither: it returns a whole DeviceResponse envelope,
// documents array and all (see cbor2elems in its app/services/formatters.py, which reads
// its own output back as documents[0].issuerSigned). Decoding that into a
// Document silently produced a zero-valued struct, so the credential failed with
// "empty COSE_Sign1" — a decode mismatch reported as if the issuer's signature
// were malformed.
//
// Reading is therefore permissive across all three, matching decodeCoseSign1's
// reasoning in the mdoc package: nothing here is trusted on the strength of its
// container, since the MSO's signature and its docType are checked afterwards
// either way.
func decodeIssuedMdoc(encoded []byte) (*mdoc.MDoc, error) {
	// Document first: it carries the envelope docType, which the verifier binds
	// to the signed one.
	var doc mdoc.MDoc
	if err := mdoc.Unmarshal(encoded, &doc); err == nil && len(doc.IssuerSigned.IssuerAuth) > 0 {
		return &doc, nil
	}

	var resp mdoc.DeviceResponse
	if err := mdoc.Unmarshal(encoded, &resp); err == nil && len(resp.Documents) > 0 {
		if len(resp.Documents) > 1 {
			return nil, fmt.Errorf("mdoc credential holds %d documents; expected exactly one", len(resp.Documents))
		}
		if len(resp.Documents[0].IssuerSigned.IssuerAuth) == 0 {
			return nil, fmt.Errorf("mdoc credential's document carries no issuerAuth")
		}
		return &resp.Documents[0], nil
	}

	// Bare IssuerSigned: no envelope docType exists to bind, so it is taken from
	// the MSO the issuer signed. Leaving it empty would fail the verifier's
	// docType check against a value the issuer never sent.
	var issuerSigned mdoc.IssuerSigned
	if err := mdoc.Unmarshal(encoded, &issuerSigned); err == nil && len(issuerSigned.IssuerAuth) > 0 {
		docType, err := mdoc.DocTypeFromIssuerAuth(issuerSigned.IssuerAuth)
		if err != nil {
			return nil, fmt.Errorf("failed to read docType from issuerAuth: %w", err)
		}
		return &mdoc.MDoc{DocType: docType, IssuerSigned: issuerSigned}, nil
	}

	return nil, fmt.Errorf("mdoc credential is neither a Document, a DeviceResponse nor an IssuerSigned structure")
}
