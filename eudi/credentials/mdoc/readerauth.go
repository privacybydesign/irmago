package mdoc

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/eudi/utils"
	cose "github.com/veraison/go-cose"
)

// Mdoc reader authentication, ISO/IEC 18013-5 9.1.4.
//
// 9.1.4.4: the reader signs ReaderAuthenticationBytes =
// #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])
// in an untagged COSE_Sign1 with a null payload (detached content) and a
// zero-length external_aad. alg goes in the protected header; x5chain (at least
// one certificate, the reader's first) in the unprotected header. Only the
// signature travels: the wallet rebuilds the signed bytes itself (NOTE 1). It is
// the same job as deviceSignature (9.1.3.6), in the other direction.
//
// ItemsRequestBytes is never re-encoded: 9.1.4.4 requires the same bytes as in
// the request, so DocRequest.ItemsRequest keeps them as received. Re-serialising
// a parsed request gives different bytes and fails a valid signature.
//
// 18013-5 makes readerAuth optional and leaves enforcement to the deployment, so
// this file verifies and reports and never ends a session itself. The wallet's
// policy is at VerifyReaderAuth and enforced by its caller.

// isoMdocReaderAuthEKU is the reader authentication usage of 18013-5 Table B.6
// (mdlReaderAuth).
var isoMdocReaderAuthEKU = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 6}

// isoGenericMdocReaderAuthEKU is the ISO/IEC 23220-4 reader usage, accepted too
// because this package handles mdocs in general, not only driving licences.
var isoGenericMdocReaderAuthEKU = asn1.ObjectIdentifier{1, 0, 23220, 4, 1, 6}

// mdocReaderAuthEKUs are the extended key usages accepted as evidence that a leaf
// certificate is authorized to authenticate an mdoc reader.
var mdocReaderAuthEKUs = []asn1.ObjectIdentifier{
	isoMdocReaderAuthEKU,
	isoGenericMdocReaderAuthEKU,
}

// ReaderAuthentication is the structure of 9.1.4.4 that a reader signs and the
// mdoc rebuilds. ItemsRequest is the tag-24 ItemsRequestBytes byte for byte as
// received: re-encoding it would break valid signatures.
type ReaderAuthentication struct {
	_                 struct{} `cbor:",toarray"`
	Context           string
	SessionTranscript SessionTranscript
	ItemsRequest      cbor.RawMessage
}

// readerAuthenticationBytes builds #6.24(bstr .cbor ReaderAuthentication), the
// detached content the signature covers. It refuses the ItemsRequest contents in
// place of the tag-24 wrapper, which would give a signature nobody can verify.
func readerAuthenticationBytes(transcript SessionTranscript, itemsRequestBytes cbor.RawMessage) ([]byte, error) {
	if err := validateTag24Slot("ItemsRequestBytes", itemsRequestBytes); err != nil {
		return nil, err
	}
	payload, err := tag24Wrap(ReaderAuthentication{
		Context:           "ReaderAuthentication",
		SessionTranscript: transcript,
		ItemsRequest:      itemsRequestBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("wrap readerAuthentication: %w", err)
	}
	return payload, nil
}

// SignReaderAuth produces the ReaderAuth of 9.1.4.4 for one DocRequest. Only the
// reader side and tests use it; a wallet only verifies. chain is leaf first, the
// order VerifyReaderAuth reads it back in.
func SignReaderAuth(
	signer crypto.Signer,
	algorithm cose.Algorithm,
	chain []*x509.Certificate,
	transcript SessionTranscript,
	itemsRequestBytes cbor.RawMessage,
) ([]byte, error) {
	if signer == nil {
		return nil, fmt.Errorf("no signer for readerAuth")
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf(
			"readerAuth needs at least one certificate in x5chain: 9.1.4.4 makes it mandatory")
	}
	if !slices.Contains(utils.SignatureAlgorithms, algorithm) {
		return nil, fmt.Errorf(
			"readerAuth cannot be signed with %v: 9.1.4.4 names ES256, ES384, ES512 and EdDSA", algorithm)
	}

	payload, err := readerAuthenticationBytes(transcript, itemsRequestBytes)
	if err != nil {
		return nil, err
	}

	coseSigner, err := cose.NewSigner(algorithm, signer)
	if err != nil {
		return nil, fmt.Errorf("create readerAuth signer: %w", err)
	}

	der := make([][]byte, len(chain))
	for i, cert := range chain {
		if cert == nil {
			return nil, fmt.Errorf("readerAuth x5chain[%d] is nil", i)
		}
		der[i] = cert.Raw
	}

	// 9.1.4.4 requires an untagged COSE_Sign1.
	msg := cose.UntaggedSign1Message{Headers: cose.NewSign1Message().Headers, Payload: payload}
	msg.Headers.Protected.SetAlgorithm(algorithm)
	msg.Headers.Unprotected[int64(33)] = der

	// nil external_aad becomes the zero-length byte string 9.1.4.4 requires.
	if err := msg.Sign(rand.Reader, nil, coseSigner); err != nil {
		return nil, fmt.Errorf("sign readerAuth: %w", err)
	}

	// Detach: 9.1.4.4 requires a null payload on the wire.
	msg.Payload = nil

	return msg.MarshalCBOR()
}

// ReaderAuthResult says which reader this is and that it chains to a trusted
// anchor. Whether it may ask for these attributes is checked by the scheme layer.
type ReaderAuthResult struct {
	// Certificate is the reader's leaf certificate, x5chain[0].
	Certificate *x509.Certificate

	// Chain is every certificate the reader shipped, leaf first, as parsed.
	Chain []*x509.Certificate

	// VerifiedChains are the paths to a trusted anchor that x509 accepted.
	VerifiedChains [][]*x509.Certificate

	// HasReaderAuthEKU is reported, not enforced; see checkReaderAuthEKU.
	HasReaderAuthEKU bool
}

// CommonName is the reader's commonName, the fallback display name when the
// certificate has no scheme extension (as on the OpenID4VP path).
func (r *ReaderAuthResult) CommonName() string {
	if r == nil || r.Certificate == nil {
		return ""
	}
	return r.Certificate.Subject.CommonName
}

// ErrNoReaderAuth reports a DocRequest without readerAuth. Kept distinct from a
// failed verification, because callers treat absence and failure differently.
var ErrNoReaderAuth = fmt.Errorf("DocRequest carries no readerAuth")

// VerifyReaderAuth verifies the readerAuth on one DocRequest against this
// Verifier's trust anchors and revocation information. Build the Verifier from
// the wallet's verifier trust model, the anchors OpenID4VP relying parties use.
//
// A missing readerAuth returns ErrNoReaderAuth; the caller then releases nothing
// (see ReleasableWithoutReaderAuth). Any other error fails the session.
func (v *Verifier) VerifyReaderAuth(docRequest DocRequest, transcript SessionTranscript) (*ReaderAuthResult, error) {
	if len(docRequest.ReaderAuth) == 0 {
		return nil, ErrNoReaderAuth
	}

	msg, err := utils.DecodeSign1(docRequest.ReaderAuth)
	if err != nil {
		return nil, fmt.Errorf("decode readerAuth as COSE_Sign1: %w", err)
	}

	// Refuse a transmitted payload: the signed bytes are rebuilt from our own
	// transcript, so the reader must not choose what is checked.
	if len(msg.Payload) != 0 {
		return nil, fmt.Errorf(
			"readerAuth carries a payload: 9.1.4.4 requires a null payload with ReaderAuthenticationBytes as detached content")
	}

	certs, err := utils.UnprotectedX5Chain(msg)
	if err != nil {
		return nil, err
	}
	readerCert := certs[0]

	// Intermediates from the request and the trust model; the shared pool is
	// cloned, not added to.
	opts := v.verificationOptions()
	intermediates := x509.NewCertPool()
	if opts.Intermediates != nil {
		intermediates = opts.Intermediates.Clone()
	}
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}

	chains, err := readerCert.Verify(x509.VerifyOptions{
		Roots:         opts.Roots,
		Intermediates: intermediates,
		// Stops Go defaulting to ServerAuth; not a policy (see checkReaderAuthEKU).
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: v.currentTime(),
	})
	if err != nil {
		return nil, fmt.Errorf(
			"readerAuth chain verification failed: %v (reader subject %q, serial %X, issued by %q, x5chain length %d)",
			err, readerCert.Subject.String(), readerCert.SerialNumber, readerCert.Issuer.String(), len(certs))
	}

	// 9.3.3: a revoked reader certificate still verifies on dates and signatures.
	// Table B.6 makes a CRL distribution point mandatory, so this can be checked.
	if err := v.checkChainRevocationFor(chains, "mdoc reader's"); err != nil {
		return nil, err
	}

	// Rebuilt from our own session transcript, so a signature from another session
	// (a replay) fails here.
	payload, err := readerAuthenticationBytes(transcript, docRequest.ItemsRequest)
	if err != nil {
		return nil, err
	}
	msg.Payload = payload

	coseVerifier, err := utils.VerifierFor(msg, readerCert.PublicKey, "readerAuth")
	if err != nil {
		return nil, err
	}
	if err := msg.Verify(nil, coseVerifier); err != nil {
		return nil, fmt.Errorf(
			"readerAuth signature does not authenticate this request in this session: %v (reader subject %q)",
			err, readerCert.Subject.String())
	}

	return &ReaderAuthResult{
		Certificate:      readerCert,
		Chain:            certs,
		VerifiedChains:   chains,
		HasReaderAuthEKU: checkReaderAuthEKU(readerCert) == nil,
	}, nil
}

// checkReaderAuthEKU reports whether a leaf carries a Table B.6 reader usage.
// Not enforced: B.1.7 only says "should", and Yivi's relying party certificates
// carry no ISO usage (and set keyEncipherment, which B.6 forbids), so a gate
// would refuse every reader we can talk to today. Make it a gate at the call
// site once the CA puts 1.0.18013.5.1.6 in reader certificates.
func checkReaderAuthEKU(cert *x509.Certificate) error {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return fmt.Errorf(
			"reader certificate %q carries no extended key usage, so nothing authorizes it for mdoc reader authentication (Table B.6 requires 1.0.18013.5.1.6)",
			cert.Subject.String())
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		if slices.ContainsFunc(mdocReaderAuthEKUs, oid.Equal) {
			return nil
		}
	}
	return fmt.Errorf(
		"reader certificate %q is not authorized for mdoc reader authentication: it carries %s, and Table B.6 requires 1.0.18013.5.1.6 (or the ISO 23220 equivalent 1.0.23220.4.1.6)",
		cert.Subject.String(), extKeyUsagesOf(cert))
}

// ReleasableWithoutReaderAuth splits a request into what an unauthenticated
// reader may receive and what is withheld. Over the DC API that is nothing:
// ISO/IEC TS 18013-7 Clause 7 lets the wallet require reader authentication.
// Use it only for ErrNoReaderAuth; a failed verification fails the session.
//
// It returns a split, not a bool, because 18013-5 7.2.1 (an mDL must release its
// mandatory elements without reader auth) is per element. If proximity is
// unparked, 7.2.1 applies again: reintroduce the per-element decision here.
func ReleasableWithoutReaderAuth(items ItemsRequest) (releasable map[string]DataElements, withheld map[string][]string) {
	releasable = map[string]DataElements{}
	withheld = map[string][]string{}

	for namespace, elements := range items.NameSpaces {
		for element := range elements {
			withheld[namespace] = append(withheld[namespace], element)
		}
	}

	// Sorted: map order is random and these names reach the wire.
	for namespace := range withheld {
		slices.Sort(withheld[namespace])
	}
	return releasable, withheld
}
