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
	return signReaderSignature(signer, algorithm, chain, payload, "readerAuth")
}

// signReaderSignature signs payload as detached content in an untagged
// COSE_Sign1, the shape readerAuth and readerAuthAll share.
func signReaderSignature(
	signer crypto.Signer,
	algorithm cose.Algorithm,
	chain []*x509.Certificate,
	payload []byte,
	what string,
) ([]byte, error) {
	coseSigner, err := cose.NewSigner(algorithm, signer)
	if err != nil {
		return nil, fmt.Errorf("create %s signer: %w", what, err)
	}

	der := make([][]byte, len(chain))
	for i, cert := range chain {
		if cert == nil {
			return nil, fmt.Errorf("%s x5chain[%d] is nil", what, i)
		}
		der[i] = cert.Raw
	}

	// 9.1.4.4 requires an untagged COSE_Sign1.
	msg := cose.UntaggedSign1Message{Headers: cose.NewSign1Message().Headers, Payload: payload}
	msg.Headers.Protected.SetAlgorithm(algorithm)
	msg.Headers.Unprotected[int64(33)] = der

	// nil external_aad becomes the zero-length byte string 9.1.4.4 requires.
	if err := msg.Sign(rand.Reader, nil, coseSigner); err != nil {
		return nil, fmt.Errorf("sign %s: %w", what, err)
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

	// Rebuilt from our own session transcript, so a signature from another session
	// (a replay) fails here.
	payload, err := readerAuthenticationBytes(transcript, docRequest.ItemsRequest)
	if err != nil {
		return nil, err
	}
	return v.verifyReaderSignature(docRequest.ReaderAuth, payload, "readerAuth")
}

// verifyReaderSignature checks a detached reader signature over payload: the
// chain against the trust anchors, revocation, and the signature itself.
func (v *Verifier) verifyReaderSignature(signature cbor.RawMessage, payload []byte, what string) (*ReaderAuthResult, error) {
	msg, err := utils.DecodeSign1(signature)
	if err != nil {
		return nil, fmt.Errorf("decode %s as COSE_Sign1: %w", what, err)
	}

	// Refuse a transmitted payload: the signed bytes are rebuilt from our own
	// transcript, so the reader must not choose what is checked.
	if len(msg.Payload) != 0 {
		return nil, fmt.Errorf(
			"%s carries a payload: 9.1.4.4 requires a null payload with the signed content detached", what)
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
			"%s chain verification failed: %v (reader subject %q, serial %X, issued by %q, x5chain length %d)",
			what, err, readerCert.Subject.String(), readerCert.SerialNumber, readerCert.Issuer.String(), len(certs))
	}

	// 9.3.3: a revoked reader certificate still verifies on dates and signatures.
	// Table B.6 makes a CRL distribution point mandatory, so this can be checked.
	if err := v.checkChainRevocationFor(chains, "mdoc reader's"); err != nil {
		return nil, err
	}

	msg.Payload = payload

	coseVerifier, err := utils.VerifierFor(msg, readerCert.PublicKey, what)
	if err != nil {
		return nil, err
	}
	if err := msg.Verify(nil, coseVerifier); err != nil {
		return nil, fmt.Errorf(
			"%s signature does not authenticate this request in this session: %v (reader subject %q)",
			what, err, readerCert.Subject.String())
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

// ReaderAuthenticationAll is what a second-edition reader signs once for a whole
// version 1.1 DeviceRequest (readerAuthAll): every ItemsRequestBytes in request
// order and the DeviceRequestInfoBytes, or null without one. Multipaz signs its
// 1.1 requests this way only, without a per-DocRequest readerAuth.
type ReaderAuthenticationAll struct {
	_                 struct{} `cbor:",toarray"`
	Context           string
	SessionTranscript SessionTranscript
	ItemsRequests     []cbor.RawMessage
	DeviceRequestInfo any
}

func readerAuthenticationAllBytes(transcript SessionTranscript, request DeviceRequest) ([]byte, error) {
	items := make([]cbor.RawMessage, len(request.DocRequests))
	for i, docRequest := range request.DocRequests {
		if err := validateTag24Slot("ItemsRequestBytes", docRequest.ItemsRequest); err != nil {
			return nil, fmt.Errorf("docRequest %d: %w", i, err)
		}
		items[i] = docRequest.ItemsRequest
	}
	var info any
	if len(request.DeviceRequestInfo) > 0 {
		if err := validateTag24Slot("DeviceRequestInfoBytes", request.DeviceRequestInfo); err != nil {
			return nil, err
		}
		info = request.DeviceRequestInfo
	}
	payload, err := tag24Wrap(ReaderAuthenticationAll{
		Context:           "ReaderAuthenticationAll",
		SessionTranscript: transcript,
		ItemsRequests:     items,
		DeviceRequestInfo: info,
	})
	if err != nil {
		return nil, fmt.Errorf("wrap readerAuthenticationAll: %w", err)
	}
	return payload, nil
}

// SignReaderAuthAll produces one readerAuthAll signature over request. Only the
// reader side and tests use it.
func SignReaderAuthAll(
	signer crypto.Signer,
	algorithm cose.Algorithm,
	chain []*x509.Certificate,
	transcript SessionTranscript,
	request DeviceRequest,
) ([]byte, error) {
	if signer == nil {
		return nil, fmt.Errorf("no signer for readerAuthAll")
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("readerAuthAll needs at least one certificate in x5chain")
	}
	if !slices.Contains(utils.SignatureAlgorithms, algorithm) {
		return nil, fmt.Errorf("readerAuthAll cannot be signed with %v", algorithm)
	}
	payload, err := readerAuthenticationAllBytes(transcript, request)
	if err != nil {
		return nil, err
	}
	return signReaderSignature(signer, algorithm, chain, payload, "readerAuthAll")
}

// VerifyReaderAuthAll verifies the request-wide readerAuthAll signatures, the
// same way VerifyReaderAuth verifies one DocRequest. Every signature must hold;
// the reader is the first one's. None returns ErrNoReaderAuth.
func (v *Verifier) VerifyReaderAuthAll(request DeviceRequest, transcript SessionTranscript) (*ReaderAuthResult, error) {
	if len(request.ReaderAuthAll) == 0 {
		return nil, ErrNoReaderAuth
	}
	payload, err := readerAuthenticationAllBytes(transcript, request)
	if err != nil {
		return nil, err
	}
	var reader *ReaderAuthResult
	for i, signature := range request.ReaderAuthAll {
		result, err := v.verifyReaderSignature(signature, payload, fmt.Sprintf("readerAuthAll[%d]", i))
		if err != nil {
			return nil, err
		}
		if reader == nil {
			reader = result
		}
	}
	return reader, nil
}
