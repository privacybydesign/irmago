package mdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/privacybydesign/irmago/eudi/credentials/statuslist"
)

// ============================================================
// ISSUER
// ============================================================

// TestIssuerDNSName is the DS certificate SAN, and so the IssuerIdentifier
// every credential this issuer mints is stored under. Exported because tests
// in other packages assert against it.
const TestIssuerDNSName = "test-av-issuer.localhost"

// credentialValidityDays is how long an issued credential stays valid.
// ISO/IEC 18013-5 sets no bound, so this is a choice rather than a rule; three
// months is what the EUDI Age Verification Blueprint recommends as a maximum and
// is short enough to be unremarkable for any other docType.
const credentialValidityDays = 90

// TestIssuer mints mdocs for tests. It is not, and is not on a path to
// becoming, a production issuer.
//
// The wallet never issues an mdoc — it receives them over OpenID4VCI from an
// external issuer — so nothing outside a _test.go file constructs this type.
// What it exists for is giving the verifier something real to verify: a
// credential signed by an actual document signer, with an actual x5chain, so a
// test asserts against the same bytes a real issuer would send rather than a
// hand-assembled envelope.
//
// It generates its own throwaway two-level chain on every call:
//
//	IACA root CA (self-signed, signs DS certs only)
//	    └── DS cert (signs every MSO)
//
// A real issuer keeps the IACA key in an offline HSM and the DS key in an
// online one, and has its IACA signed by the EU AV Blueprint root CA. None of
// that is modelled here, which is the other reason this stays in tests.
//
// It signs through IssuerSigner, the production signer; only its throwaway
// certificate chain is test-only. It lives in the production package because it
// reads the unexported DS key fields and EKU constant.
type TestIssuer struct {
	iacakey  *ecdsa.PrivateKey
	iacacert *x509.Certificate

	dskey  *ecdsa.PrivateKey
	dscert *x509.Certificate
}

func NewTestIssuer() (*TestIssuer, error) {
	// ── Step 1: IACA root CA (self-signed) ──────────────────────
	// In production: key generated in offline HSM key ceremony, never extracted
	iacaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate IACA key: %w", err)
	}

	iacaSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	iacaTemplate := &x509.Certificate{
		SerialNumber: iacaSerial,
		Subject: pkix.Name{
			CommonName:   "Test Age Verification IACA Root CA",
			Organization: []string{"Yivi Test"},
		},
		// NotBefore is backdated past the ValidityInfo coarsening boundary, not
		// merely far enough to absorb clock skew.
		//
		// Issue() truncates `signed` to midnight UTC (9.1.2.4's unlinkability
		// recommendation, which the AV Blueprint makes a SHALL). A certificate
		// backdated by minutes is therefore issued *after* the `signed` timestamp of
		// every credential it goes on to sign that same day — so 9.3.1 step 5's
		// "the 'signed' date is within the validity period of the certificate in the
		// MSO header" could never hold here, and the check could not be enabled
		// without failing every test.
		//
		// That is a property of a certificate minted seconds before it is used, which
		// is a thing only a test issuer does. A real DS certificate is days or weeks
		// old by the time it signs anything, so the conflict is confined to its own
		// issuance day. Backdating past midnight removes it for the fixtures too, and
		// is exactly what the Yivi CA is being asked to do for staging.
		//
		// 25 hours rather than 24: the boundary is the start of the issuance day, and
		// an hour of margin keeps a run started just after midnight UTC from landing
		// on it.
		NotBefore:             time.Now().Add(-25 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true, // can sign other certs
		MaxPathLen:            1,    // only one level below allowed (DS cert)
	}

	// self-signed: parent == template
	iacaDER, err := x509.CreateCertificate(rand.Reader, iacaTemplate, iacaTemplate, &iacaKey.PublicKey, iacaKey)
	if err != nil {
		return nil, fmt.Errorf("create IACA cert: %w", err)
	}
	iacaCert, err := x509.ParseCertificate(iacaDER)
	if err != nil {
		return nil, fmt.Errorf("parse IACA cert: %w", err)
	}

	// ── Step 2: DS cert (signed by IACA root) ───────────────────
	// In production: key generated in online HSM, only public key goes to IACA for signing
	dsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate DS key: %w", err)
	}

	dsSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	dsTemplate := &x509.Certificate{
		SerialNumber: dsSerial,
		Subject: pkix.Name{
			CommonName:   "Test Age Verification DS - 001",
			Organization: []string{"Yivi Test"},
		},
		// Backdated past the coarsening boundary — see IACA NotBefore comment above.
		NotBefore:             time.Now().Add(-25 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // 1 year
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false, // leaf cert — cannot sign other certs
		// ISO 18013-5 Annex B.1.2 requires the mdoc Document Signer extended
		// key usage on a DS certificate, and the verifier now enforces it (see
		// checkDocumentSignerEKU). crypto/x509 has no enum member for the OID,
		// so it goes in UnknownExtKeyUsage — CreateCertificate encodes both
		// that and ExtKeyUsage into the one EKU extension.
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{isoMdocDocumentSignerEKU},
		// A SAN, so a credential from this issuer gets its identity the way one
		// from a real issuer does — see issuerIdentifierFromDocumentSigner. Not
		// required of a document signer by 18013-5, which is why the subject-DN
		// fallback exists and is covered separately; the issuer this package
		// verifies against most often should exercise the primary path.
		DNSNames: []string{TestIssuerDNSName},
	}

	// parent = iacaCert (parsed), signed with iacaKey — this establishes the chain
	dsDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iacaCert, &dsKey.PublicKey, iacaKey)
	if err != nil {
		return nil, fmt.Errorf("create DS cert: %w", err)
	}
	dsCert, err := x509.ParseCertificate(dsDER)
	if err != nil {
		return nil, fmt.Errorf("parse DS cert: %w", err)
	}

	return &TestIssuer{
		iacakey:  iacaKey,
		iacacert: iacaCert,
		dskey:    dsKey,
		dscert:   dsCert,
	}, nil
}

// IACACert returns the issuer's IACA root certificate — the trust anchor
// verifiers should pre-install (e.g. via NewVerifier). Never the private key.
func (iss *TestIssuer) IACACert() *x509.Certificate {
	return iss.iacacert
}

// DSCert returns the issuer's DS certificate. Informational only — it
// already travels with every issued mDoc via x5chain, so verifiers never
// need to call this themselves.
func (iss *TestIssuer) DSCert() *x509.Certificate {
	return iss.dscert
}

// Issue builds and signs an mDoc for the given claims
// holderPub is the holder's device public key — gets embedded in MSO.deviceKeyInfo
// This locks the credential to the specific device that generated that key pair
func (iss *TestIssuer) Issue(docType string, namespace string, claims map[string]any, holderPub *ecdsa.PublicKey) (*MDoc, error) {
	return iss.IssueWithStatus(docType, namespace, claims, holderPub, nil)
}

// IssueWithStatus is Issue plus a Token Status List reference embedded in
// the MSO's `status` field (draft-ietf-oauth-status-list-15 §6.3.2), for
// tests exercising status-aware verification. A nil status is Issue.
func (iss *TestIssuer) IssueWithStatus(docType string, namespace string, claims map[string]any, holderPub *ecdsa.PublicKey, status *statuslist.StatusClaim) (*MDoc, error) {
	signer := IssuerSigner{Key: iss.dskey, X5Chain: [][]byte{iss.dscert.Raw, iss.iacacert.Raw}}
	signed, err := signer.Sign(docType, map[string]map[string]any{namespace: claims},
		IssuedValidityInfo(time.Now(), credentialValidityDays), holderPub, status)
	if err != nil {
		return nil, err
	}
	return &MDoc{DocType: docType, IssuerSigned: signed}, nil
}
