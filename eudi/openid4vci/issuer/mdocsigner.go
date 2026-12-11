package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
)

// ISO/IEC 18013-5 Annex B.1.2; irmago's verifier refuses a DS certificate without it.
var documentSignerEKU = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

type mdocSigner struct {
	signer      mdoc.IssuerSigner
	dsNotBefore time.Time
	dsNotAfter  time.Time
}

func newMdocSigner(cfg DocumentSignerConfig) (*mdocSigner, error) {
	if len(cfg.IACAChainPaths) == 0 {
		return nil, errors.New("iaca_chain_paths is empty")
	}
	dsCert, err := readCert(cfg.CertPath)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(dsCert.UnknownExtKeyUsage, documentSignerEKU.Equal) {
		return nil, fmt.Errorf("%s lacks the mdoc document signer extended key usage (%s)", cfg.CertPath, documentSignerEKU)
	}
	dsKey, err := readP256Key(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	if !dsKey.PublicKey.Equal(dsCert.PublicKey) {
		return nil, fmt.Errorf("%s is not the key of %s", cfg.KeyPath, cfg.CertPath)
	}
	x5chain := [][]byte{dsCert.Raw}
	iacas := x509.NewCertPool()
	for _, path := range cfg.IACAChainPaths {
		cert, err := readCert(path)
		if err != nil {
			return nil, err
		}
		// ISO/IEC 18013-5 Annex B.1: the IACA root is not in the x5chain; verifiers already have it.
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			x5chain = append(x5chain, cert.Raw)
		}
		iacas.AddCert(cert)
	}
	// Otherwise every mdoc would be signed fine and then refused by every verifier.
	if _, err := dsCert.Verify(x509.VerifyOptions{Roots: iacas, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("%s is not a valid certificate under iaca_chain_paths: %w", cfg.CertPath, err)
	}
	return &mdocSigner{signer: mdoc.IssuerSigner{Key: dsKey, X5Chain: x5chain}, dsNotBefore: dsCert.NotBefore, dsNotAfter: dsCert.NotAfter}, nil
}

// sign returns one CBOR-encoded IssuerSigned per device key (OpenID4VCI Appendix A.2.4).
func (s *mdocSigner) sign(docType string, claims map[string]map[string]any, validityDays int, deviceKeys []*ecdsa.PublicKey, now time.Time) ([][]byte, error) {
	if len(deviceKeys) == 0 {
		return nil, errors.New("no device keys")
	}
	if err := s.coversValidity(validityDays, now); err != nil {
		return nil, err
	}
	validity := mdoc.IssuedValidityInfo(now, validityDays)
	// ISO/IEC 18013-5 9.3.1 has verifiers check that signed lies within the DS certificate's validity.
	if validity.Signed.Before(s.dsNotBefore) {
		validity.Signed, validity.ValidFrom = s.dsNotBefore, s.dsNotBefore
	}
	credentials := make([][]byte, 0, len(deviceKeys))
	for _, key := range deviceKeys {
		// The key proofs are ES256, so the device keys are P-256.
		if key == nil || key.Curve != elliptic.P256() {
			return nil, errors.New("device key is not on P-256")
		}
		issuerSigned, err := s.signer.Sign(docType, claims, validity, key, nil)
		if err != nil {
			return nil, err
		}
		encoded, err := cbor.Marshal(issuerSigned)
		if err != nil {
			return nil, fmt.Errorf("encode IssuerSigned: %w", err)
		}
		credentials = append(credentials, encoded)
	}
	return credentials, nil
}

// A verifier refuses an mdoc once its DS certificate has expired.
func (s *mdocSigner) coversValidity(validityDays int, now time.Time) error {
	if !now.Before(s.dsNotAfter) {
		return fmt.Errorf("the document signer certificate expired at %s", s.dsNotAfter)
	}
	if validUntil := mdoc.IssuedValidityInfo(now, validityDays).ValidUntil; validUntil.After(s.dsNotAfter) {
		return fmt.Errorf("mdocs valid until %s would outlive the document signer certificate (%s); renew it", validUntil.Format(time.DateOnly), s.dsNotAfter.Format(time.DateOnly))
	}
	return nil
}

func readCert(path string) (*x509.Certificate, error) {
	block, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate %s: %w", path, err)
	}
	return cert, nil
}

func readP256Key(path string) (*ecdsa.PrivateKey, error) {
	block, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	var key any
	if key, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		key, err = x509.ParseECPrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s is not a P-256 key, which ES256 needs", path)
	}
	return ecKey, nil
}

func readPEM(path string) (*pem.Block, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s has no PEM block", path)
	}
	return block, nil
}
