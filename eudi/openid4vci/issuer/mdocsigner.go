package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	cose "github.com/veraison/go-cose"
)

const (
	saltLength        = 16
	coseHeaderX5Chain = int64(33)
)

// ISO/IEC 18013-5 Annex B.1.2; irmago's verifier refuses a DS certificate without it.
var documentSignerEKU = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

// ValidityInfo is a tdate (ISO/IEC 18013-5 7.2.1): tag 0 with an RFC 3339 string.
// Sorted map keys make the signed MSO bytes reproducible.
var msoEncMode, _ = cbor.EncOptions{Sort: cbor.SortCoreDeterministic, Time: cbor.TimeRFC3339, TimeTag: cbor.EncTagRequired}.EncMode()

type mdocSigner struct {
	dsKey      *ecdsa.PrivateKey
	x5chain    [][]byte // DS certificate first, then the IACA chain
	dsNotAfter time.Time
	random     io.Reader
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
		x5chain = append(x5chain, cert.Raw)
		iacas.AddCert(cert)
	}
	// Otherwise every mdoc would be signed fine and then refused by every verifier.
	if _, err := dsCert.Verify(x509.VerifyOptions{Roots: iacas, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("%s is not a valid certificate under iaca_chain_paths: %w", cfg.CertPath, err)
	}
	return &mdocSigner{dsKey: dsKey, x5chain: x5chain, dsNotAfter: dsCert.NotAfter, random: rand.Reader}, nil
}

// sign issues one mdoc per device key, each with its own salts, and returns each
// as its CBOR-encoded IssuerSigned (OpenID4VCI Appendix A.2.4). claims maps
// namespace -> claim name -> value.
func (s *mdocSigner) sign(docType string, claims map[string]map[string]any, validityDays int, deviceKeys []*ecdsa.PublicKey, now time.Time) ([][]byte, error) {
	if len(deviceKeys) == 0 {
		return nil, errors.New("no device keys")
	}
	if len(claims) == 0 {
		return nil, errors.New("no claims")
	}
	if err := s.coversValidity(validityDays, now); err != nil {
		return nil, err
	}
	credentials := make([][]byte, 0, len(deviceKeys))
	for _, key := range deviceKeys {
		issuerSigned, err := s.signOne(docType, claims, validityDays, key, now)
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

// coversValidity fails when mdocs signed now would outlive the DS certificate:
// a verifier refuses an mdoc once that certificate has expired.
func (s *mdocSigner) coversValidity(validityDays int, now time.Time) error {
	if !now.Before(s.dsNotAfter) {
		return fmt.Errorf("the document signer certificate expired at %s", s.dsNotAfter)
	}
	if validUntil := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, validityDays); validUntil.After(s.dsNotAfter) {
		return fmt.Errorf("mdocs valid until %s would outlive the document signer certificate (%s); renew it", validUntil.Format(time.DateOnly), s.dsNotAfter.Format(time.DateOnly))
	}
	return nil
}

func (s *mdocSigner) signOne(docType string, claims map[string]map[string]any, validityDays int, deviceKey *ecdsa.PublicKey, now time.Time) (mdoc.IssuerSigned, error) {
	if deviceKey == nil || deviceKey.Curve != elliptic.P256() {
		return mdoc.IssuerSigned{}, errors.New("device key is not on P-256")
	}
	devKey, err := coseKey(deviceKey)
	if err != nil {
		return mdoc.IssuerSigned{}, err
	}

	nameSpaces := map[string][]mdoc.Tag24Item{}
	valueDigests := map[string]map[uint64][]byte{}
	for _, namespace := range slices.Sorted(maps.Keys(claims)) {
		values := claims[namespace]
		if len(values) == 0 {
			return mdoc.IssuerSigned{}, fmt.Errorf("namespace %s has no claims", namespace)
		}
		// Sorted, then shuffled: digest IDs in a fixed order would let a verifier
		// infer undisclosed claims from a disclosed claim's digest ID.
		identifiers := slices.Sorted(maps.Keys(values))
		if err := s.shuffle(identifiers); err != nil {
			return mdoc.IssuerSigned{}, err
		}
		items := make([]mdoc.Tag24Item, len(identifiers))
		digests := make(map[uint64][]byte, len(identifiers))
		for i, id := range identifiers {
			salt := make([]byte, saltLength)
			if _, err := io.ReadFull(s.random, salt); err != nil {
				return mdoc.IssuerSigned{}, fmt.Errorf("generate salt: %w", err)
			}
			encoded, err := tag24(cbor.Marshal, mdoc.IssuerSignedItem{
				DigestID: uint64(i), Random: salt, ElementIdentifier: id, ElementValue: values[id],
			})
			if err != nil {
				return mdoc.IssuerSigned{}, err
			}
			items[i] = mdoc.Tag24Item{EncodedItem: encoded}
			digest := sha256.Sum256(encoded)
			digests[uint64(i)] = digest[:]
		}
		nameSpaces[namespace] = items
		valueDigests[namespace] = digests
	}

	// Truncated to midnight UTC so the timestamps can't link presentations.
	day := now.UTC().Truncate(24 * time.Hour)
	mso, err := tag24(msoEncMode.Marshal, mdoc.MSO{
		Version:         "1.0",
		DigestAlgorithm: "SHA-256",
		ValueDigests:    valueDigests,
		DocType:         docType,
		ValidityInfo:    mdoc.ValidityInfo{Signed: day, ValidFrom: day, ValidUntil: day.AddDate(0, 0, validityDays)},
		DeviceKeyInfo:   mdoc.DeviceKeyInfo{DeviceKey: devKey},
	})
	if err != nil {
		return mdoc.IssuerSigned{}, err
	}

	signer, err := cose.NewSigner(cose.AlgorithmES256, s.dsKey)
	if err != nil {
		return mdoc.IssuerSigned{}, fmt.Errorf("create signer: %w", err)
	}
	// Untagged: ISO/IEC 18013-5 IssuerAuth is a bare COSE_Sign1 array.
	msg := cose.UntaggedSign1Message{Headers: cose.Headers{
		Protected:   cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256},
		Unprotected: cose.UnprotectedHeader{coseHeaderX5Chain: s.x5chain},
	}, Payload: mso}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return mdoc.IssuerSigned{}, fmt.Errorf("sign MSO: %w", err)
	}
	issuerAuth, err := msg.MarshalCBOR()
	if err != nil {
		return mdoc.IssuerSigned{}, fmt.Errorf("encode issuerAuth: %w", err)
	}
	return mdoc.IssuerSigned{NameSpaces: nameSpaces, IssuerAuth: issuerAuth}, nil
}

func (s *mdocSigner) shuffle(ids []string) error {
	for i := len(ids) - 1; i > 0; i-- {
		j, err := rand.Int(s.random, big.NewInt(int64(i+1)))
		if err != nil {
			return fmt.Errorf("shuffle claims: %w", err)
		}
		ids[i], ids[j.Int64()] = ids[j.Int64()], ids[i]
	}
	return nil
}

// tag24 encodes v as #6.24(bstr .cbor v).
func tag24(marshal func(any) ([]byte, error), v any) ([]byte, error) {
	inner, err := marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode %T: %w", v, err)
	}
	return cbor.Marshal(cbor.Tag{Number: 24, Content: inner})
}

// coseKey has exactly the labels irmago emits (kty, crv, x, y) and no alg,
// which cose.NewKeyFromPublic would add.
func coseKey(pub *ecdsa.PublicKey) (key *cose.Key, err error) {
	defer func() {
		if recover() != nil {
			key, err = nil, errors.New("device key is not a valid P-256 point")
		}
	}()
	point, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("device key is not a valid P-256 point: %w", err)
	}
	return &cose.Key{Type: cose.KeyTypeEC2, Params: map[any]any{
		cose.KeyLabelEC2Curve: cose.CurveP256,
		cose.KeyLabelEC2X:     point[1:33],
		cose.KeyLabelEC2Y:     point[33:],
	}}, nil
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
