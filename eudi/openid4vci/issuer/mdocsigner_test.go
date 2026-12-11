package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"math/big"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// Mid-afternoon on purpose, so the midnight truncation of ValidityInfo is visible.
var testNow = time.Date(2026, 12, 8, 14, 37, 12, 0, time.UTC)

// Filled by TestMain with a throwaway IACA and DS made for this test run.
var (
	pkiDir   string
	testIACA *x509.Certificate
)

func TestMain(m *testing.M) {
	if eudi.Logger == nil {
		eudi.Logger = logrus.StandardLogger()
	}
	dir, err := os.MkdirTemp("", "openid4vci-issuer-test")
	if err != nil {
		panic(err)
	}
	pkiDir = dir
	testIACA = writeTestPKI(dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func writeTestPKI(dir string) *x509.Certificate {
	iacaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	iacaTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Country: []string{"NL"}, CommonName: "Test IACA"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.AddDate(20, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	iacaDER, err := x509.CreateCertificate(rand.Reader, iacaTemplate, iacaTemplate, &iacaKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	iaca, _ := x509.ParseCertificate(iacaDER)
	dsTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{Country: []string{"NL"}, CommonName: "Test DS"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.AddDate(20, 0, 0),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{documentSignerEKU},
		DNSNames:              []string{"issuer.test"},
	}
	dsDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iaca, &dsKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	dsTemplate.SerialNumber = big.NewInt(3)
	dsTemplate.UnknownExtKeyUsage = nil
	noEkuDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iaca, &dsKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	dsTemplate.SerialNumber = big.NewInt(4)
	dsTemplate.UnknownExtKeyUsage = []asn1.ObjectIdentifier{documentSignerEKU}
	dsTemplate.NotAfter = notBefore.AddDate(0, 5, 0)
	expiredDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iaca, &dsKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	dsTemplate.SerialNumber = big.NewInt(6)
	dsTemplate.NotAfter = time.Now().AddDate(0, 0, 30)
	shortDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iaca, &dsKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	// Starts after midnight, like a DS certificate made during the day.
	dsTemplate.SerialNumber = big.NewInt(7)
	dsTemplate.NotBefore = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	dsTemplate.NotAfter = notBefore.AddDate(20, 0, 0)
	middayDER, err := x509.CreateCertificate(rand.Reader, dsTemplate, iaca, &dsKey.PublicKey, iacaKey)
	if err != nil {
		panic(err)
	}
	otherIACAKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iacaTemplate.SerialNumber = big.NewInt(5)
	otherIACADER, err := x509.CreateCertificate(rand.Reader, iacaTemplate, iacaTemplate, &otherIACAKey.PublicKey, otherIACAKey)
	if err != nil {
		panic(err)
	}
	dsKeyDER, _ := x509.MarshalPKCS8PrivateKey(dsKey)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384Key)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalPKCS8PrivateKey(otherKey)
	for name, block := range map[string]*pem.Block{
		"iaca.pem":       {Type: "CERTIFICATE", Bytes: iacaDER},
		"ds.pem":         {Type: "CERTIFICATE", Bytes: dsDER},
		"ds-noeku.pem":   {Type: "CERTIFICATE", Bytes: noEkuDER},
		"ds-expired.pem": {Type: "CERTIFICATE", Bytes: expiredDER},
		"ds-short.pem":   {Type: "CERTIFICATE", Bytes: shortDER},
		"ds-midday.pem":  {Type: "CERTIFICATE", Bytes: middayDER},
		"other-iaca.pem": {Type: "CERTIFICATE", Bytes: otherIACADER},
		"ds.key":         {Type: "PRIVATE KEY", Bytes: dsKeyDER},
		"p384.key":       {Type: "PRIVATE KEY", Bytes: p384DER},
		"other.key":      {Type: "PRIVATE KEY", Bytes: otherDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			panic(err)
		}
	}
	return iaca
}

func testSignerConfig() DocumentSignerConfig {
	return DocumentSignerConfig{
		CertPath:       filepath.Join(pkiDir, "ds.pem"),
		KeyPath:        filepath.Join(pkiDir, "ds.key"),
		IACAChainPaths: []string{filepath.Join(pkiDir, "iaca.pem")},
	}
}

func newTestSigner(t *testing.T) *mdocSigner {
	t.Helper()
	s, err := newMdocSigner(testSignerConfig())
	require.NoError(t, err)
	return s
}

func newDeviceKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &key.PublicKey
}

func decodeMdoc(t *testing.T, docType string, credential []byte) *mdoc.MDoc {
	t.Helper()
	var issuerSigned mdoc.IssuerSigned
	require.NoError(t, cbor.Unmarshal(credential, &issuerSigned))
	return &mdoc.MDoc{DocType: docType, IssuerSigned: issuerSigned}
}

func verify(t *testing.T, doc *mdoc.MDoc, namespace string) mdoc.VerificationResult {
	t.Helper()
	result := mdoc.NewVerifierWithClock([]*x509.Certificate{testIACA}, testNow).Verify(doc, namespace)
	require.True(t, result.Valid, result.Error)
	return result
}

var ageClaims = map[string]map[string]any{avNamespace: {"age_over_18": true, "age_over_21": false}}

func signOne(t *testing.T, claims map[string]map[string]any, validityDays int) *mdoc.MDoc {
	t.Helper()
	credentials, err := newTestSigner(t).sign(avNamespace, claims, validityDays, []*ecdsa.PublicKey{newDeviceKey(t)}, testNow)
	require.NoError(t, err)
	require.Len(t, credentials, 1)
	return decodeMdoc(t, avNamespace, credentials[0])
}

func TestSignedMdocVerifiesWithIrmagoVerifier(t *testing.T) {
	deviceKey := newDeviceKey(t)

	credentials, err := newTestSigner(t).sign(avNamespace, ageClaims, 90, []*ecdsa.PublicKey{deviceKey}, testNow)
	require.NoError(t, err)

	result := verify(t, decodeMdoc(t, avNamespace, credentials[0]), avNamespace)
	require.Equal(t, avNamespace, result.DocType)
	require.Equal(t, map[string]any{"age_over_18": true, "age_over_21": false}, result.Attributes)
	require.True(t, deviceKey.Equal(result.DeviceKey))
}

func TestSignPutsEachNamespaceInTheMdoc(t *testing.T) {
	doc := signOne(t, map[string]map[string]any{
		avNamespace:   {"age_over_18": true},
		"org.example": {"nickname": "Jo"},
	}, 90)

	require.Equal(t, map[string]any{"age_over_18": true}, verify(t, doc, avNamespace).Attributes)
	require.Equal(t, map[string]any{"nickname": "Jo"}, verify(t, doc, "org.example").Attributes)
}

func TestValidityStartsAtMidnightAndLastsTheValidityDays(t *testing.T) {
	result := verify(t, signOne(t, ageClaims, 30), avNamespace)

	midnight := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	require.True(t, midnight.Equal(result.ValidityInfo.Signed))
	require.True(t, midnight.Equal(result.ValidityInfo.ValidFrom))
	require.True(t, time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC).Equal(result.ValidityInfo.ValidUntil))
}

// ISO/IEC 18013-5 9.3.1 has the verifier check that signed lies within the DS certificate's validity.
func TestValidityDoesNotStartBeforeTheDSCert(t *testing.T) {
	cfg := testSignerConfig()
	cfg.CertPath = filepath.Join(pkiDir, "ds-midday.pem")
	s, err := newMdocSigner(cfg)
	require.NoError(t, err)

	credentials, err := s.sign(avNamespace, ageClaims, 30, []*ecdsa.PublicKey{newDeviceKey(t)}, testNow)
	require.NoError(t, err)
	result := verify(t, decodeMdoc(t, avNamespace, credentials[0]), avNamespace)

	dsStart := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	require.True(t, dsStart.Equal(result.ValidityInfo.Signed), result.ValidityInfo.Signed)
	require.True(t, dsStart.Equal(result.ValidityInfo.ValidFrom), result.ValidityInfo.ValidFrom)
	require.True(t, time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC).Equal(result.ValidityInfo.ValidUntil))
}

// ISO/IEC 18013-5 Annex B.1: the IACA root certificate is not included in the x5chain.
func TestX5ChainLeavesOutTheIACARoot(t *testing.T) {
	doc := signOne(t, ageClaims, 90)
	var msg cose.UntaggedSign1Message
	require.NoError(t, msg.UnmarshalCBOR(doc.IssuerSigned.IssuerAuth))

	ds, err := readCert(testSignerConfig().CertPath)
	require.NoError(t, err)
	require.Equal(t, ds.Raw, msg.Headers.Unprotected[int64(33)])
}

func TestSignIssuesOneMdocPerDeviceKeyWithItsOwnSalts(t *testing.T) {
	keys := []*ecdsa.PublicKey{newDeviceKey(t), newDeviceKey(t), newDeviceKey(t)}

	credentials, err := newTestSigner(t).sign(avNamespace, ageClaims, 90, keys, testNow)
	require.NoError(t, err)

	require.Len(t, credentials, len(keys))
	salts := map[string]bool{}
	for i, credential := range credentials {
		doc := decodeMdoc(t, avNamespace, credential)
		require.True(t, keys[i].Equal(verify(t, doc, avNamespace).DeviceKey))
		for _, item := range doc.IssuerSigned.NameSpaces[avNamespace] {
			var tag cbor.Tag
			require.NoError(t, cbor.Unmarshal(item.EncodedItem, &tag))
			var decoded mdoc.IssuerSignedItem
			require.NoError(t, cbor.Unmarshal(tag.Content.([]byte), &decoded))
			require.Len(t, decoded.Random, 16)
			require.False(t, salts[string(decoded.Random)], "salt reused")
			salts[string(decoded.Random)] = true
		}
	}
}

func TestSignRejectsInvalidInput(t *testing.T) {
	s := newTestSigner(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	cases := map[string]struct {
		claims map[string]map[string]any
		keys   []*ecdsa.PublicKey
	}{
		"no device keys":   {ageClaims, nil},
		"no claims":        {map[string]map[string]any{}, []*ecdsa.PublicKey{newDeviceKey(t)}},
		"empty namespace":  {map[string]map[string]any{avNamespace: {}}, []*ecdsa.PublicKey{newDeviceKey(t)}},
		"P-384 device key": {ageClaims, []*ecdsa.PublicKey{&p384.PublicKey}},
		"nil device key":   {ageClaims, []*ecdsa.PublicKey{nil}},
		"off curve":        {ageClaims, []*ecdsa.PublicKey{{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}}},
		"missing x":        {ageClaims, []*ecdsa.PublicKey{{Curve: elliptic.P256(), Y: big.NewInt(1)}}},
		"missing y":        {ageClaims, []*ecdsa.PublicKey{{Curve: elliptic.P256(), X: big.NewInt(1)}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.sign(avNamespace, c.claims, 90, c.keys, testNow)
			require.Error(t, err)
		})
	}
}

func TestNewMdocSignerRejectsInvalidConfig(t *testing.T) {
	cases := map[string]func(*DocumentSignerConfig){
		"DS cert without the EKU":  func(c *DocumentSignerConfig) { c.CertPath = filepath.Join(pkiDir, "ds-noeku.pem") },
		"key not matching DS cert": func(c *DocumentSignerConfig) { c.KeyPath = filepath.Join(pkiDir, "other.key") },
		"P-384 key":                func(c *DocumentSignerConfig) { c.KeyPath = filepath.Join(pkiDir, "p384.key") },
		"no IACA chain":            func(c *DocumentSignerConfig) { c.IACAChainPaths = nil },
		"missing DS cert":          func(c *DocumentSignerConfig) { c.CertPath = "does-not-exist.pem" },
		"expired DS cert":          func(c *DocumentSignerConfig) { c.CertPath = filepath.Join(pkiDir, "ds-expired.pem") },
		"IACA that did not sign the DS cert": func(c *DocumentSignerConfig) {
			c.IACAChainPaths = []string{filepath.Join(pkiDir, "other-iaca.pem")}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testSignerConfig()
			change(&cfg)
			_, err := newMdocSigner(cfg)
			require.Error(t, err)
		})
	}
}

// A verifier refuses an mdoc whose DS certificate had expired, so none is signed then.
func TestSignRefusesAfterTheDSCertExpires(t *testing.T) {
	afterExpiry := time.Date(2046, 6, 1, 0, 0, 0, 0, time.UTC)
	_, err := newTestSigner(t).sign(avNamespace, ageClaims, 90, []*ecdsa.PublicKey{newDeviceKey(t)}, afterExpiry)
	require.Error(t, err)
}

// The mdocs would outlive the DS certificate, and a verifier refuses them from then on.
func TestSignRefusesMdocsThatOutliveTheDSCert(t *testing.T) {
	monthBeforeExpiry := time.Date(2045, 12, 1, 0, 0, 0, 0, time.UTC)
	_, err := newTestSigner(t).sign(avNamespace, ageClaims, 90, []*ecdsa.PublicKey{newDeviceKey(t)}, monthBeforeExpiry)
	require.Error(t, err)
}

// Pins the wire format: the issuer-signed items and the signed MSO, with salts,
// digest order and device key made deterministic. The ECDSA signature stays out:
// Go randomizes it whatever reader it is given. The golden file is the one PR 210
// made in go-passport-issuer, so the move changed nothing on the wire.
func TestSignMatchesGoldenCBOR(t *testing.T) {
	s := newTestSigner(t)
	s.signer.Rand = mathrand.NewChaCha8([32]byte{1})
	deviceKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)

	// What PR 210 computed for a date of birth in 1990.
	claims := map[string]map[string]any{avNamespace: {"age_over_18": true, "age_over_21": true}}
	credentials, err := s.sign(avNamespace, claims, 90, []*ecdsa.PublicKey{&deviceKey.PublicKey}, testNow)
	require.NoError(t, err)
	doc := decodeMdoc(t, avNamespace, credentials[0])

	var msg cose.UntaggedSign1Message
	require.NoError(t, msg.UnmarshalCBOR(doc.IssuerSigned.IssuerAuth))
	got, err := cbor.Marshal([]any{doc.DocType, doc.IssuerSigned.NameSpaces, msg.Headers.RawProtected, msg.Payload})
	require.NoError(t, err)

	golden := filepath.Join("testdata", "age_over_18_21.cbor")
	if *update {
		require.NoError(t, os.WriteFile(golden, got, 0o644))
	}
	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	require.Equal(t, want, got)
}
