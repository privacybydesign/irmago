package mdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"
)

func newIssuerSigner(t *testing.T) (IssuerSigner, *TestIssuer) {
	t.Helper()
	iss, err := NewTestIssuer()
	require.NoError(t, err)
	return IssuerSigner{Key: iss.dskey, X5Chain: [][]byte{iss.dscert.Raw, iss.iacacert.Raw}}, iss
}

func newHolderKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &key.PublicKey
}

func TestIssuerSignerSignsEveryNamespace(t *testing.T) {
	signer, iss := newIssuerSigner(t)
	claims := map[string]map[string]any{
		"org.example.a": {"age_over_18": true, "age_over_21": false},
		"org.example.b": {"nationality": "NL"},
	}
	signed, err := signer.Sign("org.example.doc", claims, IssuedValidityInfo(time.Now(), 90), newHolderKey(t), nil)
	require.NoError(t, err)

	disclosed, result := NewVerifier([]*x509.Certificate{iss.IACACert()}).VerifyAllDisclosedNamespaces(&MDoc{DocType: "org.example.doc", IssuerSigned: signed})
	require.True(t, result.Valid, result.Error)
	require.Equal(t, DisclosedNamespaces(claims), disclosed)
}

// RFC 9360: COSE_X509 = bstr / [2*certs: bstr], so a lone certificate is a bstr.
func TestIssuerSignerPutsALoneCertificateInAByteString(t *testing.T) {
	signer, _ := newIssuerSigner(t)
	signer.X5Chain = signer.X5Chain[:1]
	signed, err := signer.Sign("org.example.doc", map[string]map[string]any{"ns": {"a": true}}, IssuedValidityInfo(time.Now(), 90), newHolderKey(t), nil)
	require.NoError(t, err)

	var msg cose.UntaggedSign1Message
	require.NoError(t, msg.UnmarshalCBOR(signed.IssuerAuth))
	require.IsType(t, []byte{}, msg.Headers.Unprotected[int64(33)])
}

func TestIssuerSignerRejects(t *testing.T) {
	signer, _ := newIssuerSigner(t)
	claims := map[string]map[string]any{"ns": {"a": true}}
	cases := map[string]struct {
		signer    IssuerSigner
		claims    map[string]map[string]any
		deviceKey *ecdsa.PublicKey
	}{
		"no claims":            {signer, map[string]map[string]any{}, newHolderKey(t)},
		"empty namespace":      {signer, map[string]map[string]any{"ns": {}}, newHolderKey(t)},
		"nil device key":       {signer, claims, nil},
		"device key without x": {signer, claims, &ecdsa.PublicKey{Curve: elliptic.P256(), Y: big.NewInt(1)}},
		"off-curve device key": {signer, claims, &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}},
		"no x5chain":           {IssuerSigner{Key: signer.Key}, claims, newHolderKey(t)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.signer.Sign("org.example.doc", c.claims, IssuedValidityInfo(time.Now(), 90), c.deviceKey, nil)
			require.Error(t, err)
		})
	}
}
