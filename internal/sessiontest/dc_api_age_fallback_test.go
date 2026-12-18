package sessiontest

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/privacybydesign/irmago/eudi/credentials/mdoc"
	"github.com/privacybydesign/irmago/eudi/isomdoc"
	"github.com/privacybydesign/irmago/eudi/isomdoc/reader"
	"github.com/privacybydesign/irmago/eudi/openid4vp"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// v7AgeOverCircuit is the one-attribute v7 circuit Multipaz offers; v6 cannot
// prove the v0.11.0 issuer's mdoc.
var v7AgeOverCircuit = mdoc.ZkSystemSpec{
	ID:     "longfellow-libzk-v1_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121",
	System: "longfellow-libzk-v1",
	Params: map[string]any{
		mdoc.ZkParamVersion:       int64(7),
		mdoc.ZkParamCircuitHash:   "8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121",
		mdoc.ZkParamNumAttributes: int64(1),
		mdoc.ZkParamBlockEncHash:  int64(4151),
		mdoc.ZkParamBlockEncSig:   int64(4096),
	},
}

// Multipaz only asks with zkRequired set, so the fallback (zkRequest without
// zkRequired, wallet without prover) is asked by irmago's own reader, under the
// same test reader identity Multipaz uses.
func testDcApiAgeZkFallbackToOwnReader(t *testing.T) {
	c, sessionHandler := createPidIssuerTestClient(t)
	defer c.Close()

	issueAvMdocViaPythonIssuer(t, c, 1, sessionHandler)
	before := remainingAvInstances(t, c)

	builder := testReaderBuilder(t)
	request, err := builder.Build(multipazOrigin, avDocType, mdoc.DataElements{"age_over_18": false})
	require.NoError(t, err)

	data, err := json.Marshal(map[string]string{
		"deviceRequest":  base64.RawURLEncoding.EncodeToString(request.DeviceRequest),
		"encryptionInfo": request.EncryptionInfo,
	})
	require.NoError(t, err)
	session := presentOverDcApi(t, c, 2, sessionHandler, &openid4vp.DcApiRequest{
		Protocol: isomdoc.DcApiProtocolIsoMdoc,
		Origin:   multipazOrigin,
		Data:     data,
	})
	require.False(t, session.ZeroKnowledge, "a wallet without a prover answers in the clear")

	var answer struct {
		Response string `json:"response"`
	}
	require.NoError(t, json.Unmarshal([]byte(session.DcApiResponse), &answer))
	deviceResponse, err := request.OpenBase64(answer.Response)
	require.NoError(t, err)

	documents, err := builder.Verify(request, deviceResponse, avDocType, time.Now())
	require.NoError(t, err, "the reader must accept the plain fallback")
	require.Len(t, documents, 1)
	require.False(t, documents[0].ZeroKnowledge)
	plain := documents[0].Plain
	require.NotNil(t, plain)
	require.True(t, plain.Valid, "issuer signature: %s", plain.Error)
	require.True(t, plain.DeviceAuthValid, "device signature: %s", plain.Error)
	require.Equal(t, map[string]any{"age_over_18": true}, plain.Attributes)

	requireSingleDisclosureLog(t, c)
	require.Equal(t, before-1, remainingAvInstances(t, c), "a plain presentation spends one instance")
}

// testReaderBuilder is irmago's reader under the committed test reader identity,
// offering the v7 circuit without requiring it, and trusting the Python issuer.
func testReaderBuilder(t *testing.T) reader.Builder {
	t.Helper()
	dir := filepath.Join(testdataFolder, "eudi", "verifier")

	var chain []*x509.Certificate
	for _, name := range []string{"verifier.crt", "ca.crt"} {
		chain = append(chain, parsePEMCertificate(t, filepath.Join(dir, name)))
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "verifier_ec_priv.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(keyPEM)
	require.NotNil(t, block)
	key, err := x509.ParseECPrivateKey(block.Bytes)
	require.NoError(t, err)

	issuerBlock, _ := pem.Decode(readEudiPidIssuerPyCA(t))
	require.NotNil(t, issuerBlock)
	issuerCA, err := x509.ParseCertificate(issuerBlock.Bytes)
	require.NoError(t, err)

	return reader.Builder{
		Chain:      chain,
		Signer:     key,
		Algorithm:  cose.AlgorithmES256,
		Specs:      []mdoc.ZkSystemSpec{v7AgeOverCircuit},
		Verifier:   mdoc.NewVerifier([]*x509.Certificate{issuerCA}),
		ZkRequired: false,
	}
}

func parsePEMCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block, "%s is not PEM", path)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}
