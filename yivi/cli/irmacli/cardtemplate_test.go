package irmacli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/irma"
	"github.com/stretchr/testify/require"
)

const testCard = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 358 226">
  <rect width="358" height="226" fill="#F2B640"/>
  <text x="20" y="40" font-family="Open Sans" font-size="14" font-weight="700">{{credential.name}}</text>
  <text x="20" y="120" font-family="Open Sans" font-size="12">{{label.email}}: {{email}}</text>
</svg>
`

// copyTestScheme returns the path of a copy of the test scheme, in a folder
// that can serve as irma_configuration, and the path of its card template for
// the e-mail credential type (which the copy does not have yet).
func copyTestScheme(t *testing.T) (scheme, card string) {
	t.Helper()
	scheme = filepath.Join(t.TempDir(), "test")
	require.NoError(t, common.CopyDirectory(filepath.Join("..", "..", "..", "testdata", "irma_configuration", "test"), scheme))
	return scheme, filepath.Join(scheme, "test", "Issues", "email", "card.svg")
}

func sign(t *testing.T, scheme string, skipverification bool) error {
	t.Helper()
	key, err := readPrivateKey(filepath.Join(scheme, "sk.pem"))
	require.NoError(t, err)
	return signScheme(key, scheme, skipverification)
}

func index(t *testing.T, scheme string) string {
	t.Helper()
	bts, err := os.ReadFile(filepath.Join(scheme, "index"))
	require.NoError(t, err)
	return string(bts)
}

func TestSignAndVerifyCardTemplate(t *testing.T) {
	scheme, card := copyTestScheme(t)
	require.NoError(t, os.WriteFile(card, []byte(testCard), 0o644))
	// Only a credential type's card.svg is signed, no other SVG.
	require.NoError(t, os.WriteFile(filepath.Join(scheme, "test", "card.svg"), []byte(testCard), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(scheme, "test", "Issues", "email", "other.svg"), []byte(testCard), 0o644))

	require.NoError(t, sign(t, scheme, true))

	idx := index(t, scheme)
	require.Contains(t, idx, " test/test/Issues/email/card.svg\n")
	require.NotContains(t, idx, "test/test/card.svg")
	require.NotContains(t, idx, "other.svg")
	require.NoError(t, VerifyScheme(scheme, false))
	require.NoError(t, runVerify(filepath.Dir(scheme), false))
}

func TestSignRefusesInvalidCardTemplate(t *testing.T) {
	scheme, card := copyTestScheme(t)
	before := index(t, scheme)
	bad := strings.Replace(testCard, "{{email}}", "{{phone}}", 1)
	require.NoError(t, os.WriteFile(card, []byte(bad), 0o644))

	// Also when the verification after signing is skipped.
	for _, skipverification := range []bool{true, false} {
		err := sign(t, scheme, skipverification)
		require.ErrorContains(t, err, "invalid card templates")
		require.ErrorContains(t, err, "test/Issues/email/card.svg: placeholder {{phone}}: the credential type has no attribute phone")
	}
	require.Equal(t, before, index(t, scheme), "nothing is signed")
}

func TestVerifyRefusesInvalidCardTemplate(t *testing.T) {
	scheme, card := copyTestScheme(t)
	require.NoError(t, os.WriteFile(card, []byte(testCard), 0o644))
	require.NoError(t, sign(t, scheme, true))

	// A card template whose format is wrong, with an index that matches it:
	// what signing with a tool without the checks would give.
	bad := strings.Replace(testCard, `font-family="Open Sans" font-size="14"`, `font-family="Arial" font-size="14"`, 1)
	require.NoError(t, os.WriteFile(card, []byte(bad), 0o644))
	key, err := readPrivateKey(filepath.Join(scheme, "sk.pem"))
	require.NoError(t, err)
	require.NoError(t, writeSignedIndex(key, scheme, "test", irma.SchemeTypeIssuer))

	err = VerifyScheme(scheme, false)
	require.ErrorContains(t, err, `test/Issues/email/card.svg: font-family "Arial" is not allowed`)
	require.ErrorContains(t, runVerify(filepath.Dir(scheme), false), `font-family "Arial" is not allowed`)
}

func TestVerifyRefusesUnsignedCardTemplate(t *testing.T) {
	// The test scheme as it is signed, with a card template added afterwards:
	// what signing with a tool from before card templates gives.
	scheme, card := copyTestScheme(t)
	require.NoError(t, VerifyScheme(scheme, false))
	require.NoError(t, os.WriteFile(card, []byte(testCard), 0o644))

	err := VerifyScheme(scheme, false)
	require.ErrorContains(t, err, "test/Issues/email/card.svg: is not in the scheme's index")
}
