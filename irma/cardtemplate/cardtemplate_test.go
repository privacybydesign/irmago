package cardtemplate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const goodCard = `<?xml version="1.0" encoding="UTF-8"?>
<!-- the e-mail card -->
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 358 226" width="358" height="226">
  <defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#F2B640"/><stop offset="1" stop-color="#E9A21F"/></linearGradient></defs>
  <rect width="358" height="226" fill="url(#bg)"/>
  <text x="62" y="30" font-family="Open Sans" font-size="13" font-weight="700" fill="#1D1D1B">{{credential.name}}</text>
  <text x="62" y="48" font-family="Open Sans" font-size="12" font-weight="600" fill="#1D1D1B">{{email}}</text>
  <g font-family="Open Sans" font-size="10">
    <text x="20" y="120" fill="#1D1D1B">{{ label.domain }}<tspan x="20" dy="14" font-weight="bold">{{domain}}</tspan></text>
    <text x="20" y="200" fill="#1D1D1B">{{issuer.name}}</text>
  </g>
</svg>
`

var emailAttributes = []string{"email", "domain"}

func TestCheckAcceptsAGoodCard(t *testing.T) {
	require.Empty(t, Check([]byte(goodCard), emailAttributes))
	require.Empty(t, Check([]byte(goodCard), nil))
}

// change returns goodCard with one replacement, which must apply.
func change(t *testing.T, old, new string) []byte {
	t.Helper()
	require.Contains(t, goodCard, old)
	return []byte(strings.Replace(goodCard, old, new, 1))
}

func TestCheckFindsEachProblem(t *testing.T) {
	cases := []struct {
		name     string
		old, new string
		want     string
	}{
		{"other canvas", `viewBox="0 0 358 226"`, `viewBox="0 0 340 214"`, `viewBox is "0 0 340 214"`},
		{"no canvas", ` viewBox="0 0 358 226"`, ``, "has no viewBox"},
		{"other typeface", `font-family="Open Sans" font-size="13"`, `font-family="Alexandria" font-size="13"`, `font-family "Alexandria" is not allowed`},
		{"typeface list", `font-family="Open Sans" font-size="13"`, `font-family="Open Sans, sans-serif" font-size="13"`, `font-family "Open Sans, sans-serif" is not allowed`},
		{"no typeface", ` font-family="Open Sans" font-size="13"`, ` font-size="13"`, "a <text> element has no font-family"},
		{"weight not shipped", `font-weight="700"`, `font-weight="900"`, `font-weight "900" is not allowed`},
		{"style element", `<defs>`, `<style>text{font-family:Courier}</style><defs>`, "a <style> element is not allowed"},
		{"font in style", `font-weight="700"`, `style="font-family: Courier"`, "a style attribute sets a font"},
		{"unknown attribute", `{{email}}`, `{{phone}}`, "placeholder {{phone}}: the credential type has no attribute phone"},
		{"label of unknown attribute", `{{ label.domain }}`, `{{label.phone}}`, "placeholder {{label.phone}}: the credential type has no attribute phone"},
		{"unknown dotted placeholder", `{{issuer.name}}`, `{{issuer.logo}}`, "placeholder {{issuer.logo}} is not allowed"},
		{"empty placeholder", `{{email}}`, `{{}}`, "placeholder {{}} is not allowed"},
		{"not xml", `</svg>`, ``, "is not a valid SVG file"},
		{"no namespace", ` xmlns="http://www.w3.org/2000/svg"`, ``, "is not a valid SVG file: the root element is not <svg xmlns="},
		{"two roots", `</svg>`, `</svg><svg xmlns="http://www.w3.org/2000/svg"/>`, "is not a valid SVG file: there is more than one root element"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems := Check(change(t, c.old, c.new), emailAttributes)
			require.Len(t, problems, 1, "%v", problems)
			require.Contains(t, problems[0], c.want)
		})
	}
}

func TestCheckOtherRoots(t *testing.T) {
	problems := Check([]byte(`<html><body/></html>`), nil)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "is not a valid SVG file: the root element is not <svg")

	problems = Check([]byte("  "), nil)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "is not a valid SVG file: there is no root element")
}

func TestCheckLeavesTheSvgElementsToTheWallet(t *testing.T) {
	card := change(t, `<defs>`, `<script>1</script><defs><filter id="f"><feGaussianBlur stdDeviation="2"/></filter>`)
	require.Empty(t, Check(card, emailAttributes))
}

func TestCheckSize(t *testing.T) {
	big := change(t, `<!-- the e-mail card -->`, `<!--`+strings.Repeat("x", MaxBytes)+`-->`)
	problems := Check(big, emailAttributes)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "more than the 262144 allowed")
}

func TestCheckWithoutCredentialType(t *testing.T) {
	// Any attribute id goes, but the form of a placeholder is still checked.
	require.Empty(t, Check(change(t, `{{email}}`, `{{phone}}`), nil))
	require.Len(t, Check(change(t, `{{email}}`, `{{a.b}}`), nil), 1)
	// A credential type that is known to have no attributes is not the same.
	require.Len(t, Check([]byte(goodCard), []string{}), 3)
}

func TestCheckReportsAProblemOnce(t *testing.T) {
	card := strings.ReplaceAll(goodCard, `font-family="Open Sans"`, `font-family="Arial"`)
	card = strings.ReplaceAll(card, `{{email}}`, `{{phone}} {{phone}}`)
	require.Len(t, Check([]byte(card), emailAttributes), 2)
}

func TestIsCardTemplatePath(t *testing.T) {
	require.True(t, IsCardTemplatePath("pbdf/Issues/email/card.svg"))
	require.True(t, IsCardTemplatePath(filepath.Join("pbdf", "Issues", "email", "card.svg")))
	for _, p := range []string{
		"card.svg",
		"pbdf/card.svg",
		"pbdf/Issues/card.svg",
		"pbdf/Issues/email/logo.svg",
		"pbdf/Issues/email/art/card.svg",
		"pbdf/Other/email/card.svg",
	} {
		require.False(t, IsCardTemplatePath(p), p)
	}
}

// scheme writes a scheme folder with one credential type, and returns its path.
func scheme(t *testing.T, card, index string) string {
	t.Helper()
	dir := t.TempDir()
	cred := filepath.Join(dir, "pbdf", "Issues", "email")
	require.NoError(t, os.MkdirAll(cred, 0o755))
	description := `<IssueSpecification version="4"><Attributes><Attribute id="email"/><Attribute id="domain"/></Attributes></IssueSpecification>`
	require.NoError(t, os.WriteFile(filepath.Join(cred, "description.xml"), []byte(description), 0o644))
	if card != "" {
		require.NoError(t, os.WriteFile(filepath.Join(cred, FileName), []byte(card), 0o644))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index"), []byte(index), 0o644))
	return dir
}

func TestCheckScheme(t *testing.T) {
	signed := "abc test/pbdf/Issues/email/description.xml\nabc test/pbdf/Issues/email/card.svg\n"

	problems, err := CheckScheme(scheme(t, goodCard, signed), true)
	require.NoError(t, err)
	require.Empty(t, problems)

	// A scheme without card templates is fine, also without an index.
	dir := scheme(t, "", "")
	require.NoError(t, os.Remove(filepath.Join(dir, "index")))
	problems, err = CheckScheme(dir, true)
	require.NoError(t, err)
	require.Empty(t, problems)

	// The attribute ids come from the credential type's description.xml.
	problems, err = CheckScheme(scheme(t, strings.Replace(goodCard, "{{email}}", "{{phone}}", 1), signed), true)
	require.NoError(t, err)
	require.Equal(t, []string{"pbdf/Issues/email/card.svg: placeholder {{phone}}: the credential type has no attribute phone"}, problems)
}

func TestCheckSchemeUnsignedCard(t *testing.T) {
	dir := scheme(t, goodCard, "abc test/pbdf/Issues/email/description.xml\n")

	problems, err := CheckScheme(dir, true)
	require.NoError(t, err)
	require.Len(t, problems, 1)
	require.Contains(t, problems[0], "pbdf/Issues/email/card.svg: is not in the scheme's index")

	// Before signing there is no index to be in.
	problems, err = CheckScheme(dir, false)
	require.NoError(t, err)
	require.Empty(t, problems)
}

// A scheme path may hold characters that are a pattern to filepath.Glob.
func TestCheckSchemePathWithPatternCharacters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my[a]scheme")
	require.NoError(t, os.Rename(scheme(t, strings.Replace(goodCard, "{{email}}", "{{phone}}", 1), ""), dir))

	problems, err := CheckScheme(dir, false)
	require.NoError(t, err)
	require.Equal(t, []string{"pbdf/Issues/email/card.svg: placeholder {{phone}}: the credential type has no attribute phone"}, problems)
}
