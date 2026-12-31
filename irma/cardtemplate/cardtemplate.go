// Package cardtemplate checks the format of the card templates in an issuer
// scheme. A credential type can have one: the file card.svg in its folder,
// next to logo.png. It is an SVG picture of the credential as a card, with
// {{placeholder}} texts that a wallet replaces by the credential's values,
// the same way as the SVG templates of SD-JWT VC type metadata.
//
// The checks are for the people who make and sign a scheme: `irma scheme
// verify` and `irma scheme sign` run them. Parsing a scheme does not, so a
// client or server never refuses a scheme over a card template, and the rules
// can change without older software losing its scheme updates.
//
// The checks are about the format only: the canvas, the typeface and the
// placeholders. A <style> element is refused because it could set a typeface
// unseen. Apart from that they do not limit which SVG elements a card
// template uses: the file reaches a wallet as it is signed, and what a wallet
// draws of it is up to the wallet.
//
// These rules are for card templates in a scheme only. They say nothing about
// the SVG templates an SD-JWT VC issuer publishes in its type metadata.
package cardtemplate

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// FileName is the name of a credential type's card template, in
	// <scheme>/<issuer>/Issues/<credential>/.
	FileName = "card.svg"

	// MaxBytes is the largest card template allowed.
	MaxBytes = 256 << 10

	// ViewBox is the canvas every card template is drawn on.
	ViewBox = "0 0 358 226"

	svgNamespace = "http://www.w3.org/2000/svg"

	// FontFamily is the only typeface a card template may use: the one the
	// Yivi app ships, in the weights MinFontWeight to MaxFontWeight.
	FontFamily = "Open Sans"

	MinFontWeight = 300
	MaxFontWeight = 800

	// Placeholders that are not an attribute: the credential type's name and
	// the issuer's name, both in the user's language.
	PlaceholderCredentialName = "credential.name"
	PlaceholderIssuerName     = "issuer.name"

	// LabelPrefix comes before an attribute id in the placeholder for that
	// attribute's name in the user's language, as in {{label.email}}.
	LabelPrefix = "label."
)

var (
	anyPlaceholder = regexp.MustCompile(`\{\{([^{}]*)\}\}`)
	attributeName  = regexp.MustCompile(`^[A-Za-z0-9_\-]+$`)
	separators     = regexp.MustCompile(`[\s,]+`)
)

// IsCardTemplatePath reports whether a path relative to a scheme's folder is
// where a credential type's card template goes: <issuer>/Issues/<credential>/card.svg.
func IsCardTemplatePath(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return len(parts) == 4 && parts[1] == "Issues" && parts[3] == FileName
}

// Check checks one card template and returns what is wrong with it, one line
// per problem. An empty result means the template is valid.
//
// attributeIDs are the attribute ids of the credential type the template
// belongs to: a placeholder for any other attribute is a problem. When it is
// nil the credential type is not known, and only the form of the placeholders
// is checked.
func Check(svg []byte, attributeIDs []string) []string {
	var problems []string
	if len(svg) > MaxBytes {
		problems = append(problems, fmt.Sprintf("is %d bytes, more than the %d allowed", len(svg), MaxBytes))
	}

	found, err := checkDocument(svg)
	if err != nil {
		// Not well-formed, or not an SVG: nothing else can be said about it.
		return append(problems, "is not a valid SVG file: "+err.Error())
	}
	problems = append(problems, found...)
	problems = append(problems, checkPlaceholders(svg, attributeIDs)...)
	return problems
}

// checkDocument reads svg as XML and checks the root's viewBox and every font
// the template names. It fails when svg is not well-formed XML with a single
// <svg> root in the SVG namespace.
func checkDocument(svg []byte) ([]string, error) {
	var problems []string
	seen := map[string]struct{}{}
	add := func(format string, args ...any) {
		p := fmt.Sprintf(format, args...)
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			problems = append(problems, p)
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(svg))
	dec.Strict = true
	dec.Entity = xml.HTMLEntity

	// hasFont holds, per open element, whether it or an element around it
	// names a typeface.
	var hasFont []bool
	rootSeen := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inherited := len(hasFont) > 0 && hasFont[len(hasFont)-1]
			if len(hasFont) == 0 {
				if rootSeen {
					return nil, errors.New("there is more than one root element")
				}
				rootSeen = true
				if t.Name.Local != "svg" || t.Name.Space != svgNamespace {
					return nil, fmt.Errorf(`the root element is not <svg xmlns="%s">`, svgNamespace)
				}
				if viewBox, ok := attr(t, "viewBox"); !ok {
					add(`the <svg> element has no viewBox; it must be "%s"`, ViewBox)
				} else if normalised := strings.Join(separators.Split(strings.TrimSpace(viewBox), -1), " "); normalised != ViewBox {
					add(`viewBox is "%s"; it must be "%s"`, viewBox, ViewBox)
				}
			}
			if family, ok := attr(t, "font-family"); ok {
				inherited = true
				if family != FontFamily {
					add(`font-family "%s" is not allowed; the only typeface is "%s"`, family, FontFamily)
				}
			}
			if weight, ok := attr(t, "font-weight"); ok && !allowedWeight(weight) {
				add(`font-weight "%s" is not allowed; use a multiple of 100 from %d to %d`, weight, MinFontWeight, MaxFontWeight)
			}
			if style, ok := attr(t, "style"); ok && setsFont(style) {
				add("a style attribute sets a font; use the font-family, font-size and font-weight attributes")
			}
			if t.Name.Local == "style" {
				add("a <style> element is not allowed: it could set a font; use attributes on the elements")
			}
			if t.Name.Local == "text" && !inherited {
				add(`a <text> element has no font-family; it must be "%s"`, FontFamily)
			}
			hasFont = append(hasFont, inherited)
		case xml.EndElement:
			hasFont = hasFont[:len(hasFont)-1]
		}
	}
	if !rootSeen {
		return nil, errors.New("there is no root element")
	}
	return problems, nil
}

func attr(el xml.StartElement, name string) (string, bool) {
	for _, a := range el.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

func allowedWeight(v string) bool {
	switch v {
	case "normal", "bold": // 400 and 700
		return true
	}
	n, err := strconv.Atoi(v)
	return err == nil && n >= MinFontWeight && n <= MaxFontWeight && n%100 == 0
}

// setsFont reports whether an inline style has a font property, which would
// get around the checks on the font attributes.
func setsFont(style string) bool {
	for declaration := range strings.SplitSeq(style, ";") {
		property, _, _ := strings.Cut(declaration, ":")
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(property)), "font") {
			return true
		}
	}
	return false
}

func checkPlaceholders(svg []byte, attributeIDs []string) []string {
	var known map[string]struct{}
	if attributeIDs != nil {
		known = make(map[string]struct{}, len(attributeIDs))
		for _, id := range attributeIDs {
			known[id] = struct{}{}
		}
	}

	var problems []string
	seen := map[string]struct{}{}
	for _, m := range anyPlaceholder.FindAllSubmatch(svg, -1) {
		name := strings.TrimSpace(string(m[1]))
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}

		if name == PlaceholderCredentialName || name == PlaceholderIssuerName {
			continue
		}
		id := strings.TrimPrefix(name, LabelPrefix)
		if !attributeName.MatchString(id) {
			problems = append(problems, fmt.Sprintf(
				"placeholder {{%s}} is not allowed; use an attribute id, %s<attribute id>, %s or %s",
				name, LabelPrefix, PlaceholderCredentialName, PlaceholderIssuerName))
			continue
		}
		if known == nil {
			continue
		}
		if _, ok := known[id]; !ok {
			problems = append(problems, fmt.Sprintf(
				"placeholder {{%s}}: the credential type has no attribute %s", name, id))
		}
	}
	return problems
}

// CheckScheme checks every card template in the scheme folder at schemePath
// and returns what is wrong, one line per problem, each starting with the
// template's path in the scheme. An empty result means all templates are
// valid, or that there are none.
//
// With requireSigned, a card template that the scheme's index does not list is
// a problem too. Versions of `irma scheme sign` from before card templates
// leave them out of the index without saying so, and an unsigned file never
// reaches a client.
func CheckScheme(schemePath string, requireSigned bool) ([]string, error) {
	// Walk the folders, not filepath.Glob: a scheme path with a pattern
	// character in it, such as "[", would match no card and skip every check.
	// os.ReadDir returns the entries sorted by name.
	issuers, err := os.ReadDir(schemePath)
	if err != nil {
		return nil, err
	}
	var cards []string
	for _, issuer := range issuers {
		issues := filepath.Join(schemePath, issuer.Name(), "Issues")
		credentials, _ := os.ReadDir(issues) // not an issuer folder, or no credential types
		for _, credential := range credentials {
			cards = append(cards, filepath.Join(issues, credential.Name(), FileName))
		}
	}

	var signed map[string]struct{}
	var problems []string
	for _, card := range cards {
		if info, err := os.Stat(card); err != nil || info.IsDir() {
			continue
		}
		rel, err := filepath.Rel(schemePath, card)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		add := func(problem string) { problems = append(problems, rel+": "+problem) }

		if requireSigned {
			if signed == nil {
				if signed, err = signedFiles(schemePath); err != nil {
					return nil, err
				}
			}
			if _, ok := signed[rel]; !ok {
				add("is not in the scheme's index: sign the scheme again with this version of the yivi command line tool or a later one, earlier versions leave card templates out")
			}
		}

		svg, err := os.ReadFile(card)
		if err != nil {
			return nil, err
		}
		attributeIDs, err := credentialAttributeIDs(filepath.Dir(card))
		if err != nil {
			add("cannot read the attributes from description.xml: " + err.Error())
			attributeIDs = nil
		}
		for _, problem := range Check(svg, attributeIDs) {
			add(problem)
		}
	}
	return problems, nil
}

// signedFiles returns the files the scheme's index lists, as paths relative to
// the scheme folder. A line of the index is "<sha256> <scheme id>/<path>".
func signedFiles(schemePath string) (map[string]struct{}, error) {
	bts, err := os.ReadFile(filepath.Join(schemePath, "index"))
	if err != nil {
		return nil, err
	}
	files := map[string]struct{}{}
	for line := range strings.SplitSeq(string(bts), "\n") {
		_, path, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		if _, rel, ok := strings.Cut(path, "/"); ok {
			files[rel] = struct{}{}
		}
	}
	return files, nil
}

// credentialAttributeIDs reads the attribute ids from the description.xml in
// a credential type's folder. The result is never nil when there is no error.
func credentialAttributeIDs(dir string) ([]string, error) {
	bts, err := os.ReadFile(filepath.Join(dir, "description.xml"))
	if err != nil {
		return nil, err
	}
	var description struct {
		Attributes []struct {
			ID string `xml:"id,attr"`
		} `xml:"Attributes>Attribute"`
	}
	if err := xml.Unmarshal(bts, &description); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(description.Attributes))
	for _, a := range description.Attributes {
		ids = append(ids, a.ID)
	}
	return ids, nil
}
