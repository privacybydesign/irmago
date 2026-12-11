package mdoc

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"time"

	cose "github.com/veraison/go-cose"

	"github.com/privacybydesign/irmago/eudi/credentials/statuslist"
)

// ISO/IEC 18013-5 requires an IssuerSignedItem's random value to be at least 16 bytes.
const (
	minSaltLength = 16
	saltLength    = 16
)

// Fails the build if saltLength drops below the ISO floor.
const _ = uint(saltLength - minSaltLength)

// IssuerSigner signs mdocs with a document signer key (ISO/IEC 18013-5 9.1.2).
type IssuerSigner struct {
	Key *ecdsa.PrivateKey // P-256: the MSO is signed with ES256
	// X5Chain is the DS certificate first, then the rest of its chain, each DER.
	X5Chain [][]byte
	Rand    io.Reader // salts and digest ID order; crypto/rand when nil
}

// IssuedValidityInfo coarsens the timestamps to midnight UTC so they can't link
// presentations (ISO/IEC 18013-5 9.1.2.4, AV spec §3.4.1); down, so validFrom is never in the future.
func IssuedValidityInfo(now time.Time, days int) ValidityInfo {
	now = now.UTC().Truncate(24 * time.Hour)
	return ValidityInfo{
		Signed:     now,
		ValidFrom:  now,
		ValidUntil: now.AddDate(0, 0, days),
	}
}

// Sign builds and signs one mdoc. claims maps namespace -> element identifier -> value;
// status, when not nil, is the MSO's Token Status List reference.
func (s IssuerSigner) Sign(docType string, claims map[string]map[string]any, validity ValidityInfo, deviceKey *ecdsa.PublicKey, status *statuslist.StatusClaim) (IssuerSigned, error) {
	if len(s.X5Chain) == 0 {
		return IssuerSigned{}, errors.New("x5chain is empty")
	}
	// ISO/IEC 18013-5: at least one namespace, each with at least one item.
	if len(claims) == 0 {
		return IssuerSigned{}, errors.New("no claims")
	}
	if deviceKey == nil || deviceKey.X == nil || deviceKey.Y == nil {
		return IssuerSigned{}, errors.New("device key is missing")
	}
	rnd := s.Rand
	if rnd == nil {
		rnd = rand.Reader
	}

	nameSpaces := map[string][]Tag24Item{}
	valueDigests := map[string]map[uint64][]byte{}
	for _, namespace := range slices.Sorted(maps.Keys(claims)) {
		values := claims[namespace]
		if len(values) == 0 {
			return IssuerSigned{}, fmt.Errorf("namespace %s has no claims", namespace)
		}

		// Random digest ID order, so a disclosed claim's digest ID says nothing about
		// the undisclosed ones. Sorted first, so a seeded Rand gives the same order.
		identifiers := slices.Sorted(maps.Keys(values))
		if err := shuffleIdentifiers(rnd, identifiers); err != nil {
			return IssuerSigned{}, fmt.Errorf("shuffle claim order: %w", err)
		}

		items := make([]Tag24Item, len(identifiers))
		digests := make(map[uint64][]byte, len(identifiers))
		for i, identifier := range identifiers {
			salt := make([]byte, saltLength)
			if _, err := io.ReadFull(rnd, salt); err != nil {
				return IssuerSigned{}, fmt.Errorf("generate salt: %w", err)
			}
			if len(salt) < minSaltLength {
				return IssuerSigned{}, fmt.Errorf(
					"salt is %d bytes, but ISO/IEC 18013-5 requires the IssuerSignedItem random value to be at least %d",
					len(salt), minSaltLength)
			}
			item := IssuerSignedItem{
				DigestID:          uint64(i),
				Random:            salt,
				ElementIdentifier: identifier,
				ElementValue:      values[identifier],
			}

			// Hashed from the bytes the item travels as, so a map value's encoding order can't break the digest.
			wrapped, err := tag24Wrap(item)
			if err != nil {
				return IssuerSigned{}, fmt.Errorf("wrap item: %w", err)
			}
			digest := sha256.Sum256(wrapped)
			items[i] = Tag24Item{EncodedItem: wrapped}
			digests[item.DigestID] = digest[:]
		}
		nameSpaces[namespace] = items
		valueDigests[namespace] = digests
	}

	coseDeviceKey, err := coseKeyFromECDSA(deviceKey)
	if err != nil {
		return IssuerSigned{}, fmt.Errorf("convert holder pub key: %w", err)
	}

	mso := MSO{
		Version:         "1.0",
		DigestAlgorithm: "SHA-256",
		ValueDigests:    valueDigests,
		DocType:         docType,
		ValidityInfo:    validity,
		DeviceKeyInfo:   DeviceKeyInfo{DeviceKey: coseDeviceKey},
		Status:          status,
	}

	msoBytes, err := tag24WrapWithMode(mso, tdateEncMode)
	if err != nil {
		return IssuerSigned{}, fmt.Errorf("wrap mso: %w", err)
	}

	signer, err := cose.NewSigner(cose.AlgorithmES256, s.Key)
	if err != nil {
		return IssuerSigned{}, fmt.Errorf("create signer: %w", err)
	}

	// Untagged: ISO 18013-5 IssuerAuth is a bare COSE_Sign1 array.
	msg := cose.UntaggedSign1Message{Headers: cose.NewSign1Message().Headers,
		Payload: msoBytes}
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES256)

	// RFC 9360: COSE_X509 = bstr / [2*certs: bstr], so a lone certificate is a bstr.
	var x5chain any = s.X5Chain
	if len(s.X5Chain) == 1 {
		x5chain = s.X5Chain[0]
	}
	msg.Headers.Unprotected[int64(33)] = x5chain

	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return IssuerSigned{}, fmt.Errorf("sign mso: %w", err)
	}

	coseBytes, err := msg.MarshalCBOR()
	if err != nil {
		return IssuerSigned{}, fmt.Errorf("marshal cose: %w", err)
	}
	return IssuerSigned{NameSpaces: nameSpaces, IssuerAuth: coseBytes}, nil
}

func shuffleIdentifiers(rnd io.Reader, identifiers []string) error {
	for i := len(identifiers) - 1; i > 0; i-- {
		jBig, err := rand.Int(rnd, big.NewInt(int64(i+1)))
		if err != nil {
			return fmt.Errorf("generate shuffle index: %w", err)
		}
		j := int(jBig.Int64())
		identifiers[i], identifiers[j] = identifiers[j], identifiers[i]
	}
	return nil
}
