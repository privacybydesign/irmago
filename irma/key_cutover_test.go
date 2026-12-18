package irma

import (
	"math"
	"testing"
	"time"

	"github.com/privacybydesign/gabi"
	"github.com/privacybydesign/gabi/big"
	"github.com/stretchr/testify/require"
)

// An issuer can stop every credential under a public key at once by giving that key the
// expiry date -1. These tests pin the rule that makes this work, so that nobody "fixes"
// negative expiry dates later without noticing.

var (
	cutoverIssuer   = NewIssuerIdentifier("irma-demo.MijnOverheid")
	cutoverCredType = NewCredentialTypeIdentifier("irma-demo.MijnOverheid.fullName")
)

const cutoverKeyCounter = 2 // the latest test key of irma-demo.MijnOverheid, with a private key

// cutoverMetadata builds the metadata attribute of a fullName credential signed with
// cutoverKeyCounter in the given week. The validity is as long as possible, so that the
// credential's own expiry date never plays a role.
func cutoverMetadata(signingWeek uint16) *MetadataAttribute {
	meta := NewMetadataAttribute(0x03)
	meta.setKeyCounter(cutoverKeyCounter)
	meta.setCredentialTypeIdentifier(cutoverCredType.String())
	meta.setSigningDate(time.Unix(int64(signingWeek)*ExpiryFactor, 0))
	meta.setValidityDuration(math.MaxUint16)
	return meta
}

// setCutoverKeyExpiry sets the expiry date of the test key in conf, as a scheme update would.
func setCutoverKeyExpiry(t *testing.T, conf *Configuration, expiry int64) {
	pk, err := conf.PublicKey(cutoverIssuer, cutoverKeyCounter)
	require.NoError(t, err)
	require.NotNil(t, pk)
	pk.ExpiryDate = expiry
}

func TestSignedAfterKeyExpiryRule(t *testing.T) {
	var (
		nowWeek  = uint16(time.Now().Unix() / ExpiryFactor)
		lastYear = time.Now().AddDate(-1, 0, 0).Unix()
		nextYear = time.Now().AddDate(1, 0, 0).Unix()
	)
	signingWeeks := []struct {
		name string
		week uint16
	}{
		{"week 0", 0},
		{"now", nowWeek},
		{"maximum week", math.MaxUint16},
	}
	// The expected outcome is written out, not computed with the rule, so that this test
	// fails if the rule changes.
	tests := []struct {
		name      string
		keyExpiry int64
		refused   [3]bool // per entry of signingWeeks
	}{
		// -1 is what an issuer uses to stop all credentials under a key.
		{"expiry -1", -1, [3]bool{true, true, true}},
		// 0 is not enough: a credential signed in week 0 is still accepted.
		{"expiry 0", 0, [3]bool{false, true, true}},
		{"expiry in the past", lastYear, [3]bool{false, true, true}},
		// A signing date after the expiry date of a valid key is also refused.
		{"expiry in the future", nextYear, [3]bool{false, false, true}},
	}

	for _, tt := range tests {
		for i, sw := range signingWeeks {
			t.Run(tt.name+"/signed "+sw.name, func(t *testing.T) {
				conf := parseConfiguration(t)
				setCutoverKeyExpiry(t, conf, tt.keyExpiry)
				meta := cutoverMetadata(sw.week)
				require.Equal(t, int64(sw.week)*ExpiryFactor, meta.SigningDate().Unix())
				require.True(t, meta.Expiry().After(time.Now()), "credential itself should not be expired")

				// What the verifier does.
				proofs := ProofList{&gabi.ProofD{ADisclosed: map[int]*big.Int{1: meta.Int}}}
				expired, err := proofs.Expired(conf, nil, nil)
				require.NoError(t, err)
				require.Equal(t, tt.refused[i], expired, "ProofList.Expired")

				// Skipping the expiry check of the credential type does not skip this rule.
				expired, err = proofs.Expired(conf, nil, []CredentialTypeIdentifier{cutoverCredType})
				require.NoError(t, err)
				require.Equal(t, tt.refused[i], expired, "ProofList.Expired with SkipExpiryCheck")

				// What the wallet uses to show the credential.
				refused, err := MetadataFromInt(meta.Int, conf).SignedAfterKeyExpiry()
				require.NoError(t, err)
				require.Equal(t, tt.refused[i], refused, "MetadataAttribute.SignedAfterKeyExpiry")
			})
		}
	}
}

func TestSignedAfterKeyExpiryFollowsConfiguration(t *testing.T) {
	conf := parseConfiguration(t)
	meta := MetadataFromInt(cutoverMetadata(0).Int, conf)

	refused, err := meta.SignedAfterKeyExpiry()
	require.NoError(t, err)
	require.False(t, refused)

	// The key is looked up again on every call, so a later scheme change is seen.
	setCutoverKeyExpiry(t, conf, -1)
	refused, err = meta.SignedAfterKeyExpiry()
	require.NoError(t, err)
	require.True(t, refused)

	setCutoverKeyExpiry(t, conf, time.Now().AddDate(1, 0, 0).Unix())
	refused, err = meta.SignedAfterKeyExpiry()
	require.NoError(t, err)
	require.False(t, refused)

	// A key the configuration does not know does not count.
	unknownKey := cutoverMetadata(0)
	unknownKey.setKeyCounter(1000)
	refused, err = MetadataFromInt(unknownKey.Int, conf).SignedAfterKeyExpiry()
	require.NoError(t, err)
	require.False(t, refused)
}

// TestKeyCutoverRefusesChosenSigningDates signs real credentials with the old private key,
// with signing dates that the issuer would never write: week 0 and the maximum week. After
// the key gets expiry -1, verifiers refuse both, also when the request skips the expiry
// check for the credential type.
func TestKeyCutoverRefusesChosenSigningDates(t *testing.T) {
	conf := parseConfiguration(t)

	// Attribute indices: 0 = secret, 1 = metadata, 2 = firstnames, 3 = firstname,
	// 4 = familyname, 5 = prefix.
	familyname := NewAttributeTypeIdentifier("irma-demo.MijnOverheid.fullName.familyname")
	indices := DisclosedAttributeIndices{{{CredentialIndex: 0, AttributeIndex: 4}}}
	context, nonce := big.NewInt(1), big.NewInt(0)

	verify := func(cred *gabi.Credential, skipExpiryCheck bool) ProofStatus {
		request := NewDisclosureRequest(familyname)
		request.Context, request.Nonce = context, nonce
		if skipExpiryCheck {
			request.SkipExpiryCheck = []CredentialTypeIdentifier{cutoverCredType}
		}
		proof, err := cred.CreateDisclosureProof([]int{1, 4}, nil, false, context, nonce)
		require.NoError(t, err)
		disclosure := &Disclosure{Proofs: gabi.ProofList{proof}, Indices: indices}
		_, status, err := disclosure.VerifyAgainstRequest(conf, request, context, nonce, nil, nil, false)
		require.NoError(t, err)
		return status
	}

	weekZero := issueWithMetadata(t, conf, cutoverMetadata(0))
	maxWeek := issueWithMetadata(t, conf, cutoverMetadata(math.MaxUint16))

	// Before the cutover: week 0 lies before the expiry date of the key, so it is accepted.
	// The maximum week lies after it (the key expires in 2030), so it is already refused.
	require.Equal(t, ProofStatusValid, verify(weekZero, false))
	require.Equal(t, ProofStatusExpired, verify(maxWeek, false))

	setCutoverKeyExpiry(t, conf, -1)
	for _, skip := range []bool{false, true} {
		require.Equal(t, ProofStatusExpired, verify(weekZero, skip))
		require.Equal(t, ProofStatusExpired, verify(maxWeek, skip))
	}
}

// issueWithMetadata signs a fullName credential with the given metadata attribute, using the
// private key of cutoverKeyCounter, and plays both the issuer and the wallet.
func issueWithMetadata(t *testing.T, conf *Configuration, meta *MetadataAttribute) *gabi.Credential {
	sk, err := conf.PrivateKeys.Get(cutoverIssuer, cutoverKeyCounter)
	require.NoError(t, err)
	require.NotNil(t, sk)
	pk, err := conf.PublicKey(cutoverIssuer, cutoverKeyCounter)
	require.NoError(t, err)
	require.NotNil(t, pk)

	credreq := &CredentialRequest{
		CredentialTypeID: cutoverCredType,
		KeyCounter:       cutoverKeyCounter,
		Attributes:       map[string]string{"firstnames": "John", "firstname": "John", "familyname": "Doe"},
	}
	attrs, err := credreq.AttributeList(conf, 0x03, nil, time.Now())
	require.NoError(t, err)
	attrs.Ints[0] = meta.Int

	context := big.NewInt(1)
	secret, err := gabi.GenerateSecretAttribute()
	require.NoError(t, err)
	nonce2, err := gabi.GenerateNonce()
	require.NoError(t, err)
	builder, err := gabi.NewCredentialBuilder(pk, context, secret, nonce2, nil, nil)
	require.NoError(t, err)
	msg, err := builder.CommitToSecretAndProve(big.NewInt(0))
	require.NoError(t, err)

	signature, err := gabi.NewIssuer(sk, pk, context).IssueSignature(msg.U, attrs.Ints, nil, nonce2, nil)
	require.NoError(t, err)
	cred, err := builder.ConstructCredential(signature, attrs.Ints)
	require.NoError(t, err)
	return cred
}
