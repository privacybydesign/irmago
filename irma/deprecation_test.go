package irma

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCredentialTypeDeprecated(t *testing.T) {
	past := Timestamp(time.Now().Add(-24 * time.Hour))
	future := Timestamp(time.Now().Add(24 * time.Hour))
	credID := NewCredentialTypeIdentifier("irma-demo.RU.studentCard")

	conf := func(credSince, issuerSince Timestamp) *Configuration {
		return &Configuration{
			CredentialTypes: map[CredentialTypeIdentifier]*CredentialType{
				credID: {ID: "studentCard", IssuerID: "RU", SchemeManagerID: "irma-demo", DeprecatedSince: credSince},
			},
			Issuers: map[IssuerIdentifier]*Issuer{
				NewIssuerIdentifier("irma-demo.RU"): {ID: "RU", SchemeManagerID: "irma-demo", DeprecatedSince: issuerSince},
			},
		}
	}

	t.Run("neither deprecated", func(t *testing.T) {
		require.False(t, conf(Timestamp{}, Timestamp{}).CredentialTypeDeprecated(credID))
	})
	t.Run("credential type deprecated", func(t *testing.T) {
		require.True(t, conf(past, Timestamp{}).CredentialTypeDeprecated(credID))
	})
	t.Run("issuer deprecated", func(t *testing.T) {
		require.True(t, conf(Timestamp{}, past).CredentialTypeDeprecated(credID))
	})
	t.Run("deprecation in the future is not in effect yet", func(t *testing.T) {
		require.False(t, conf(future, future).CredentialTypeDeprecated(credID))
	})
	t.Run("unknown credential type", func(t *testing.T) {
		require.False(t, conf(past, past).CredentialTypeDeprecated(NewCredentialTypeIdentifier("irma-demo.RU.unknown")))
	})
	t.Run("unknown issuer", func(t *testing.T) {
		c := conf(Timestamp{}, Timestamp{})
		c.Issuers = map[IssuerIdentifier]*Issuer{}
		require.False(t, c.CredentialTypeDeprecated(credID))
	})
}
