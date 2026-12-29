package keyshareserver

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

const linkedEmailsTestPin = "puZGbaLDmFywGhFDi4vW2G87ZhXpaUsvymZwNJfB/SU=\n"

func linkedEmailsRequest(t *testing.T, username, token string) (*http.Response, string) {
	req, err := http.NewRequest(http.MethodGet, "http://localhost:8080/api/v2/users/emails", nil)
	require.NoError(t, err)
	req.Header.Set("X-IRMA-Keyshare-Username", username)
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	res, err := test.NewHTTPClient().Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res, string(body)
}

func requireLinkedEmailsRefused(t *testing.T, username, token string) {
	res, body := linkedEmailsRequest(t, username, token)
	require.Equal(t, http.StatusForbidden, res.StatusCode)
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	require.Contains(t, body, "UNAUTHORIZED")
	require.NotContains(t, body, "example.com")
}

func TestLinkedEmails(t *testing.T) {
	db := createDB(t)
	db.(*MemoryDB).LinkedEmails = map[string][]irma.KeyshareLinkedEmail{
		"testusername": {{Email: "a@example.com"}, {Email: "b@example.com", DeleteInProgress: true}},
	}
	keyshareServer, httpServer := StartKeyshareServer(t, db, "")
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			StopKeyshareServer(t, keyshareServer, httpServer)
		}
	}
	defer stop()

	// Log everything there is to log
	var logs bytes.Buffer
	level, out := irma.Logger.GetLevel(), irma.Logger.Out
	irma.Logger.SetLevel(logrus.TraceLevel)
	irma.Logger.SetOutput(&logs)
	defer func() {
		irma.Logger.SetLevel(level)
		irma.Logger.SetOutput(out)
	}()

	sk := loadClientPrivateKey(t)
	var status irma.KeysharePinStatus
	test.HTTPPost(t, nil, "http://localhost:8080/api/v1/users/verify/pin_challengeresponse",
		marshalJSON(t, irma.KeyshareAuthResponse{AuthResponseJWT: doChallengeResponse(t, sk, "testusername", linkedEmailsTestPin)}), nil,
		200, &status,
	)
	require.Equal(t, "success", status.Status)
	token := status.Message

	// The accounts of createDB share a token ID, which real accounts never do, so add a fresh one
	otherSecrets, err := keyshareServer.core.NewUserSecrets(linkedEmailsTestPin, nil)
	require.NoError(t, err)
	require.NoError(t, db.AddUser(context.Background(), &User{Username: "otheruser", Secrets: UserSecrets(otherSecrets)}))
	test.HTTPPost(t, nil, "http://localhost:8080/api/v1/users/verify/pin",
		marshalJSON(t, irma.KeyshareAuthResponse{KeyshareAuthResponseData: irma.KeyshareAuthResponseData{
			Username: "otheruser", Pin: linkedEmailsTestPin,
		}}), nil,
		200, &status,
	)
	require.Equal(t, "success", status.Status)
	otherToken := status.Message

	// Own account
	res, body := linkedEmailsRequest(t, "testusername", token)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	require.JSONEq(t, `[
		{"email": "a@example.com", "delete_in_progress": false},
		{"email": "b@example.com", "delete_in_progress": true}
	]`, body)

	// Own account without linked addresses
	res, body = linkedEmailsRequest(t, "otheruser", otherToken)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.JSONEq(t, `[]`, body)

	// Token of another account, no token, garbage
	requireLinkedEmailsRefused(t, "testusername", otherToken)
	requireLinkedEmailsRefused(t, "testusername", "")
	requireLinkedEmailsRefused(t, "testusername", "ey.ey.ey")

	// Expired token: the valid one, with only its expiry changed
	bts, err := os.ReadFile(filepath.Join(test.FindTestdataFolder(t), "jwtkeys", "test-kss-sk-0.pem"))
	require.NoError(t, err)
	serverKey, err := jwt.ParseRSAPrivateKeyFromPEM(bts)
	require.NoError(t, err)
	resign := func(expiry time.Time) string {
		claims := jwt.MapClaims{}
		parsed, _, err := jwt.NewParser().ParseUnverified(token, claims)
		require.NoError(t, err)
		claims["exp"] = expiry.Unix()
		signed, err := parsed.SignedString(serverKey)
		require.NoError(t, err)
		return signed
	}
	res, _ = linkedEmailsRequest(t, "testusername", resign(time.Now().Add(time.Minute)))
	require.Equal(t, http.StatusOK, res.StatusCode) // so it is really the expiry that is refused below
	requireLinkedEmailsRefused(t, "testusername", resign(time.Now().Add(-time.Second)))

	// Token from before a PIN change
	changePin, err := jwt.NewWithClaims(jwt.SigningMethodES256, irma.KeyshareChangePinClaims{
		KeyshareChangePinData: irma.KeyshareChangePinData{
			Username: "testusername", OldPin: linkedEmailsTestPin, NewPin: "newpin",
		},
	}).SignedString(sk)
	require.NoError(t, err)
	test.HTTPPost(t, nil, "http://localhost:8080/api/v1/users/change/pin",
		marshalJSON(t, irma.KeyshareChangePin{ChangePinJWT: changePin}), nil,
		200, &status,
	)
	require.Equal(t, "success", status.Status)
	requireLinkedEmailsRefused(t, "testusername", token)

	// Stop first, so that everything has been logged
	stop()
	require.Contains(t, logs.String(), "/api/v2/users/emails")
	require.Contains(t, logs.String(), "<= response")
	require.NotContains(t, logs.String(), "example.com")
}
