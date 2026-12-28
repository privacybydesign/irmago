package myirmaserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/server"
	"github.com/privacybydesign/irmago/irma/server/irmaserver"
	"github.com/privacybydesign/irmago/irma/server/keyshare"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	linkUsername = "testuser"
	linkEmail    = "test@example.com"
	linkUserID   = 15
)

func newLinkTestDB() *memoryDB {
	return &memoryDB{
		userData: map[string]memoryUserData{
			linkUsername: {id: linkUserID, lastActive: time.Unix(0, 0)},
		},
	}
}

func linkResult(username, email string) *server.SessionResult {
	return &server.SessionResult{
		Status:      irma.ServerStatusDone,
		ProofStatus: irma.ProofStatusValid,
		Disclosed: [][]*irma.DisclosedAttribute{
			{{RawValue: &username}},
			{{RawValue: &email}},
		},
	}
}

func linkedEmails(t *testing.T, db *memoryDB) []userEmail {
	user, err := db.user(context.Background(), linkUserID)
	require.NoError(t, err)
	return user.Emails
}

// newLinkTestServer returns a server instance that keeps its sessions in the given Redis.
func newLinkTestServer(t *testing.T, mr *miniredis.Miniredis, db db) http.Handler {
	conf := &server.Configuration{
		SchemesPath:          filepath.Join(test.FindTestdataFolder(t), "irma_configuration"),
		Logger:               irma.Logger,
		DisableSchemesUpdate: true,
		StoreType:            "redis",
		RedisSettings:        &server.RedisSettings{Addr: mr.Addr(), DisableTLS: true},
	}
	irmaserv, err := irmaserver.New(conf)
	require.NoError(t, err)
	t.Cleanup(irmaserv.Stop)

	s := &Server{
		conf: &Configuration{
			Configuration:      conf,
			KeyshareAttributes: []irma.AttributeTypeIdentifier{irma.NewAttributeTypeIdentifier("test.test.mijnirma.email")},
			EmailAttributes:    []irma.AttributeTypeIdentifier{irma.NewAttributeTypeIdentifier("test.test.email.email")},
		},
		irmaserv: irmaserv,
		db:       db,
	}
	return s.Handler()
}

func linkPost(t *testing.T, handler http.Handler, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body)))
	return w
}

func requireLinkError(t *testing.T, w *httptest.ResponseRecorder, expected server.Error) {
	var rerr irma.RemoteError
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rerr))
	require.Equal(t, string(expected.Type), rerr.ErrorName)
	require.Equal(t, expected.Status, w.Code)
}

// setLinkResult stores a session result in Redis, as the instance that handles the proofs would.
func setLinkResult(t *testing.T, mr *miniredis.Miniredis, token irma.RequestorToken, result *server.SessionResult) {
	clientToken, err := mr.Get("token:" + string(token))
	require.NoError(t, err)
	stored, err := mr.Get("session:" + clientToken)
	require.NoError(t, err)
	var session map[string]any
	require.NoError(t, json.Unmarshal([]byte(stored), &session))
	session["Status"] = result.Status
	session["Result"] = result
	bts, err := json.Marshal(session)
	require.NoError(t, err)
	require.NoError(t, mr.Set("session:"+clientToken, string(bts)))
}

// failingDB fails to add an email address the first time.
type failingDB struct {
	*memoryDB
	failed bool
}

func (db *failingDB) addEmail(ctx context.Context, id int64, email string) error {
	if !db.failed {
		db.failed = true
		return keyshare.ErrDB
	}
	return db.memoryDB.addEmail(ctx, id, email)
}

func TestNewIrmaDisclosureRequest(t *testing.T) {
	keyshareAttr := irma.NewAttributeTypeIdentifier("test.test.mijnirma.email")
	otherKeyshareAttr := irma.NewAttributeTypeIdentifier("test2.test.mijnirma.email")
	emailAttr := irma.NewAttributeTypeIdentifier("test.test.email.email")

	single := newIrmaDisclosureRequest([]irma.AttributeTypeIdentifier{keyshareAttr, otherKeyshareAttr})
	require.Len(t, single.Disclose, 1)
	assert.Len(t, single.Disclose[0], 2)

	both := newIrmaDisclosureRequest(
		[]irma.AttributeTypeIdentifier{keyshareAttr, otherKeyshareAttr},
		[]irma.AttributeTypeIdentifier{emailAttr},
	)
	require.Len(t, both.Disclose, 2)
	assert.Equal(t, irma.AttributeDisCon{
		irma.AttributeCon{irma.NewAttributeRequest(keyshareAttr.String())},
		irma.AttributeCon{irma.NewAttributeRequest(otherKeyshareAttr.String())},
	}, both.Disclose[0])
	assert.Equal(t, irma.AttributeDisCon{
		irma.AttributeCon{irma.NewAttributeRequest(emailAttr.String())},
	}, both.Disclose[1])
}

func TestLinkEmail(t *testing.T) {
	mr := miniredis.RunT(t)
	db := &failingDB{memoryDB: newLinkTestDB()}
	first, second := newLinkTestServer(t, mr, db), newLinkTestServer(t, mr, db)

	// No login is involved and no session cookie is set.
	w := linkPost(t, first, "/email/link", "")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Empty(t, w.Result().Cookies())
	var pkg server.SessionPackage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pkg))
	require.NotNil(t, pkg.SessionPtr)
	assert.Equal(t, irma.ActionDisclosing, pkg.SessionPtr.Type)
	assert.NotEmpty(t, pkg.SessionPtr.URL)
	require.NotNil(t, pkg.FrontendRequest)
	assert.NotEmpty(t, pkg.FrontendRequest.Authorization)
	require.NotEmpty(t, pkg.Token)

	requireLinkError(t, linkPost(t, second, "/email/link/finish", string(pkg.Token)), server.ErrorUnexpectedRequest)
	assert.Empty(t, linkedEmails(t, db.memoryDB))

	// Another instance than the one that started the session can finish it. The app can try
	// again after a database error, and repeating a success changes nothing.
	setLinkResult(t, mr, pkg.Token, linkResult(linkUsername, linkEmail))
	requireLinkError(t, linkPost(t, second, "/email/link/finish", string(pkg.Token)), server.ErrorInternal)
	for range 2 {
		require.Equal(t, http.StatusNoContent, linkPost(t, second, "/email/link/finish", string(pkg.Token)).Code)
		assert.Equal(t, []userEmail{{Email: linkEmail}}, linkedEmails(t, db.memoryDB))
	}

	mr.SetError("redis unavailable")
	requireLinkError(t, linkPost(t, second, "/email/link/finish", string(pkg.Token)), server.ErrorInternal)
	mr.SetError("")

	requireLinkError(t, linkPost(t, second, "/email/link/finish", "abcdefghijklmnopqrst"), server.ErrorSessionUnknown)
	requireLinkError(t, linkPost(t, second, "/email/link/finish", ""), server.ErrorInvalidRequest)
}

func TestLinkEmailRejectsResult(t *testing.T) {
	with := func(change func(*server.SessionResult)) *server.SessionResult {
		result := linkResult(linkUsername, linkEmail)
		change(result)
		return result
	}
	for name, tc := range map[string]struct {
		result   *server.SessionResult
		expected server.Error
	}{
		"unknown username":      {linkResult("unknown", linkEmail), server.ErrorUserNotRegistered},
		"missing email value":   {with(func(r *server.SessionResult) { r.Disclosed[1][0].RawValue = nil }), server.ErrorAttributesMissing},
		"cancelled":             {with(func(r *server.SessionResult) { r.Status = irma.ServerStatusCancelled }), server.ErrorUnexpectedRequest},
		"timed out":             {with(func(r *server.SessionResult) { r.Status = irma.ServerStatusTimeout }), server.ErrorUnexpectedRequest},
		"invalid proofs":        {with(func(r *server.SessionResult) { r.ProofStatus = irma.ProofStatusInvalid }), server.ErrorInvalidProofs},
		"expired attributes":    {with(func(r *server.SessionResult) { r.ProofStatus = irma.ProofStatusExpired }), server.ErrorInvalidProofs},
		"other kind of session": {with(func(r *server.SessionResult) { r.Disclosed = r.Disclosed[:1] }), server.ErrorUnexpectedRequest},
	} {
		t.Run(name, func(t *testing.T) {
			db := newLinkTestDB()
			s := &Server{db: db, conf: &Configuration{Configuration: &server.Configuration{Logger: irma.Logger}}}

			err := s.processLinkEmailResult(t.Context(), tc.result)
			require.NotNil(t, err)
			assert.Equal(t, string(tc.expected.Type), err.ErrorName)
			assert.Empty(t, linkedEmails(t, db))
		})
	}
}
