package testkeyshare

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/server"
	"github.com/privacybydesign/irmago/irma/server/keyshare/keyshareserver"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type KeyshareServer struct {
	http.Server
	DB *keyshareserver.MemoryDB
	t  *testing.T
}

func KeyshareServerHandler(t *testing.T, l *logrus.Logger, schemeID irma.SchemeManagerIdentifier, jwtKeyID uint32) (handler http.Handler, host string) {
	db, handler, host := KeyshareServerHandlerWithDB(t, l, schemeID, jwtKeyID)
	_ = db
	return handler, host
}

// ConfigOption adjusts the keyshare server configuration before the server is created.
type ConfigOption func(*keyshareserver.Configuration)

func KeyshareServerHandlerWithDB(t *testing.T, l *logrus.Logger, schemeID irma.SchemeManagerIdentifier, jwtKeyID uint32, opts ...ConfigOption) (db *keyshareserver.MemoryDB, handler http.Handler, host string) {
	db = keyshareserver.NewMemoryDB()
	err := db.AddUser(context.Background(), &keyshareserver.User{
		Username: "",
		Secrets:  keyshareserver.UserSecrets{},
	})
	require.NoError(t, err)
	secrets, err := base64.StdEncoding.DecodeString("YWJjZBdd6z/4lW/JBgEjVxcAnhK16iimfeyi1AAtWPzkfbWYyXHAad8A+Xzc6mE8bMj6dMQ5CgT0xcppEWYN9RFtO5+Wv4Carfq3TEIX9IWEDuU+lQG0noeHzKZ6k1J22iNAiL7fEXNWNy2H7igzJbj6svbH2LTRKxEW2Cj9Qkqzip5UapHmGZf6G6E7VkMvmJsbrW5uoZAVq2vP+ocuKmzBPaBlqko9F0YKglwXyhfaQQQ0Y3x4secMwC12")
	require.NoError(t, err)
	err = db.AddUser(context.Background(), &keyshareserver.User{
		Username: "legacyuser",
		Secrets:  secrets,
	})
	require.NoError(t, err)

	secrets, err = base64.StdEncoding.DecodeString("YWJjZHpSayGYcjcKbUNfJJjNOXxgxV+GWTVYinpeKqTSfUjUuT4+Hs2uZY68+KvnXkPkoV1eo4HvpVzxy683DHi8Ih+P4Nuqz4FhhLddFnZlzPn1sHuvSjs8S2qGP/jO5+3075I/TWiT2CxO8B83ezMX7tmlwvTbWdYbmV1saEyCVFssuzTARcfvee0f6YvFe9eX1iHfAwXvPsdrt0eTqbTcUzDzv5pQb/t18MtJsK6cB2vh3XJO0psbBWsshGNJYIkMaiGmhi457zejvIt1xcC+dsZZUJVpvoGrZvHd25gH9PLQ/VSU0atrhXS93nsdW8+Y4M4tDFZ8R9pZsseZKt4Zuj1FbxD/qZcdm2w8KaCQgVjzzJJu6//Z5/qF0Neycmm6uiAs4zQWVkibtR9BLEmwHsLd2u4n1EhPAzp14kyzI72/")
	require.NoError(t, err)
	err = db.AddUser(context.Background(), &keyshareserver.User{
		Username: "testusername",
		Secrets:  secrets,
	})
	require.NoError(t, err)

	testdataPath := test.FindTestdataFolder(t)
	schemesPath := filepath.Join(testdataPath, "irma_configuration")
	conf, err := irma.NewConfiguration(schemesPath, irma.ConfigurationOptions{})
	require.NoError(t, err)
	err = conf.ParseFolder()
	require.NoError(t, err)
	parsedURL, err := url.Parse(conf.Snapshot().SchemeManagers[schemeID].KeyshareServer)
	require.NoError(t, err)

	keyshareAttr := irma.NewAttributeTypeIdentifier(fmt.Sprintf("%s.test.mijnirma.email", schemeID))
	ksConf := &keyshareserver.Configuration{
		Configuration: &server.Configuration{
			IrmaConfiguration:     conf,
			IssuerPrivateKeysPath: filepath.Join(testdataPath, "privatekeys"),
			Logger:                l,
			URL:                   parsedURL.String(),
		},
		DB:                    db,
		JwtKeyID:              jwtKeyID,
		JwtPinExpiry:          2 * 60,
		JwtPrivateKeyFile:     filepath.Join(testdataPath, "jwtkeys", fmt.Sprintf("%s-kss-sk-%d.pem", schemeID, jwtKeyID)),
		StoragePrimaryKeyFile: filepath.Join(testdataPath, "keyshareStorageTestkey"),
		KeyshareAttribute:     keyshareAttr,
	}
	for _, opt := range opts {
		opt(ksConf)
	}
	s, err := keyshareserver.New(ksConf)
	require.NoError(t, err)
	return db, s.Handler(), parsedURL.Host
}

func StartKeyshareServer(t *testing.T, l *logrus.Logger, schemeID irma.SchemeManagerIdentifier, jwtKeyID uint32) *KeyshareServer {
	handler, host := KeyshareServerHandler(t, l, schemeID, jwtKeyID)
	return startKeyshareServerOnHost(t, handler, host, nil)
}

func StartKeyshareServerWithDB(t *testing.T, l *logrus.Logger, schemeID irma.SchemeManagerIdentifier, jwtKeyID uint32, opts ...ConfigOption) *KeyshareServer {
	db, handler, host := KeyshareServerHandlerWithDB(t, l, schemeID, jwtKeyID, opts...)
	return startKeyshareServerOnHost(t, handler, host, db)
}

func startKeyshareServerOnHost(t *testing.T, handler http.Handler, host string, db *keyshareserver.MemoryDB) *KeyshareServer {
	keyshareServ := &KeyshareServer{
		Addr:    host,
		Handler: handler,
		DB:      db,
		t:       t,
	}

	go func() {
		err := keyshareServ.ListenAndServe()
		if err == http.ErrServerClosed {
			err = nil
		}
		assert.NoError(t, err)
	}()
	return keyshareServ
}

func (ks *KeyshareServer) Stop() {
	err := ks.Shutdown(context.Background())
	assert.NoError(ks.t, err)
}
