package openid4vcicli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestIssuerCmdRequiresConfig(t *testing.T) {
	Logger = logrus.New()
	IssuerCmd.SetArgs([]string{})
	require.Error(t, IssuerCmd.Execute())
}

func TestIssuerCmdRefusesInvalidConfig(t *testing.T) {
	Logger = logrus.New()
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"issuer_url": "https://issuer.example", "listen_addr": ":0"}`), 0o600))
	IssuerCmd.SetArgs([]string{"--config", path})
	require.Error(t, IssuerCmd.Execute())
}
