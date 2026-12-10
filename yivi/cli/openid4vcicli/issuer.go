// Package openid4vcicli has the command that runs the OpenID4VCI issuer.
package openid4vcicli

import (
	"errors"
	"net/http"
	"time"

	"github.com/privacybydesign/irmago/eudi"
	"github.com/privacybydesign/irmago/eudi/openid4vci/issuer"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var Logger *logrus.Logger

// How long codes, access tokens and nonces stay valid.
const storageTTL = 10 * time.Minute

var IssuerCmd = &cobra.Command{
	Use:   "openid4vci-issuer",
	Short: "Run an OpenID4VCI issuer that issues mdocs on a requestor's order",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		path, _ := cmd.Flags().GetString("config")
		if path == "" {
			return errors.New("--config is required")
		}
		cfg, err := issuer.LoadConfig(path)
		if err != nil {
			return err
		}
		if cfg.ListenAddr == "" {
			return errors.New("listen_addr is empty")
		}
		eudi.Logger = Logger
		s, err := issuer.New(cfg, issuer.NewMemoryStorage(storageTTL))
		if err != nil {
			return err
		}
		server := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           s.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
		Logger.Infof("OpenID4VCI issuer listening on %s", cfg.ListenAddr)
		return server.ListenAndServe()
	},
}

func init() {
	IssuerCmd.Flags().String("config", "", "path to the issuer's JSON config")
}
