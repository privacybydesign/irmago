package irmacli

import (
	"crypto/tls"
	"fmt"
	"net/smtp"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/privacybydesign/irmago"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/server"
	"github.com/privacybydesign/irmago/irma/server/keyshare"
	"github.com/privacybydesign/irmago/irma/server/usage"
	"github.com/privacybydesign/irmago/yivi/cli/internal/clihelpers"

	"github.com/go-errors/errors"
	"github.com/mitchellh/mapstructure"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cast"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func configureEmail() keyshare.EmailConfiguration {
	// If username/password are specified for the email server, build an authentication object.
	var emailAuth smtp.Auth
	if viper.GetString("email_username") != "" {
		emailAuth = smtp.PlainAuth(
			"",
			viper.GetString("email_username"),
			viper.GetString("email_password"),
			viper.GetString("email_hostname"),
		)
	}

	return keyshare.EmailConfiguration{
		EmailServer:     viper.GetString("email_server"),
		EmailHostname:   viper.GetString("email_hostname"),
		EmailAuth:       emailAuth,
		EmailFrom:       viper.GetString("email_from"),
		DefaultLanguage: viper.GetString("default_language"),
	}
}

func getSdJwtIssuanceConfigFromCli() *server.SdJwtIssuanceSettings {
	certChainsDir := viper.GetString("sdjwtvc_issuer_certificates_dir")
	privKeysDir := viper.GetString("sdjwtvc_issuer_private_keys_dir")

	if certChainsDir == "" && privKeysDir == "" {
		return nil
	}

	return &server.SdJwtIssuanceSettings{
		SdJwtIssuerCertificatesDir: certChainsDir,
		SdJwtIssuerPrivKeysDir:     privKeysDir,
	}
}

func configureIRMAServer() (*server.Configuration, error) {
	conf := &server.Configuration{
		SchemesPath:            viper.GetString("schemes_path"),
		SchemesAssetsPath:      viper.GetString("schemes_assets_path"),
		SchemesUpdateInterval:  viper.GetInt("schemes_update"),
		DisableSchemesUpdate:   viper.GetInt("schemes_update") == 0,
		IssuerPrivateKeysPath:  viper.GetString("privkeys"),
		RevocationDBType:       viper.GetString("revocation_db_type"),
		RevocationDBConnStr:    viper.GetString("revocation_db_str"),
		RevocationSettings:     irma.RevocationSettings{},
		URL:                    viper.GetString("url"),
		DisableTLS:             viper.GetBool("no_tls"),
		EnableSSE:              viper.GetBool("sse"),
		StoreType:              viper.GetString("store_type"),
		Verbose:                viper.GetInt("verbose"),
		Quiet:                  viper.GetBool("quiet"),
		LogJSON:                viper.GetBool("log_json"),
		Logger:                 Logger,
		Production:             viper.GetBool("production"),
		MaxSessionLifetime:     viper.GetInt("max_session_lifetime"),
		SessionResultLifetime:  viper.GetInt("session_result_lifetime"),
		MaxNextSessionTimeout:  viper.GetInt("max_next_session_timeout"),
		JwtIssuer:              viper.GetString("jwt_issuer"),
		JwtPrivateKey:          viper.GetString("jwt_privkey"),
		JwtPrivateKeyFile:      viper.GetString("jwt_privkey_file"),
		AllowUnsignedCallbacks: viper.GetBool("allow_unsigned_callbacks"),
		AugmentClientReturnURL: viper.GetBool("augment_client_return_url"),
		SdJwtIssuanceSettings:  getSdJwtIssuanceConfigFromCli(),
		UsageReporting: &usage.Settings{
			Disabled:       viper.GetBool("usage_reporting_disabled"),
			PortalURL:      viper.GetString("usage_reporting_portal_url"),
			Interval:       viper.GetDuration("usage_reporting_interval"),
			StateDir:       viper.GetString("usage_reporting_state_dir"),
			AccountKeyFile: viper.GetString("usage_reporting_account_key_file"),
			ServerInstance: viper.GetString("usage_reporting_server_instance"),
			CountIssuance:  viper.GetBool("usage_reporting_count_issuance"),
		},
	}

	// Parse session store configuration
	switch conf.StoreType {
	case "redis":
		conf.RedisSettings = &server.RedisSettings{}
		conf.RedisSettings.Addr = viper.GetString("redis_addr")
		conf.RedisSettings.SentinelAddrs = viper.GetStringSlice("redis_sentinel_addrs")
		conf.RedisSettings.SentinelMasterName = viper.GetString("redis_sentinel_master_name")
		conf.RedisSettings.AcceptInconsistencyRisk = viper.GetBool("redis_accept_inconsistency_risk")
		conf.RedisSettings.RetryBudget = viper.GetDuration("redis_retry_budget")

		if conf.RedisSettings.Addr == "" && len(conf.RedisSettings.SentinelAddrs) == 0 || conf.RedisSettings.Addr != "" && len(conf.RedisSettings.SentinelAddrs) > 0 {
			return nil, errors.New("When Redis is used as session data store, either --redis-addr or --redis-sentinel-addrs must be specified.")
		}

		conf.RedisSettings.Username = viper.GetString("redis_username")
		if conf.RedisSettings.Password = viper.GetString("redis_pw"); conf.RedisSettings.Password == "" && !viper.GetBool("redis_allow_empty_password") {
			return nil, errors.New("When Redis is used as session data store, a non-empty Redis password must be specified with the --redis-pw flag. This restriction can be relaxed by setting the --redis-allow-empty-password flag to true.")
		}
		conf.RedisSettings.SentinelUsername = viper.GetString("redis_sentinel_username")
		conf.RedisSettings.SentinelPassword = viper.GetString("redis_sentinel_pw")
		conf.RedisSettings.ACLUseKeyPrefixes = viper.GetBool("redis_acl_use_key_prefixes")

		conf.RedisSettings.DB = viper.GetInt("redis_db")

		conf.RedisSettings.TLSCertificate = viper.GetString("redis_tls_cert")
		conf.RedisSettings.TLSCertificateFile = viper.GetString("redis_tls_cert_file")
		conf.RedisSettings.TLSClientKeyFile = viper.GetString("redis_tls_client_key_file")
		conf.RedisSettings.TLSClientCertificateFile = viper.GetString("redis_tls_client_cert_file")

		conf.RedisSettings.DisableTLS = viper.GetBool("redis_no_tls")
	}
	return conf, nil
}

func configureTLS() *tls.Config {
	conf, err := server.TLSConf(
		viper.GetString("tls_cert"),
		viper.GetString("tls_cert_file"),
		viper.GetString("tls_privkey"),
		viper.GetString("tls_privkey_file"))
	if err != nil {
		clihelpers.Die("", err, Logger)
	}
	return conf
}

func readConfig(cmd *cobra.Command, name, logname string, configpaths []string, productionDefaults map[string]any) {
	dashReplacer := strings.NewReplacer("-", "_")
	viper.SetEnvKeyReplacer(dashReplacer)
	viper.SetEnvPrefix(strings.ToUpper(name))
	viper.AutomaticEnv()

	// Bind cmd flags to viper, such that configuration files use underscores instead of dashes
	f := cmd.Flags()
	normalizeFunc := f.GetNormalizeFunc()
	f.SetNormalizeFunc(func(fs *pflag.FlagSet, name string) pflag.NormalizedName {
		return pflag.NormalizedName(dashReplacer.Replace(string(normalizeFunc(fs, name))))
	})
	if err := viper.BindPFlags(f); err != nil {
		clihelpers.Die("", err, Logger)
	}

	// Locate and read configuration file
	confpath := viper.GetString("config")
	if confpath != "" {
		info, err := os.Stat(confpath)
		if err != nil {
			if os.IsNotExist(err) {
				clihelpers.Die("specified configuration file does not exist", nil, Logger)
			} else {
				clihelpers.Die("failed to stat configuration file", err, Logger)
			}
		}
		if info.IsDir() {
			clihelpers.Die("specified configuration file is a directory", nil, Logger)
		}
		dir, file := filepath.Dir(confpath), filepath.Base(confpath)
		viper.SetConfigName(strings.TrimSuffix(file, filepath.Ext(file)))
		viper.AddConfigPath(dir)
	} else {
		viper.SetConfigName(name)
		for _, path := range configpaths {
			viper.AddConfigPath(path)
		}
	}

	err := viper.ReadInConfig() // Hold error checking until we know how much of it to log

	// Create our logger instance
	logger := server.NewLogger(viper.GetInt("verbose"), viper.GetBool("quiet"), viper.GetBool("log_json"))

	// First log output: hello, (development or production mode,) log level
	fields := logrus.Fields{
		"version":   irmago.Version,
		"verbosity": server.Verbosity(viper.GetInt("verbose")),
	}
	// Only commands that actually have a development/production distinction
	// (i.e. that define a --production flag) log the mode. Commands without
	// such a distinction, like the keyshare tasks command, would otherwise
	// always log a confusing and meaningless "mode=development".
	if commandHasProductionMode(cmd) {
		mode := "development"
		if viper.GetBool("production") {
			mode = "production"
			for key, val := range productionDefaults {
				viper.SetDefault(key, val)
			}
		}
		fields["mode"] = mode
	}
	logger.WithFields(fields).Info(logname + " running")

	if logger.Level >= logrus.TraceLevel {
		logger.Warn("Logger has been configured to show TRACE messages. These messages may contain untrusted user input and personal data of users. Use this option with care!")
	}

	// Now we finally examine and log any error from viper.ReadInConfig()
	if err != nil {
		if _, notfound := err.(viper.ConfigFileNotFoundError); notfound {
			logger.Info("No configuration file found")
		} else {
			clihelpers.Die("", fmt.Errorf("failed to unmarshal configuration file at %s: %w", viper.ConfigFileUsed(), err), logger)
		}
	} else {
		logger.Info("Config file: ", viper.ConfigFileUsed())
	}
}

// commandHasProductionMode reports whether the given command distinguishes
// between development and production mode, which is the case exactly when it
// defines a --production flag. Commands without that flag (such as the
// keyshare tasks command) have no such distinction.
func commandHasProductionMode(cmd *cobra.Command) bool {
	return cmd.Flags().Lookup("production") != nil
}

func wasProvidedInAnyWay(key string) bool {
	if val, flagOrEnv := viper.Get(key).(string); !flagOrEnv || val != "" {
		if _, err := cast.ToStringMapE(viper.Get(key)); err != nil {
			return false
		}
	}
	return true
}

func handleMapOrString(key string, dest any) error {
	var m map[string]any
	var err error
	if val, flagOrEnv := viper.Get(key).(string); !flagOrEnv || val != "" {
		if m, err = cast.ToStringMapE(viper.Get(key)); err != nil {
			return fmt.Errorf("failed to unmarshal %s from flag or env var: %w", key, err)
		}
	}
	if len(m) == 0 {
		return nil
	}
	if err := mapstructure.Decode(m, dest); err != nil {
		return fmt.Errorf("failed to unmarshal %s from config file: %w", key, err)
	}
	return nil
}

func handlePermission(typ string) []string {
	if !viper.IsSet(typ) {
		if typ == "revoke_perms" || (viper.GetBool("production") && typ == "issue_perms") {
			return []string{}
		} else {
			return []string{"*"}
		}
	}
	perms := viper.GetStringSlice(typ)
	if perms == nil {
		return []string{}
	}
	return perms
}

// productionMode examines the arguments passed to the executable to see if --production is enabled.
// (This should really be done using viper, but when the help message is printed, viper is not yet
// initialized.)
func productionMode() bool {
	r := regexp.MustCompile("^--production(=(.*))?$")
	for _, arg := range os.Args {
		matches := r.FindStringSubmatch(arg)
		if len(matches) != 3 {
			continue
		}
		if matches[1] == "" {
			return true
		}
		return checkConfVal(matches[2])
	}

	return checkConfVal(os.Getenv("IRMASERVER_PRODUCTION"))
}

func checkConfVal(val string) bool {
	lc := strings.ToLower(val)
	return lc == "1" || lc == "true" || lc == "yes" || lc == "t"
}
