package irmacli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-errors/errors"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/cardtemplate"
	"github.com/privacybydesign/irmago/yivi/cli/internal/clihelpers"
	"github.com/spf13/cobra"
)

// verifyCmd represents the verify command
var verifyCmd = &cobra.Command{
	Use:   "verify [<path>]",
	Short: "Verify irma_configuration folder correctness and authenticity",
	Long:  `The verify command parses the specified irma_configuration directory, or the current directory if not specified, and checks the signatures of the contained scheme managers. It also checks the format of the card templates (card.svg) of the credential types.`,
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		var err error
		var path string
		if len(args) > 0 {
			path = args[0]
		} else {
			path, err = os.Getwd()
			if err != nil {
				return err
			}
		}
		if err = runVerify(path, true); err == nil {
			fmt.Println()
			fmt.Println("Verification was successful.")
		} else {
			clihelpers.Die("Verification failed", err, Logger)
		}
		return nil
	},
}

func runVerify(path string, verbose bool) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}

	ok, err := common.IsIrmaconfDir(path)
	if err != nil {
		return err
	}
	if ok {
		return verifyIrmaConfiguration(path, verbose)
	}
	ok, err = common.IsScheme(path, true)
	if err != nil {
		return err
	}
	if ok {
		return VerifyScheme(path, verbose)
	}

	return errors.New("path must contain a scheme, or multiple schemes in subdirectories")
}

func log(verbose bool, msg string) {
	if verbose {
		fmt.Println(msg)
	}
}

func VerifyScheme(path string, verbose bool) error {
	log(verbose, "Verifying scheme")
	conf, err := irma.NewConfiguration(filepath.Dir(filepath.Dir(path)), irma.ConfigurationOptions{ReadOnly: true})
	if err != nil {
		return err
	}

	if _, err = conf.ParseSchemeFolder(path); err != nil {
		return err
	}
	if err := conf.ValidateKeys(); err != nil {
		return err
	}
	if err := checkCardTemplates(path, true); err != nil {
		return err
	}

	for _, warning := range conf.Warnings {
		fmt.Println("Warning: " + warning)
	}
	return nil
}

func verifyIrmaConfiguration(path string, verbose bool) error {
	log(verbose, "Verifying as configuration directory")
	conf, err := irma.NewConfiguration(path, irma.ConfigurationOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	if err := conf.ParseFolder(); err != nil {
		return err
	}
	if err := conf.ValidateKeys(); err != nil {
		return err
	}
	snapshot := conf.Snapshot()
	if len(snapshot.SchemeManagers) == 0 {
		return errors.New("Specified folder doesn't contain any schemes")
	}
	for id := range snapshot.SchemeManagers {
		if err := checkCardTemplates(filepath.Join(path, id.Name()), true); err != nil {
			return err
		}
	}

	for _, warning := range conf.Warnings {
		fmt.Println("Warning: " + warning)
	}

	return nil
}

// checkCardTemplates checks the format of every card template (card.svg) in
// the scheme folder at path. It is done here and when signing, and not when a
// scheme is parsed: see the cardtemplate package. With requireSigned a card
// template that is missing from the scheme's index is an error too.
func checkCardTemplates(path string, requireSigned bool) error {
	problems, err := cardtemplate.CheckScheme(path, requireSigned)
	if err != nil {
		return err
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.Errorf("invalid card templates:\n  %s", strings.Join(problems, "\n  "))
}

func init() {
	schemeCmd.AddCommand(verifyCmd)
}
