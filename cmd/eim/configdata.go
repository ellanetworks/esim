package main

import (
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	formatDER = "der"
	formatHex = "hex"
)

// SGP.32 v1.3 section 2.11.1.1.1
// SGP.32 v1.3 section 5.9.4
func exportConfigData(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("config-data export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "eim.yaml", "path to the configuration file")
	format := fs.String("format", formatHex, "output format: der or hex")
	out := fs.String("out", "", "output file; default: standard output")
	counter := fs.Int64("counter-value", 0, "initial counterValue of the eIM on the eUICC")
	token := fs.Bool("association-token", false, "ask the eUICC to generate an association token")
	tlsTrust := fs.String("trusted-tls-certificate", "", "PEM or DER certificate the IPA trusts for the ESipa TLS server; "+
		"default: none, the IPA uses its own trust anchors")
	ciPKID := fs.String("euicc-ci-pkid", "", "hex SubjectKeyIdentifier of the CI the eUICC uses for this eIM")
	request := fs.Bool("add-initial-eim-request", false, "wrap the configuration in an AddInitialEimRequest")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if *format != formatDER && *format != formatHex {
		return fmt.Errorf("-format %q: use %q or %q", *format, formatDER, formatHex)
	}

	cfg, err := config.LoadEIM(*configPath)
	if err != nil {
		return err
	}

	key, err := loadSigner(cfg.Signing)
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()

	data := eim.ConfigData{EIM: cfg.EIM, PublicKey: key.Public(), CounterValue: *counter, AssociationToken: *token}

	if *tlsTrust != "" {
		if data.TLSCertificate, err = readCertificate(*tlsTrust); err != nil {
			return err
		}
	}

	if *ciPKID != "" {
		if data.EUICCCIPKID, err = hex.DecodeString(*ciPKID); err != nil {
			return fmt.Errorf("-euicc-ci-pkid: %w", err)
		}
	}

	der, err := encodeConfigData(data, *request)
	if err != nil {
		return err
	}

	if *format == formatHex {
		der = []byte(fmt.Sprintf("%X\n", der))
	}

	if *out == "" {
		_, err = stdout.Write(der)
		return err
	}

	return os.WriteFile(*out, der, 0o644) // #nosec G306
}

func encodeConfigData(data eim.ConfigData, request bool) ([]byte, error) {
	c, err := eim.ConfigurationData(data)
	if err != nil {
		return nil, err
	}

	if request {
		return (&rspasn1.AddInitialEimRequest{EimConfigurations: []rspasn1.EimConfigurationData{*c}}).Encode()
	}

	return c.Encode()
}

func readCertificate(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, err
	}

	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, errors.New(path + ": not a PEM certificate")
		}

		return block.Bytes, nil
	}

	return b, nil
}
