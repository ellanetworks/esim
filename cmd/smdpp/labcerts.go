package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
)

const defaultLabCertDays = 365

func labCerts(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lab-certs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fqdn := fs.String("fqdn", "", "SM-DP+ fully qualified domain name")
	ciCert := fs.String("ci-cert", "", "path to the CI certificate (PEM or DER)")
	ciKey := fs.String("ci-key", "", "path to the CI private key (PEM)")
	out := fs.String("out", ".", "output directory")
	days := fs.Int("days", defaultLabCertDays, "validity in days")
	org := fs.String("organization", "Ella Networks", "organization name in the certificate subjects")
	oid := fs.String("oid", labpki.DefaultSMDPOID.String(), "SM-DP+ object identifier")

	var crlURLs []string

	fs.Func("crl-url", "URL of the CI certificate revocation list, set as cRLDistributionPoints and in ci.crl; repeatable. "+
		"Default: the HTTP cRLDistributionPoints of the CI certificate", func(v string) error {
		crlURLs = append(crlURLs, v)

		return nil
	})
	force := fs.Bool("force", false, "overwrite existing files")
	dppbPublic := fs.String("dppb-public-key", "", "path to the public key (PEM or DER) of an SK.DPpb.ECDSA held elsewhere, "+
		"such as on an HSM: no dppb.key is written")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if *fqdn == "" || *ciCert == "" || *ciKey == "" {
		return errors.New("lab-certs needs -fqdn, -ci-cert and -ci-key")
	}

	if !config.ValidFQDN(*fqdn) {
		return fmt.Errorf("-fqdn %q must be a fully qualified domain name", *fqdn)
	}

	if *days < 1 {
		return errors.New("-days must be at least 1")
	}

	smdpOID, err := parseOID(*oid)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(filepath.Clean(*ciCert))
	if err != nil {
		return err
	}

	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}

	ci, err := pki.ParseCertificate(data)
	if err != nil {
		return fmt.Errorf("CI certificate: %w", err)
	}

	key, err := signer.LoadFile(*ciKey)
	if err != nil {
		return err
	}

	var dppb *ecdsa.PublicKey

	if *dppbPublic != "" {
		if dppb, err = readPublicKey(*dppbPublic); err != nil {
			return fmt.Errorf("-dppb-public-key: %w", err)
		}
	}

	now := time.Now()

	set, err := labpki.Mint(labpki.Request{
		FQDN: *fqdn, Organization: *org, SMDPOID: smdpOID, CRLURLs: crlURLs, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(0, 0, *days), CI: ci, CIKey: key, DPPbPublic: dppb,
	})
	if err != nil {
		return err
	}

	if err := set.Write(*out, *force); err != nil {
		if errors.Is(err, labpki.ErrExists) {
			return fmt.Errorf("%w: use -force to overwrite", err)
		}

		return err
	}

	for _, name := range []string{"dpauth", "dppb", "dptls"} {
		if name == "dppb" && dppb != nil {
			_, _ = fmt.Fprintf(stdout, "wrote %s\n", filepath.Join(*out, name+".pem"))

			continue
		}

		_, _ = fmt.Fprintf(stdout, "wrote %s and %s\n", filepath.Join(*out, name+".pem"), filepath.Join(*out, name+".key"))
	}

	_, _ = fmt.Fprintf(stdout, "wrote %s\n", filepath.Join(*out, "ci.crl"))

	return nil
}

func readPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}

	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}

	pub, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		return nil, err
	}

	return signer.P256PublicKey(pub)
}

func parseOID(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier

	for _, part := range strings.Split(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid object identifier %q", s)
		}

		oid = append(oid, n)
	}

	if len(oid) < 2 {
		return nil, fmt.Errorf("invalid object identifier %q", s)
	}

	return oid, nil
}
