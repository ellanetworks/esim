package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

func generateKey(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "path of the PEM private key to write")
	force := fs.Bool("force", false, "overwrite an existing file")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if *out == "" {
		return errors.New("keys generate needs -out")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}

	f, err := os.OpenFile(*out, flags, 0o600)
	if err != nil {
		return fmt.Errorf("write the eIM signing key: %w", err)
	}

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}

	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	_, err = fmt.Fprintf(stdout, "eIM signing key written to %s\n", *out)

	return err
}
