package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ellanetworks/esim/internal/encryption"
)

const (
	defaultEIMAPIPort = 5050
	DefaultESipaPort  = 5051
	maxEimIDLength    = 128
)

// SGP.32 v1.3 section 2.11.1.1.1
const (
	EimIDTypeOID         = "oid"
	EimIDTypeFQDN        = "fqdn"
	EimIDTypeProprietary = "proprietary"
)

type EIMConfig struct {
	Platform `yaml:",inline"`
	EIM      EIM        `yaml:"eim"`
	ESipa    ESipa      `yaml:"esipa"`
	Signing  SigningKey `yaml:"signing"`
	Trust    Trust      `yaml:"trust"`
}

type EIM struct {
	ID     string `yaml:"id"`
	IDType string `yaml:"id_type"`
	FQDN   string `yaml:"fqdn"`
}

type ESipa struct {
	Address      netip.Addr `yaml:"address"`
	Port         int        `yaml:"port"`
	TLS          *TLS       `yaml:"tls"`
	DisableTLS13 bool       `yaml:"disable_tls13"`
}

type Trust struct {
	CICertificates []string `yaml:"ci_certificates"`
	CRLFiles       []string `yaml:"crl_files"`
}

func (e ESipa) ListenAddress() string {
	return netip.AddrPortFrom(e.Address, uint16(e.Port)).String()
}

func (e EIM) Address() string {
	if e.IDType == EimIDTypeFQDN {
		return e.ID
	}

	return e.FQDN
}

func LoadEIM(path string) (EIMConfig, error) {
	var cfg EIMConfig
	if err := decode(path, &cfg); err != nil {
		return EIMConfig{}, err
	}

	cfg.Platform.applyDefaults(defaultEIMAPIPort)
	cfg.applyDefaults()

	if err := cfg.validate(); err != nil {
		return EIMConfig{}, err
	}

	return cfg, nil
}

func (c *EIMConfig) applyDefaults() {
	if c.EIM.IDType == "" {
		c.EIM.IDType = EimIDTypeFQDN
	}

	if !c.ESipa.Address.IsValid() {
		c.ESipa.Address = netip.IPv4Unspecified()
	}

	if c.ESipa.Port == 0 {
		c.ESipa.Port = DefaultESipaPort
	}

	if c.Signing.Type == "" {
		c.Signing.Type = KeyTypeFile
	}
}

func (c EIMConfig) validate() error {
	if err := c.Platform.validate(); err != nil {
		return err
	}

	if err := c.EIM.validate(); err != nil {
		return err
	}

	e := c.ESipa

	switch {
	case e.Port < 1 || e.Port > 65535:
		return errors.New("esipa.port must be between 1 and 65535")
	case e.TLS == nil:
		return errors.New("esipa.tls is required")
	case e.Port == c.API.Port && (e.Address == c.API.Address || e.Address.IsUnspecified() || c.API.Address.IsUnspecified()):
		return errors.New("esipa and api must not listen on the same port")
	}

	if err := e.TLS.validate("esipa"); err != nil {
		return err
	}

	if err := c.Signing.validateEIM("signing"); err != nil {
		return err
	}

	return c.Trust.validate()
}

// SGP.32 v1.3 section 2.11.1.1.2
func (e EIM) validate() error {
	if e.ID == "" || len(e.ID) > maxEimIDLength || !utf8.ValidString(e.ID) {
		return fmt.Errorf("eim.id must have 1 to %d bytes of UTF-8", maxEimIDLength)
	}

	switch e.IDType {
	case EimIDTypeFQDN:
		if !ValidFQDN(e.ID) {
			return fmt.Errorf("eim.id %q must be a fully qualified domain name when eim.id_type is %q", e.ID, EimIDTypeFQDN)
		}

		if e.FQDN != "" {
			return fmt.Errorf("eim.fqdn must not be set when eim.id_type is %q: eim.id is the FQDN", EimIDTypeFQDN)
		}

		return nil
	case EimIDTypeOID:
		if !validOID(e.ID) {
			return fmt.Errorf("eim.id %q must be an object identifier in dotted decimal when eim.id_type is %q", e.ID, EimIDTypeOID)
		}
	case EimIDTypeProprietary:
	default:
		return fmt.Errorf("eim.id_type %q is not supported: use %q, %q or %q", e.IDType, EimIDTypeFQDN, EimIDTypeOID, EimIDTypeProprietary)
	}

	switch err := checkAddress(e.FQDN); {
	case e.FQDN == "":
		return fmt.Errorf("eim.fqdn is required when eim.id_type is %q", e.IDType)
	case errors.Is(err, errAddressPort):
		return fmt.Errorf("eim.fqdn %q has an invalid port", e.FQDN)
	case err != nil:
		return fmt.Errorf("eim.fqdn %q must be a fully qualified domain name with an optional port", e.FQDN)
	}

	return nil
}

func validOID(s string) bool {
	arcs := strings.Split(s, ".")
	if len(arcs) < 2 {
		return false
	}

	for _, a := range arcs {
		if a == "" || (len(a) > 1 && a[0] == '0') {
			return false
		}

		if _, err := strconv.ParseUint(a, 10, 63); err != nil {
			return false
		}
	}

	return arcs[0] == "0" || arcs[0] == "1" || arcs[0] == "2"
}

func (k SigningKey) validateEIM(name string) error {
	switch k.Type {
	case KeyTypePKCS11:
		if k.File.Path != "" {
			return fmt.Errorf("%s.file is set but %s.type is %q", name, name, k.Type)
		}

		if k.PKCS11 == nil {
			return fmt.Errorf("%s.pkcs11 is required", name)
		}

		if err := k.PKCS11.validate(name); err != nil {
			return err
		}
	case KeyTypeFile:
		if k.PKCS11 != nil {
			return fmt.Errorf("%s.pkcs11 is set but %s.type is %q", name, name, k.Type)
		}

		if k.File.Path == "" {
			return fmt.Errorf("%s.file.path is required", name)
		}

		if _, err := os.Stat(k.File.Path); err != nil {
			return fmt.Errorf("%s.file.path: %w", name, err)
		}

		if err := encryption.CheckPrivate(k.File.Path); err != nil {
			return fmt.Errorf("%s.file.path: %w", name, err)
		}
	default:
		return fmt.Errorf("%s.type %q is not supported: use %q or %q", name, k.Type, KeyTypeFile, KeyTypePKCS11)
	}

	if k.Certificate != "" {
		if _, err := os.Stat(k.Certificate); err != nil {
			return fmt.Errorf("%s.certificate: %w", name, err)
		}
	}

	return nil
}

func (t Trust) validate() error {
	if len(t.CICertificates) == 0 {
		return errors.New("trust.ci_certificates needs at least one certificate")
	}

	for i, path := range t.CICertificates {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("trust.ci_certificates[%d]: %w", i, err)
		}
	}

	for i, path := range t.CRLFiles {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("trust.crl_files[%d]: %w", i, err)
		}
	}

	return nil
}
