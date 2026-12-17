package config

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/ellanetworks/esim/internal/encryption"
	"gopkg.in/yaml.v3"
)

const (
	defaultAPIPort      = 5040
	defaultES9PlusPort  = 443
	defaultES2PlusPort  = 5041
	maxFQDNLength       = 253
	defaultHTTPSPortStr = "443"
)

var fqdnRE = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidFQDN(host string) bool {
	return host != "" && len(host) <= maxFQDNLength && fqdnRE.MatchString(host)
}

type Platform struct {
	Logging    Logging    `yaml:"logging"`
	DB         DB         `yaml:"db"`
	API        API        `yaml:"api"`
	Encryption Encryption `yaml:"encryption"`
	Telemetry  Telemetry  `yaml:"telemetry"`
}

type Config struct {
	Platform `yaml:",inline"`
	SMDP     *SMDP    `yaml:"smdp"`
	Signing  *Signing `yaml:"signing"`
	ES9Plus  *ES9Plus `yaml:"es9plus"`
	ES2Plus  *ES2Plus `yaml:"es2plus"`
}

type Telemetry struct {
	Enabled      bool   `yaml:"enabled"`
	OTLPEndpoint string `yaml:"otlp_endpoint"`
}

type KeyFile struct {
	Path string `yaml:"path"`
}

type SMDP struct {
	Address        string   `yaml:"address"`
	CICertificates []string `yaml:"ci_certificates"`
	CRLFiles       []string `yaml:"crl_files"`
}

type Signing struct {
	DPAuth SigningKey `yaml:"dpauth"`
	DPPb   SigningKey `yaml:"dppb"`
}

type SigningKey struct {
	Type        string       `yaml:"type"`
	File        KeyFile      `yaml:"file"`
	PKCS11      *PKCS11Token `yaml:"pkcs11"`
	Certificate string       `yaml:"certificate"`
}

type ES9Plus struct {
	Address netip.Addr `yaml:"address"`
	Port    int        `yaml:"port"`
	TLS     *TLS       `yaml:"tls"`
}

func (e ES9Plus) ListenAddress() string {
	return netip.AddrPortFrom(e.Address, uint16(e.Port)).String()
}

type ES2Plus struct {
	Address netip.Addr `yaml:"address"`
	Port    int        `yaml:"port"`
	TLS     *TLS       `yaml:"tls"`
}

func (e ES2Plus) ListenAddress() string {
	return netip.AddrPortFrom(e.Address, uint16(e.Port)).String()
}

func (s SMDP) Host() string {
	host, _, err := net.SplitHostPort(s.Address)
	if err != nil {
		return s.Address
	}

	return host
}

type Logging struct {
	Level slog.Level `yaml:"level"`
}

type DB struct {
	Path string `yaml:"path"`
}

type API struct {
	Address netip.Addr `yaml:"address"`
	Port    int        `yaml:"port"`
	TLS     *TLS       `yaml:"tls"`
}

type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

func (t *TLS) Load() (*tls.Config, error) {
	if t == nil {
		return nil, nil //nolint:nilnil
	}

	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		return nil, fmt.Errorf("load the API certificate: %w", err)
	}

	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

func (t *TLS) validate(prefix string) error {
	if t == nil {
		return nil
	}

	if t.Cert == "" || t.Key == "" {
		return fmt.Errorf("%s.tls.cert and %s.tls.key must both be set", prefix, prefix)
	}

	for _, f := range []struct{ name, path string }{{prefix + ".tls.cert", t.Cert}, {prefix + ".tls.key", t.Key}} {
		if _, err := os.Stat(f.path); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}

	if err := encryption.CheckPrivate(t.Key); err != nil {
		return fmt.Errorf("%s.tls.key: %w", prefix, err)
	}

	return nil
}

func (a API) ListenAddress() string {
	return netip.AddrPortFrom(a.Address, uint16(a.Port)).String()
}

func decode(path string, v any) error {
	raw, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	return nil
}

func (p *Platform) applyDefaults(apiPort int) {
	if !p.API.Address.IsValid() {
		p.API.Address = netip.IPv4Unspecified()
	}

	if p.API.Port == 0 {
		p.API.Port = apiPort
	}

	p.Encryption.applyDefaults(p.DB.Path)
}

func (p Platform) validate() error {
	switch {
	case p.DB.Path == "":
		return errors.New("db.path is required")
	case p.API.Port < 1 || p.API.Port > 65535:
		return errors.New("api.port must be between 1 and 65535")
	case p.Telemetry.Enabled && p.Telemetry.OTLPEndpoint == "":
		return errors.New("telemetry.otlp_endpoint is required when telemetry.enabled is true")
	}

	if err := p.API.TLS.validate("api"); err != nil {
		return err
	}

	return p.Encryption.validate()
}

func Load(path string) (Config, error) {
	var cfg Config
	if err := decode(path, &cfg); err != nil {
		return Config{}, err
	}

	cfg.Platform.applyDefaults(defaultAPIPort)
	cfg.applyDefaults()

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c *Config) applyDefaults() {
	if s := c.Signing; s != nil {
		for _, k := range []*SigningKey{&s.DPAuth, &s.DPPb} {
			if k.Type == "" {
				k.Type = KeyTypeFile
			}
		}
	}

	if e := c.ES9Plus; e != nil {
		if !e.Address.IsValid() {
			e.Address = netip.IPv4Unspecified()
		}

		if e.Port == 0 {
			e.Port = defaultES9PlusPort
		}
	}

	if e := c.ES2Plus; e != nil {
		if !e.Address.IsValid() {
			e.Address = netip.IPv4Unspecified()
		}

		if e.Port == 0 {
			e.Port = defaultES2PlusPort
		}
	}
}

func (c Config) validate() error {
	if err := c.Platform.validate(); err != nil {
		return err
	}

	if c.SMDP != nil {
		if err := c.SMDP.validate(); err != nil {
			return err
		}
	}

	if c.ES9Plus == nil {
		switch {
		case c.Signing != nil:
			return errors.New("signing is set but es9plus is not")
		case c.ES2Plus != nil:
			return errors.New("es2plus is set but es9plus is not")
		}

		return nil
	}

	if err := c.validateES9Plus(); err != nil {
		return err
	}

	return c.validateES2Plus()
}

func (c Config) validateES2Plus() error {
	e := c.ES2Plus

	switch {
	case e == nil:
		return nil
	case e.Port < 1 || e.Port > 65535:
		return errors.New("es2plus.port must be between 1 and 65535")
	case e.TLS == nil:
		return errors.New("es2plus.tls is required")
	case e.Port == c.ES9Plus.Port && (e.Address == c.ES9Plus.Address || e.Address.IsUnspecified() || c.ES9Plus.Address.IsUnspecified()):
		return errors.New("es2plus and es9plus must not listen on the same port")
	}

	return e.TLS.validate("es2plus")
}

func (c Config) validateES9Plus() error {
	e := c.ES9Plus

	switch {
	case c.SMDP == nil:
		return errors.New("smdp is required when es9plus is set")
	case c.Signing == nil:
		return errors.New("signing is required when es9plus is set")
	case e.Port < 1 || e.Port > 65535:
		return errors.New("es9plus.port must be between 1 and 65535")
	case e.TLS == nil:
		return errors.New("es9plus.tls is required")
	}

	if err := e.TLS.validate("es9plus"); err != nil {
		return err
	}

	if err := c.Signing.DPAuth.validate("signing.dpauth", false); err != nil {
		return err
	}

	return c.Signing.DPPb.validate("signing.dppb", true)
}

var errAddressPort = errors.New("invalid port")

func checkAddress(address string) error {
	host, port := address, ""

	if h, p, err := net.SplitHostPort(address); err == nil {
		host, port = h, p
	}

	if !ValidFQDN(host) {
		return errors.New("not a fully qualified domain name")
	}

	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || port == defaultHTTPSPortStr || strings.HasPrefix(port, "0") {
			return errAddressPort
		}
	}

	return nil
}

func ValidAddress(address string) bool {
	return checkAddress(address) == nil
}

func (s SMDP) validate() error {
	switch err := checkAddress(s.Address); {
	case errors.Is(err, errAddressPort):
		return fmt.Errorf("smdp.address %q has an invalid port", s.Address)
	case err != nil:
		return fmt.Errorf("smdp.address %q must be a fully qualified domain name with an optional port", s.Address)
	}

	if len(s.CICertificates) == 0 {
		return errors.New("smdp.ci_certificates needs at least one certificate")
	}

	for i, path := range s.CICertificates {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("smdp.ci_certificates[%d]: %w", i, err)
		}
	}

	for i, path := range s.CRLFiles {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("smdp.crl_files[%d]: %w", i, err)
		}
	}

	return nil
}

func (k SigningKey) validate(name string, hsm bool) error {
	switch {
	case k.Type == KeyTypePKCS11 && hsm:
		return k.validatePKCS11(name)
	case k.Type == KeyTypeFile:
	case hsm:
		return fmt.Errorf("%s.type %q is not supported: use %q or %q", name, k.Type, KeyTypeFile, KeyTypePKCS11)
	default:
		return fmt.Errorf("%s.type %q is not supported: use %q", name, k.Type, KeyTypeFile)
	}

	if k.PKCS11 != nil {
		return fmt.Errorf("%s.pkcs11 is set but %s.type is %q", name, name, k.Type)
	}

	for _, f := range []struct{ name, path string }{{name + ".file.path", k.File.Path}, {name + ".certificate", k.Certificate}} {
		if f.path == "" {
			return fmt.Errorf("%s is required", f.name)
		}

		if _, err := os.Stat(f.path); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}

	if err := encryption.CheckPrivate(k.File.Path); err != nil {
		return fmt.Errorf("%s.file.path: %w", name, err)
	}

	return nil
}

func (k SigningKey) validatePKCS11(name string) error {
	switch {
	case k.File.Path != "":
		return fmt.Errorf("%s.file is set but %s.type is %q", name, name, k.Type)
	case k.PKCS11 == nil:
		return fmt.Errorf("%s.pkcs11 is required", name)
	case k.Certificate == "":
		return fmt.Errorf("%s.certificate is required", name)
	}

	if _, err := os.Stat(k.Certificate); err != nil {
		return fmt.Errorf("%s.certificate: %w", name, err)
	}

	return k.PKCS11.validate(name)
}
