package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ellanetworks/esim/internal/encryption"
)

const (
	KeyTypeFile    = encryption.TypeFile
	KeyTypePKCS11  = encryption.TypePKCS11
	defaultKeyFile = "encryption.key"
)

type Encryption struct {
	Key         EncryptionKey  `yaml:"key"`
	PreviousKey *EncryptionKey `yaml:"previous_key"`
}

type EncryptionKey struct {
	Type   string     `yaml:"type"`
	File   KeyFile    `yaml:"file"`
	PKCS11 *PKCS11Key `yaml:"pkcs11"`
}

type PKCS11Key struct {
	PKCS11Token `yaml:",inline"`
	Mechanism   string `yaml:"mechanism"`
}

type PKCS11Token struct {
	Library    string `yaml:"library"`
	TokenLabel string `yaml:"token_label"`
	Slot       *uint  `yaml:"slot"`
	PINFile    string `yaml:"pin_file"`
	KeyLabel   string `yaml:"key_label"`
}

func (p PKCS11Token) Config() encryption.PKCS11Config {
	return encryption.PKCS11Config{
		Library: p.Library, TokenLabel: p.TokenLabel, Slot: p.Slot, PINFile: p.PINFile, KeyLabel: p.KeyLabel,
	}
}

func (e *Encryption) applyDefaults(dbPath string) {
	if e.Key.Type == "" {
		e.Key.Type = KeyTypeFile
	}

	if e.Key.Type == KeyTypeFile && e.Key.File.Path == "" {
		e.Key.File.Path = filepath.Join(filepath.Dir(dbPath), defaultKeyFile)
	}

	if p := e.PreviousKey; p != nil && p.Type == "" {
		p.Type = KeyTypeFile
	}
}

func (e Encryption) validate() error {
	if err := e.Key.validate("encryption.key", true); err != nil {
		return err
	}

	p := e.PreviousKey
	if p == nil {
		return nil
	}

	if err := p.validate("encryption.previous_key", false); err != nil {
		return err
	}

	if p.same(e.Key) {
		return errors.New("encryption.previous_key must not be encryption.key")
	}

	return nil
}

func (k EncryptionKey) same(o EncryptionKey) bool {
	switch {
	case k.Type != o.Type:
		return false
	case k.Type == KeyTypeFile:
		return filepath.Clean(k.File.Path) == filepath.Clean(o.File.Path)
	default:
		return k.PKCS11.Library == o.PKCS11.Library && k.PKCS11.TokenLabel == o.PKCS11.TokenLabel &&
			equalSlots(k.PKCS11.Slot, o.PKCS11.Slot) && k.PKCS11.KeyLabel == o.PKCS11.KeyLabel
	}
}

func equalSlots(a, b *uint) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (k EncryptionKey) validate(name string, mayBeMissing bool) error {
	switch k.Type {
	case KeyTypeFile:
		return k.validateFile(name, mayBeMissing)
	case KeyTypePKCS11:
		return k.validatePKCS11(name)
	default:
		return fmt.Errorf("%s.type %q is not supported: use %q or %q", name, k.Type, KeyTypeFile, KeyTypePKCS11)
	}
}

func (k EncryptionKey) validateFile(name string, mayBeMissing bool) error {
	if k.PKCS11 != nil {
		return fmt.Errorf("%s.pkcs11 is set but %s.type is %q", name, name, k.Type)
	}

	if k.File.Path == "" {
		return fmt.Errorf("%s.file.path is required", name)
	}

	_, err := encryption.LoadFileKey(k.File.Path)

	switch {
	case err == nil:
		return nil
	case mayBeMissing && errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("%s.file.path: %w", name, err)
	}
}

func (k EncryptionKey) validatePKCS11(name string) error {
	p := k.PKCS11

	switch {
	case k.File.Path != "":
		return fmt.Errorf("%s.file is set but %s.type is %q", name, name, k.Type)
	case p == nil:
		return fmt.Errorf("%s.pkcs11 is required", name)
	}

	if err := p.validateFields(name); err != nil {
		return err
	}

	if p.Mechanism != encryption.MechanismAESGCM && p.Mechanism != encryption.MechanismRSAOAEP {
		return fmt.Errorf("%s.pkcs11.mechanism %q is not supported: use %q or %q", name, p.Mechanism,
			encryption.MechanismAESGCM, encryption.MechanismRSAOAEP)
	}

	return p.validateFiles(name)
}

func (p PKCS11Token) validate(name string) error {
	if err := p.validateFields(name); err != nil {
		return err
	}

	return p.validateFiles(name)
}

func (p PKCS11Token) validateFields(name string) error {
	switch {
	case p.Library == "":
		return fmt.Errorf("%s.pkcs11.library is required", name)
	case !filepath.IsAbs(p.Library):
		return fmt.Errorf("%s.pkcs11.library must be an absolute path", name)
	case (p.TokenLabel == "") == (p.Slot == nil):
		return fmt.Errorf("%s.pkcs11 needs one of token_label or slot", name)
	case p.KeyLabel == "":
		return fmt.Errorf("%s.pkcs11.key_label is required", name)
	}

	return nil
}

func (p PKCS11Token) validateFiles(name string) error {
	if p.PINFile == "" {
		return fmt.Errorf("%s.pkcs11.pin_file is required", name)
	}

	if _, err := os.Stat(p.Library); err != nil {
		return fmt.Errorf("%s.pkcs11.library: %w", name, err)
	}

	pin, err := encryption.ReadPIN(p.PINFile)
	if err != nil {
		return fmt.Errorf("%s.pkcs11.pin_file: %w", name, err)
	}

	clear(pin)

	return nil
}
