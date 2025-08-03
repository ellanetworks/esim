package config

import (
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v2"
)

type TLSConfigYaml struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

type DBConfigYaml struct {
	Path string
}

type ConfigYAML struct {
	TLS TLSConfigYaml `yaml:"tls"`
	DB  DBConfigYaml  `db:"tls"`
}

type TLSConfig struct {
	Cert string
	Key  string
}

type DBConfig struct {
	Path string
}

type Config struct {
	TLS TLSConfig
	DB  DBConfig
}

func Validate(filePath string) (Config, error) {
	config := Config{}

	configYaml, err := os.ReadFile(filePath) // #nosec: G304
	if err != nil {
		return Config{}, fmt.Errorf("cannot read config file: %w", err)
	}

	c := ConfigYAML{}

	if err := yaml.Unmarshal(configYaml, &c); err != nil {
		return Config{}, fmt.Errorf("cannot unmarshal config file")
	}

	if c.TLS.Cert == "" || c.TLS.Key == "" {
		return Config{}, fmt.Errorf("TLS cert and key must be provided in the config file")
	}

	if _, err := os.Stat(c.TLS.Cert); os.IsNotExist(err) {
		return Config{}, fmt.Errorf("cert file %s does not exist", c.TLS.Cert)
	}

	if _, err := os.Stat(c.TLS.Key); os.IsNotExist(err) {
		return Config{}, fmt.Errorf("key file %s does not exist", c.TLS.Key)
	}

	if c.DB == (DBConfigYaml{}) {
		return Config{}, errors.New("db is empty")
	}

	if c.DB.Path == "" {
		return Config{}, errors.New("db.path is empty")
	}

	config.TLS = TLSConfig{
		Cert: c.TLS.Cert,
		Key:  c.TLS.Key,
	}

	config.DB = DBConfig{
		Path: c.DB.Path,
	}

	return config, nil
}
