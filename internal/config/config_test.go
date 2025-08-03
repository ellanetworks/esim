package config_test

import (
	"log"
	"os"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/config"
)

// createTempCertAndKeyFiles creates temporary cert and key files with dummy content,
// and returns their paths along with a cleanup function.
func createTempCertAndKeyFiles(t *testing.T) (certPath string, keyPath string, cleanup func()) {
	t.Helper()

	tempCertFile, err := os.CreateTemp("", "ella_cert_*.pem")
	if err != nil {
		t.Fatalf("Failed to create temp cert file: %s", err)
	}

	tempKeyFile, err := os.CreateTemp("", "ella_key_*.pem")
	if err != nil {
		t.Fatalf("Failed to create temp key file: %s", err)
	}

	if _, err := tempCertFile.WriteString("dummy cert data"); err != nil {
		t.Fatalf("Failed to write to temp cert file: %s", err)
	}

	if _, err := tempKeyFile.WriteString("dummy key data"); err != nil {
		t.Fatalf("Failed to write to temp key file: %s", err)
	}

	if err := tempCertFile.Close(); err != nil {
		t.Fatalf("Failed to close temp cert file: %v", err)
	}

	if err := tempKeyFile.Close(); err != nil {
		t.Fatalf("Failed to close temp key file: %v", err)
	}

	cleanup = func() {
		if err := os.Remove(tempCertFile.Name()); err != nil {
			log.Fatalf("Failed to remove temp cert file: %v", err)
		}

		if err := os.Remove(tempKeyFile.Name()); err != nil {
			log.Fatalf("Failed to remove temp key file: %v", err)
		}
	}

	return tempCertFile.Name(), tempKeyFile.Name(), cleanup
}

func TestValidConfigSuccess(t *testing.T) {
	certPath, keyPath, cleanup := createTempCertAndKeyFiles(t)
	defer cleanup()

	confFilePath := "testdata/valid.yaml"

	originalContent, err := os.ReadFile(confFilePath)
	if err != nil {
		t.Fatalf("Failed to read config file: %s", err)
	}

	updatedContent := strings.ReplaceAll(string(originalContent), "/etc/ella/cert.pem", certPath)
	updatedContent = strings.ReplaceAll(updatedContent, "/etc/ella/key.pem", keyPath)

	err = os.WriteFile(confFilePath, []byte(updatedContent), os.FileMode(0o600))
	if err != nil {
		t.Fatalf("Failed to update config file: %s", err)
	}

	defer func() {
		if err := os.WriteFile(confFilePath, originalContent, os.FileMode(0o600)); err != nil {
			log.Fatalf("Failed to restore config file: %v", err)
		}
	}()

	conf, err := config.Validate(confFilePath)
	if err != nil {
		t.Fatalf("Error occurred: %s", err)
	}

	if conf.TLS.Cert != certPath {
		t.Fatalf("TLS cert was not configured correctly")
	}

	if conf.TLS.Key != keyPath {
		t.Fatalf("TLS key was not configured correctly")
	}
}

func TestNoDBFailure(t *testing.T) {
	certPath, keyPath, cleanup := createTempCertAndKeyFiles(t)
	defer cleanup()

	confFilePath := "testdata/no_db.yaml"

	originalContent, err := os.ReadFile(confFilePath)
	if err != nil {
		t.Fatalf("Failed to read config file: %s", err)
	}

	updatedContent := strings.ReplaceAll(string(originalContent), "/etc/ella/cert.pem", certPath)
	updatedContent = strings.ReplaceAll(updatedContent, "/etc/ella/key.pem", keyPath)

	err = os.WriteFile(confFilePath, []byte(updatedContent), os.FileMode(0o600))
	if err != nil {
		t.Fatalf("Failed to update config file: %s", err)
	}

	defer func() {
		if err := os.WriteFile(confFilePath, originalContent, os.FileMode(0o600)); err != nil {
			log.Fatalf("Failed to restore config file: %v", err)
		}
	}()

	_, err = config.Validate(confFilePath)
	if err == nil {
		t.Fatalf("Expected error but got none")
	}

	if err.Error() != "db is empty" {
		t.Fatalf("Expected specific error message but got: %s", err.Error())
	}
}
