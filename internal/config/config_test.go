package config

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "esim.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLoad(t *testing.T) {
	cfg, err := Load(writeConfig(t, "logging:\n  level: debug\ndb:\n  path: /var/lib/esim/esim.db\napi:\n  address: 127.0.0.1\n  port: 8080\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Logging.Level != slog.LevelDebug {
		t.Errorf("Logging.Level = %v, want debug", cfg.Logging.Level)
	}

	if cfg.DB.Path != "/var/lib/esim/esim.db" {
		t.Errorf("DB.Path = %q, want /var/lib/esim/esim.db", cfg.DB.Path)
	}

	if want := netip.MustParseAddr("127.0.0.1"); cfg.API.Address != want {
		t.Errorf("API.Address = %v, want %v", cfg.API.Address, want)
	}

	if got := cfg.API.ListenAddress(); got != "127.0.0.1:8080" {
		t.Errorf("API.ListenAddress() = %q, want 127.0.0.1:8080", got)
	}
}

func TestLoadTelemetry(t *testing.T) {
	cfg, err := Load(writeConfig(t, "db:\n  path: esim.db\ntelemetry:\n  enabled: true\n  otlp_endpoint: localhost:4317\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if want := (Telemetry{Enabled: true, OTLPEndpoint: "localhost:4317"}); cfg.Telemetry != want {
		t.Errorf("Telemetry = %+v, want %+v", cfg.Telemetry, want)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, "db:\n  path: esim.db\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Logging.Level != slog.LevelInfo {
		t.Errorf("Logging.Level = %v, want info", cfg.Logging.Level)
	}

	if got := cfg.API.ListenAddress(); got != "0.0.0.0:5040" {
		t.Errorf("API.ListenAddress() = %q, want 0.0.0.0:5040", got)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := map[string]struct {
		content string
		want    string
	}{
		"unknown key":                {content: "logging:\n  level: info\nunknown: 1\n", want: "parse config"},
		"invalid level":              {content: "logging:\n  level: loud\n", want: "parse config"},
		"not yaml":                   {content: "logging: [\n", want: "parse config"},
		"invalid address":            {content: "api:\n  address: nowhere\n", want: "parse config"},
		"missing db path":            {content: "logging:\n  level: info\n", want: "db.path is required"},
		"port too high":              {content: "db:\n  path: esim.db\napi:\n  port: 70000\n", want: "api.port"},
		"negative port":              {content: "db:\n  path: esim.db\napi:\n  port: -1\n", want: "api.port"},
		"tls without key":            {content: "db:\n  path: esim.db\napi:\n  tls:\n    cert: cert.pem\n", want: "api.tls.cert and api.tls.key"},
		"tls missing":                {content: "db:\n  path: esim.db\napi:\n  tls:\n    cert: /missing/cert.pem\n    key: /missing/key.pem\n", want: "api.tls.cert"},
		"telemetry without endpoint": {content: "db:\n  path: esim.db\ntelemetry:\n  enabled: true\n", want: "telemetry.otlp_endpoint"},
	}

	open := filepath.Join(t.TempDir(), "open.key")
	if err := os.WriteFile(open, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}

	tests["readable api tls key"] = struct {
		content string
		want    string
	}{content: "db:\n  path: esim.db\napi:\n  tls:\n    cert: " + open + "\n    key: " + open + "\n", want: "api.tls.key"}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.content))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestValidFQDN(t *testing.T) {
	for host, want := range map[string]bool{
		"smdp.example.com":                true,
		"SMDP.Example.com":                true,
		"smdp":                            false,
		"":                                false,
		"bad name/../x":                   false,
		"192.0.2.1":                       false,
		strings.Repeat("a", 250) + ".com": false,
	} {
		if got := ValidFQDN(host); got != want {
			t.Errorf("ValidFQDN(%q) = %t, want %t", host, got, want)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("Load error = %v, want read config", err)
	}
}

func TestExampleConfig(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "smdpp.yaml")); err != nil {
		t.Fatalf("Load smdpp.yaml: %v", err)
	}
}

func touch(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("x"), mode); err != nil {
		t.Fatal(err)
	}

	return path
}

func smdpConfig(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	ci := touch(t, dir, "ci.pem", 0o644)
	cert := touch(t, dir, "dp.pem", 0o644)
	key := touch(t, dir, "dp.key", 0o600)

	return dir, "db:\n  path: " + filepath.Join(dir, "esim.db") + "\nsmdp:\n  address: smdp.example.com\n  ci_certificates: [" + ci +
		"]\nsigning:\n  dpauth:\n    file:\n      path: " + key + "\n    certificate: " + cert + "\n  dppb:\n    file:\n      path: " +
		key + "\n    certificate: " + cert + "\nes9plus:\n  port: 8443\n  tls:\n    cert: " + cert + "\n    key: " + key + "\n"
}

func TestLoadSMDP(t *testing.T) {
	dir, content := smdpConfig(t)

	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got := cfg.ES9Plus.ListenAddress(); got != "0.0.0.0:8443" {
		t.Errorf("ES9Plus.ListenAddress() = %q", got)
	}

	if cfg.Signing.DPAuth.Type != KeyTypeFile || cfg.Encryption.Key.Type != KeyTypeFile {
		t.Errorf("key types = %q %q", cfg.Signing.DPAuth.Type, cfg.Encryption.Key.Type)
	}

	if want := filepath.Join(dir, "encryption.key"); cfg.Encryption.Key.File.Path != want {
		t.Errorf("Encryption.Key.File.Path = %q, want %q", cfg.Encryption.Key.File.Path, want)
	}

	if cfg.SMDP.Host() != "smdp.example.com" {
		t.Errorf("Host() = %q", cfg.SMDP.Host())
	}

	if cfg.ES2Plus != nil {
		t.Errorf("ES2Plus = %+v, want nil", cfg.ES2Plus)
	}
}

func TestLoadES2Plus(t *testing.T) {
	dir, content := smdpConfig(t)
	block := "es2plus:\n  tls:\n    cert: " + filepath.Join(dir, "dp.pem") + "\n    key: " + filepath.Join(dir, "dp.key") + "\n"

	cfg, err := Load(writeConfig(t, content+block))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got := cfg.ES2Plus.ListenAddress(); got != "0.0.0.0:5041" {
		t.Errorf("ES2Plus.ListenAddress() = %q", got)
	}

	for name, tc := range map[string]struct{ config, want string }{
		"no tls":         {content + "es2plus:\n  port: 6000\n", "es2plus.tls is required"},
		"bad port":       {content + strings.Replace(block, "es2plus:\n", "es2plus:\n  port: 70000\n", 1), "es2plus.port"},
		"es9plus port":   {content + strings.Replace(block, "es2plus:\n", "es2plus:\n  port: 8443\n", 1), "same port"},
		"no es9plus":     {"db:\n  path: esim.db\n" + block, "es2plus is set but es9plus is not"},
		"incomplete tls": {content + "es2plus:\n  tls:\n    cert: a\n", "es2plus.tls.cert"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.config))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadSMDPErrors(t *testing.T) {
	dir, content := smdpConfig(t)
	open := touch(t, dir, "open.key", 0o644)

	tests := map[string]struct {
		from, to, want string
	}{
		"ip address":        {"address: smdp.example.com", "address: 192.0.2.1", "smdp.address"},
		"single label":      {"address: smdp.example.com", "address: smdp", "smdp.address"},
		"default port":      {"address: smdp.example.com", "address: smdp.example.com:443", "invalid port"},
		"bad port":          {"address: smdp.example.com", "address: smdp.example.com:0", "invalid port"},
		"no ci":             {"ci_certificates: [" + filepath.Join(dir, "ci.pem") + "]", "ci_certificates: []", "smdp.ci_certificates"},
		"missing ci":        {filepath.Join(dir, "ci.pem"), filepath.Join(dir, "none.pem"), "smdp.ci_certificates[0]"},
		"missing crl file":  {"\nsigning:", "\n  crl_files: [" + filepath.Join(dir, "none.crl") + "]\nsigning:", "smdp.crl_files[0]"},
		"no es9plus tls":    {"  port: 8443\n  tls:", "  port: 8443\n  unused:", "parse config"},
		"readable key":      {"dpauth:\n    file:\n      path: " + filepath.Join(dir, "dp.key"), "dpauth:\n    file:\n      path: " + open, "signing.dpauth.file.path"},
		"pkcs11 signing":    {"dpauth:\n", "dpauth:\n    type: pkcs11\n", "signing.dpauth.type"},
		"readable tls key":  {"    key: " + filepath.Join(dir, "dp.key") + "\n", "    key: " + open + "\n", "es9plus.tls.key"},
		"pkcs11 encryption": {"db:\n", "encryption:\n  key:\n    type: pkcs11\ndb:\n", "encryption.key.pkcs11"},
		"no smdp":           {"smdp:\n  address", "smdx:\n  address", "parse config"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, strings.Replace(content, tc.from, tc.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}

	for name, c := range map[string]string{
		"es9plus without smdp":    "db:\n  path: esim.db\nes9plus:\n  tls:\n    cert: a\n    key: b\n",
		"signing without es9plus": "db:\n  path: esim.db\nsigning:\n  dpauth:\n    certificate: a\n",
	} {
		if _, err := Load(writeConfig(t, c)); err == nil {
			t.Errorf("%s: Load succeeded", name)
		}
	}
}

func TestLoadDPPbPKCS11(t *testing.T) {
	dir, content := smdpConfig(t)
	library := touch(t, dir, "libhsm.so", 0o600)
	pin := touch(t, dir, "hsm.pin", 0o600)
	file := "dppb:\n    file:\n      path: " + filepath.Join(dir, "dp.key") + "\n"
	hsm := "dppb:\n    type: pkcs11\n    pkcs11:\n      library: " + library + "\n      token_label: t\n      pin_file: " + pin +
		"\n      key_label: ella-esim-dppb\n"

	cfg, err := Load(writeConfig(t, strings.Replace(content, file, hsm, 1)))
	if err != nil {
		t.Fatal(err)
	}

	k := cfg.Signing.DPPb
	if k.Type != KeyTypePKCS11 || k.PKCS11 == nil || k.PKCS11.KeyLabel != "ella-esim-dppb" || k.File.Path != "" {
		t.Fatalf("DPPb = %+v", k)
	}

	if c := k.PKCS11.Config(); c.Library != library || c.TokenLabel != "t" || c.PINFile != pin || c.Mechanism != "" {
		t.Fatalf("Config() = %+v", c)
	}

	for name, tc := range map[string]struct{ from, to, want string }{
		"no pkcs11":       {hsm, "dppb:\n    type: pkcs11\n", "signing.dppb.pkcs11 is required"},
		"file and pkcs11": {hsm, hsm + "    file:\n      path: x\n", "signing.dppb.file is set"},
		"pkcs11 for file": {"type: pkcs11", "type: file", "signing.dppb.pkcs11 is set"},
		"no key label":    {"      key_label: ella-esim-dppb\n", "", "signing.dppb.pkcs11.key_label"},
		"slot and label":  {"      token_label: t\n", "      token_label: t\n      slot: 0\n", "token_label or slot"},
		"relative lib":    {library, "libhsm.so", "signing.dppb.pkcs11.library must be an absolute path"},
		"no pin file":     {"      pin_file: " + pin + "\n", "", "signing.dppb.pkcs11.pin_file is required"},
		"mechanism":       {"      key_label:", "      mechanism: rsa-oaep\n      key_label:", "parse config"},
		"bad type":        {"type: pkcs11", "type: kms", "signing.dppb.type"},
		"dpauth pkcs11":   {"dpauth:\n", "dpauth:\n    type: pkcs11\n", "signing.dpauth.type \"pkcs11\" is not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeConfig(t, strings.Replace(strings.Replace(content, file, hsm, 1), tc.from, tc.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}
