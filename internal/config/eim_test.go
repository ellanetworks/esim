package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type eimFiles struct {
	dir, cert, key, signing, ci string
}

func newEIMFiles(t *testing.T) eimFiles {
	t.Helper()

	dir := t.TempDir()
	f := eimFiles{
		dir: dir, cert: filepath.Join(dir, "esipa.crt"), key: filepath.Join(dir, "esipa.key"),
		signing: filepath.Join(dir, "eim.key"), ci: filepath.Join(dir, "ci.pem"),
	}

	for _, p := range []string{f.cert, f.key, f.signing, f.ci} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return f
}

func (f eimFiles) yaml(extra string) string {
	return "db:\n  path: " + filepath.Join(f.dir, "eim.db") + "\n" +
		"eim:\n  id: eim.example.com\n" +
		"esipa:\n  tls:\n    cert: " + f.cert + "\n    key: " + f.key + "\n" +
		"signing:\n  file:\n    path: " + f.signing + "\n" +
		"trust:\n  ci_certificates: [" + f.ci + "]\n" + extra
}

func TestLoadEIMDefaults(t *testing.T) {
	f := newEIMFiles(t)

	cfg, err := LoadEIM(writeConfig(t, f.yaml("")))
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case cfg.API.Port != defaultEIMAPIPort || cfg.API.Address != netip.IPv4Unspecified():
		t.Fatalf("API = %+v", cfg.API)
	case cfg.ESipa.Port != DefaultESipaPort || cfg.ESipa.ListenAddress() != "0.0.0.0:5051" || cfg.ESipa.DisableTLS13:
		t.Fatalf("ESipa = %+v", cfg.ESipa)
	case cfg.EIM.IDType != EimIDTypeFQDN || cfg.EIM.Address() != "eim.example.com":
		t.Fatalf("EIM = %+v", cfg.EIM)
	case cfg.Signing.Type != KeyTypeFile || cfg.Encryption.Key.Type != KeyTypeFile:
		t.Fatalf("Signing = %+v", cfg.Signing)
	}
}

func TestLoadEIM(t *testing.T) {
	f := newEIMFiles(t)

	_, err := LoadEIM(writeConfig(t, f.yaml("esipa_extra: 1\n")))
	if err == nil || !strings.Contains(err.Error(), "esipa_extra") {
		t.Fatalf("unknown field = %v", err)
	}

	cfg, err := LoadEIM(writeConfig(t, strings.Replace(f.yaml("api:\n  port: 6000\n"), "eim:\n  id: eim.example.com\n",
		"eim:\n  id: 1.3.6.1.4.1.99999.1\n  id_type: oid\n  fqdn: eim.example.com:8443\n", 1)))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.EIM.Address() != "eim.example.com:8443" || cfg.API.Port != 6000 {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestLoadEIMInvalid(t *testing.T) {
	f := newEIMFiles(t)
	missing := filepath.Join(f.dir, "missing")

	for _, tc := range []struct {
		name, config, want string
	}{
		{"no eim id", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "", 1), "eim.id"},
		{"long eim id", strings.Replace(f.yaml(""), "eim.example.com", strings.Repeat("a", 129), 1), "eim.id"},
		{"fqdn id not fqdn", strings.Replace(f.yaml(""), "eim.example.com", "not_an_fqdn", 1), "fully qualified"},
		{"fqdn with fqdn type", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "  id: eim.example.com\n  fqdn: x.example.com\n", 1), "eim.fqdn must not"},
		{"oid invalid", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "  id: 9.1\n  id_type: oid\n  fqdn: eim.example.com\n", 1), "object identifier"},
		{"proprietary without fqdn", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "  id: my-eim\n  id_type: proprietary\n", 1), "eim.fqdn is required"},
		{"fqdn port 443", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "  id: my-eim\n  id_type: proprietary\n  fqdn: eim.example.com:443\n", 1), "invalid port"},
		{"unknown id type", strings.Replace(f.yaml(""), "  id: eim.example.com\n", "  id: my-eim\n  id_type: imei\n", 1), "not supported"},
		{"no esipa tls", strings.Replace(f.yaml(""), "esipa:\n  tls:\n    cert: "+f.cert+"\n    key: "+f.key+"\n", "", 1), "esipa.tls is required"},
		{"same port", f.yaml("api:\n  port: 5051\n"), "same port"},
		{"esipa port range", strings.Replace(f.yaml(""), "esipa:\n", "esipa:\n  port: 70000\n", 1), "esipa.port"},
		{"no signing key", strings.Replace(f.yaml(""), "signing:\n  file:\n    path: "+f.signing+"\n", "", 1), "signing.file.path is required"},
		{"missing signing key", strings.Replace(f.yaml(""), f.signing, missing, 1), "signing.file.path"},
		{"signing type", strings.Replace(f.yaml(""), "signing:\n", "signing:\n  type: vault\n", 1), "signing.type"},
		{"pkcs11 without settings", strings.Replace(f.yaml(""), "signing:\n  file:\n    path: "+f.signing+"\n", "signing:\n  type: pkcs11\n", 1), "signing.pkcs11 is required"},
		{"signing certificate", strings.Replace(f.yaml(""), "signing:\n", "signing:\n  certificate: "+f.signing+"\n", 1), "signing.certificate is not used"},
		{"no ci", strings.Replace(f.yaml(""), "trust:\n  ci_certificates: ["+f.ci+"]\n", "", 1), "trust.ci_certificates"},
		{"missing ci", strings.Replace(f.yaml(""), "ci_certificates: ["+f.ci+"]", "ci_certificates: ["+missing+"]", 1), "trust.ci_certificates[0]"},
		{"missing crl", f.yaml("") + "  crl_files: [" + missing + "]\n", "trust.crl_files[0]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadEIM(writeConfig(t, tc.config))

			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadEIM = %v, want an error with %q", err, tc.want)
			}
		})
	}
}

func TestEIMExampleConfig(t *testing.T) {
	var cfg EIMConfig
	if err := decode(filepath.Join("..", "..", "packaging", "eim", "eim.yaml"), &cfg); err != nil {
		t.Fatalf("decode packaging/eim/eim.yaml: %v", err)
	}

	if cfg.EIM.ID == "" || cfg.ESipa.TLS == nil || cfg.Signing.File.Path == "" || len(cfg.Trust.CICertificates) == 0 {
		t.Fatalf("example config is missing required settings: %+v", cfg)
	}
}
