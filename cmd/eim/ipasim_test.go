package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	testData   = "../../internal/pki/testdata/variant_o/"
	testEID    = "89049032123451234512345678901235"
	labSMDP    = "smdp.example.com"
	labICCID   = "8900010100000000017"
	labProfile = "private-5g"
)

func simArgs(state string) []string {
	return []string{
		"-state", state, "-euicc-cert", testData + "CERT_EUICC_SIG_NIST.der", "-euicc-key", "../../internal/signer/testdata/SK_EUICC_SIG_NIST.pem",
		"-eum-cert", testData + "CERT_EUM_SIG_NIST.der", "-ci-cert", testData + "CERT_CI_SIG_NIST.pem",
	}
}

func runOK(t *testing.T, args ...string) string {
	t.Helper()

	var stdout, stderr bytes.Buffer
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("%v: %v %s", args, err, stderr.String())
	}

	return stdout.String()
}

func writeCertificate(t *testing.T, path string, der []byte) {
	t.Helper()

	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIPASimInit(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	state := filepath.Join(dir, "euicc.json")

	if out := runOK(t, append([]string{"ipa-sim", "init"}, simArgs(state)...)...); out != "created the eUICC "+testEID+"\n" {
		t.Fatalf("init output %q", out)
	}

	if info, err := os.Stat(state); err != nil || info.Mode().Perm() != simStateFileMode {
		t.Fatalf("state file mode %v, %v", info.Mode(), err)
	}

	var stdout, stderr bytes.Buffer
	if err := run(append([]string{"ipa-sim", "init"}, simArgs(state)...), &stdout, &stderr); err == nil {
		t.Fatal("overwrote the state file without -force")
	}

	runOK(t, append([]string{"ipa-sim", "init", "-force"}, simArgs(state)...)...)

	if out := runOK(t, "ipa-sim", "profiles", "-state", state); out != "no profiles\n" {
		t.Fatalf("profiles output %q", out)
	}

	if err := run([]string{"ipa-sim", "poll", "-state", state}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "add-eim") {
		t.Fatalf("poll without an eIM = %v", err)
	}

	if err := run([]string{"ipa-sim", "init", "-state", state}, &stdout, &stderr); err == nil {
		t.Fatal("init without certificates")
	}

	if err := run([]string{"ipa-sim", "profiles", "-state", filepath.Join(dir, "missing.json")}, &stdout, &stderr); err == nil {
		t.Fatal("profiles without a state file")
	}
}

func TestIPASimInitRejectsNonTestCertificates(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Production CI", OrganizationalUnit: []string{"PROD"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	prodCI := filepath.Join(dir, "ci.pem")
	writeCertificate(t, prodCI, der)

	otherKey := filepath.Join(dir, "other.key")
	runOK(t, "keys", "generate", "-out", otherKey)

	for name, swap := range map[string]struct {
		index int
		value string
	}{
		"non-test CI":  {9, prodCI},
		"key mismatch": {5, otherKey},
		"EUM as eUICC": {3, testData + "CERT_EUM_SIG_NIST.der"},
	} {
		args := simArgs(filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json"))
		args[swap.index] = swap.value

		var stdout, stderr bytes.Buffer

		err := run(append([]string{"ipa-sim", "init"}, args...), &stdout, &stderr)
		if err == nil || (name == "non-test CI" && !errors.Is(err, errNotTestCI)) {
			t.Errorf("%s: init = %v", name, err)
		}
	}
}

func TestIPASimAddEim(t *testing.T) {
	t.Parallel()

	path, cert := writeConfig(t, 6000, 6001)
	dir := t.TempDir()
	state := filepath.Join(dir, "euicc.json")
	runOK(t, append([]string{"ipa-sim", "init"}, simArgs(state)...)...)

	bad := filepath.Join(dir, "bad.hex")
	if err := os.WriteFile(bad, []byte("3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run([]string{"ipa-sim", "add-eim", "-state", state, "-config-data", bad}, &stdout, &stderr); err == nil {
		t.Fatal("add-eim accepted a bad file")
	}

	if err := run([]string{"ipa-sim", "add-eim", "-state", state}, &stdout, &stderr); err == nil {
		t.Fatal("add-eim without -config-data")
	}

	der := filepath.Join(dir, "request.der")
	runOK(t, "config-data", "export", "-config", path, "-format", "der", "-add-initial-eim-request", "-trusted-tls-certificate", cert, "-out", der)

	if out := runOK(t, "ipa-sim", "add-eim", "-state", state, "-config-data", der); out != "added the eIM eim.example.com\n" {
		t.Fatalf("add-eim output %q", out)
	}

	hexFile := filepath.Join(dir, "config.hex")
	runOK(t, "config-data", "export", "-config", path, "-out", hexFile)

	if err := run([]string{"ipa-sim", "add-eim", "-state", state, "-config-data", hexFile}, &stdout, &stderr); err == nil ||
		!strings.Contains(err.Error(), "AddInitialEim error") {
		t.Fatalf("second add-eim = %v", err)
	}
}

type labSMDPServer struct {
	t   *testing.T
	db  *db.DB
	srv *httptest.Server
	crl string
}

func newLabSMDP(t *testing.T) *labSMDPServer {
	t.Helper()

	dir := t.TempDir()

	ci, err := pki.ParseCertificate(read(t, testData+"CERT_CI_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := signer.LoadFile(testData + "SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	set, err := labpki.Mint(labpki.Request{
		FQDN: labSMDP, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(0, 0, 30), CI: ci, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	creds, err := es9plus.LoadCredentials([]string{testData + "CERT_CI_SIG_NIST.pem"},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dpauth.pem"), Key: filepath.Join(dir, "dpauth.key")},
		es9plus.KeyPair{Certificate: filepath.Join(dir, "dppb.pem"), Key: filepath.Join(dir, "dppb.key")}, now)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = creds.Close() })

	tlsCert, err := tls.LoadX509KeyPair(filepath.Join(dir, "dptls.pem"), filepath.Join(dir, "dptls.key"))
	if err != nil {
		t.Fatal(err)
	}

	database, err := db.Open(t.Context(), filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })
	dbtest.Unlock(t, database)

	profileType := upp.Type{
		Name: labProfile, SUCIScheme: upp.SUCINull, SMSCAddress: "15550100", AllowFieldTestEUICCs: true,
		PIN:      upp.PINPolicy{PINAttempts: 3, PUKAttempts: 10},
		Metadata: upp.Metadata{ProfileName: labProfile, Notifications: upp.DefaultNotifications(labSMDP)},
	}

	if _, err := database.CreateProfileType(t.Context(), profileType, now); err != nil {
		t.Fatal(err)
	}

	ki, _ := hex.DecodeString("0eefb0893e6f1c2855a3a244c6db1277")
	opc, _ := hex.DecodeString("98da19bbc55e2a5b53857d10557b1d26")
	sub := upp.Subscriber{ICCID: labICCID, IMSI: "001019756139935", MNCLength: 2, Ki: ki, OPc: opc, PIN1: "0000", PUK1: "12345678"}

	res, err := upp.Build(profileType, sub)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := database.CreateProfile(t.Context(), db.NewProfile{
		Profile: db.Profile{ProfileType: labProfile, ICCID: labICCID, IMSI: sub.IMSI, MNCLength: 2},
		Ki:      ki, OPc: opc, UPP: res.Package.Encode(),
		Codes: db.ProfileCodes{PIN1: sub.PIN1, PUK1: sub.PUK1, PIN2: res.PIN2, PUK2: res.PUK2, ADM1: res.ADM1},
	}, now); err != nil {
		t.Fatal(err)
	}

	if err := database.CreateOrder(t.Context(), db.NewOrder{ICCID: labICCID, MatchingID: "MID-1"}, now); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(es9plus.New(es9plus.Config{
		Address: labSMDP, Credentials: creds, DB: database, Logger: slog.New(slog.DiscardHandler), Metrics: es9plus.NewMetrics(),
	}).Handler())
	srv.TLS = es9plus.TLSConfig(tlsCert)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &labSMDPServer{t: t, db: database, srv: srv, crl: filepath.Join(dir, "ci.crl")}
}

func (s *labSMDPServer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == labSMDP+":443" {
		addr = s.srv.Listener.Addr().String()
	}

	var d net.Dialer

	return d.DialContext(ctx, network, addr)
}

func (s *labSMDPServer) state() db.ProfileState {
	s.t.Helper()

	p, err := s.db.GetProfile(s.t.Context(), labICCID)
	if err != nil {
		s.t.Fatal(err)
	}

	return p.State
}

type eimAPI struct {
	t     *testing.T
	base  string
	token string
}

func (a *eimAPI) do(method, path string, in, out any) {
	a.t.Helper()

	var body io.Reader

	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			a.t.Fatal(err)
		}

		body = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(a.t.Context(), method, a.base+path, body)
	if err != nil {
		a.t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatal(err)
	}

	if resp.StatusCode >= 300 {
		a.t.Fatalf("%s %s: HTTP %d %s", method, path, resp.StatusCode, raw)
	}

	if out != nil {
		var env struct {
			Result json.RawMessage `json:"result"`
		}

		if err := json.Unmarshal(raw, &env); err != nil {
			a.t.Fatal(err)
		}

		if err := json.Unmarshal(env.Result, out); err != nil {
			a.t.Fatal(err)
		}
	}
}

func waitStatus(t *testing.T, base string) {
	t.Helper()

	for range 200 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/v1/status", nil)

		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			return
		}

		time.Sleep(20 * time.Millisecond)
	}

	t.Fatal("the eIM did not start")
}

func TestIPASimEndToEnd(t *testing.T) {
	smdp := newLabSMDP(t)
	simDial = smdp.dial

	t.Cleanup(func() { simDial = nil })

	apiPort, esipaPort := freePort(t), freePort(t)
	path, cert := writeConfig(t, apiPort, esipaPort)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := fmt.Fprintf(f, "  crl_files: [%s]\n", smdp.crl); err != nil {
		t.Fatal(err)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadEIM(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- start(ctx, cfg, slog.New(slog.DiscardHandler)) }()

	t.Cleanup(func() {
		cancel()

		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	api := &eimAPI{t: t, base: fmt.Sprintf("http://127.0.0.1:%d", apiPort)}
	waitStatus(t, api.base)

	var login struct {
		Token string `json:"token"`
	}

	api.do(http.MethodPost, "/api/v1/init", map[string]string{"email": "admin@example.com", "password": "Tutorial-Passw0rd"}, &login)
	api.token = login.Token

	dir := t.TempDir()
	state := filepath.Join(dir, "euicc.json")
	configData := filepath.Join(dir, "eim.hex")

	runOK(t, append([]string{"ipa-sim", "init"}, simArgs(state)...)...)
	runOK(t, "config-data", "export", "-config", path, "-trusted-tls-certificate", cert, "-out", configData)
	runOK(t, "ipa-sim", "add-eim", "-state", state, "-config-data", configData)

	api.do(http.MethodPost, "/api/v1/euiccs", map[string]any{"eid": testEID}, nil)

	esipaURL := fmt.Sprintf("https://127.0.0.1:%d", esipaPort)
	poll := func(want ...string) {
		t.Helper()

		out := runOK(t, "ipa-sim", "poll", "-state", state, "-eim", esipaURL, "-direct")
		if got := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("poll output %q, want %q", got, want)
		}
	}

	poll("sent the eUICC data to the eIM", "no eIM Package left")

	api.do(http.MethodPost, "/api/v1/euiccs/"+testEID+"/downloads", map[string]string{"activation_code": "LPA:1$" + labSMDP + "$MID-1"}, nil)
	poll("downloaded and installed the profile "+labICCID, "no eIM Package left")

	if st := smdp.state(); st != db.StateInstalled {
		t.Fatalf("SM-DP+ profile state %s", st)
	}

	if out := runOK(t, "ipa-sim", "profiles", "-state", state); !strings.Contains(out, labICCID+"  disabled  operational") {
		t.Fatalf("profiles output %q", out)
	}

	enable := map[string]any{"psmos": []any{map[string]any{"enable": map[string]any{"iccid": labICCID}}}}
	api.do(http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", enable, nil)
	api.do(http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", map[string]any{"psmos": []any{map[string]any{"list_profile_info": map[string]any{}}}}, nil)
	api.do(http.MethodPost, "/api/v1/euiccs/"+testEID+"/ecos", map[string]any{"ecos": []any{map[string]any{"list_eim": map[string]any{}}}}, nil)
	poll("ran an eUICC Package: enable ok", "ran an eUICC Package: listProfileInfo ok", "ran an eUICC Package: listEim ok", "no eIM Package left")

	if out := runOK(t, "ipa-sim", "profiles", "-state", state); !strings.Contains(out, labICCID+"  enabled  operational") {
		t.Fatalf("profiles output %q", out)
	}

	var packages struct {
		Items []struct {
			State string `json:"state"`
		} `json:"items"`
	}

	api.do(http.MethodGet, "/api/v1/packages?eid="+testEID, nil, &packages)

	for _, p := range packages.Items {
		if p.State != "done" {
			t.Fatalf("packages %+v", packages.Items)
		}
	}

	api.do(http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", enable, nil)
	poll("ran an eUICC Package: enable error 2", "no eIM Package left")
}
