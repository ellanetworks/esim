package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/eim/esipa"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

func esipaCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: testEimID}, DNSNames: []string{testEimID},
		IPAddresses: []net.IP{net.IPv6loopback, net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func (e *eimTestAPI) runPackage(t *testing.T, ipad *ipasim.IPAd, id int64) api.EimPackageDetail {
	t.Helper()

	for range 5 {
		step, err := ipad.Poll(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		code, result, msg := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/packages/%d", id), "")
		if code != http.StatusOK {
			t.Fatalf("GET package = %d %q", code, msg)
		}

		if p := decode[api.EimPackageDetail](t, result); p.State != "queued" && p.State != "delivered" {
			return p
		}

		if step.Outcome == ipasim.OutcomeNoPackage {
			break
		}
	}

	t.Fatalf("package %d never completed", id)

	return api.EimPackageDetail{}
}

func TestEIMAPIWithIPA(t *testing.T) {
	e := newEIMTestAPI(t)
	cert := esipaCertificate(t)

	srv := httptest.NewUnstartedServer(esipa.New(esipa.Config{Core: e.core}).Handler())
	srv.TLS = esipa.TLSConfig(cert, false)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	sk, err := signer.LoadFile("../signer/testdata/SK_EUICC_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	euicc := &ipasim.EUICC{Base: &euiccsim.EUICC{
		EID: e.certEID, Key: sk, Certificate: readFile(t, eimPKIData+"CERT_EUICC_SIG_NIST.der"),
		EUM: readFile(t, eimPKIData+"CERT_EUM_SIG_NIST.der"), CISKI: e.ci.SubjectKeyId, FreeMemory: 64 << 10,
		SVN: rspasn1.VersionType{2, 3, 0}, Capability: euiccsim.Capabilities(1, 2),
	}}

	for _, p := range []ipasim.Profile{
		{ICCID: rspasn1.ICCID{0x98, 0x10, 0, 0, 0, 0, 0, 0, 0, 0xf1}, Enabled: true, Class: rspasn1.ProfileClassOperational, Name: "A"},
		{ICCID: rspasn1.ICCID{0x98, 0x10, 0, 0, 0, 0, 0, 0, 0, 0xf2}, Class: rspasn1.ProfileClassOperational, Name: "B"},
	} {
		if err := euicc.InstallProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	code, result, msg := e.do(t, http.MethodPost, "/api/v1/eim/configuration-data", jsonBody(t, map[string]any{
		"add_initial_eim_request": true, "trusted_tls_certificate": certPEM(cert.Leaf.Raw),
	}))
	if code != http.StatusOK {
		t.Fatalf("export = %d %q", code, msg)
	}

	out, err := euicc.AddInitialEim(decode[api.ConfigurationData](t, result).DER)
	if err != nil {
		t.Fatal(err)
	}

	if resp, err := rspasn1.DecodeAddInitialEimResponse(out); err != nil || resp.Error != nil || len(resp.Ok) != 1 {
		t.Fatalf("AddInitialEim = %+v, %v", resp, err)
	}

	e.register(t, jsonBody(t, map[string]any{"eid": e.certEID, "euicc_certificate": e.euiccPEM, "eum_certificate": e.eumPEM}))

	ipad := &ipasim.IPAd{
		EUICC: euicc, URL: srv.URL, EimID: testEimID, HTTP: srv.Client(), Binding: ipasim.BindingASN1,
		Capabilities: rspasn1.IpaCapabilities{IpaFeatures: rspasn1.NamedBits(rspasn1.IpaFeatureDirectRspServerCommunication)},
	}

	enable := e.queue(t, e.certEID, "psmos", `{"psmos": [{"enable": {"iccid": "`+eimOtherICCID+`"}}]}`)

	done := e.runPackage(t, ipad, enable.ID)
	if done.State != "done" || len(done.Results) != 1 {
		t.Fatalf("enable package = %+v", done)
	}

	res := done.Results[0]
	if !res.Verified || res.Pending || res.Kind != "euicc_package_result" || res.Outcome.Status != "executed" ||
		len(res.Outcome.Commands) != 1 || res.Outcome.Commands[0].Command != "enable" || !res.Outcome.Commands[0].OK ||
		*res.Outcome.Commands[0].Code != 0 {
		t.Fatalf("enable result = %+v", res)
	}

	if r, err := rspasn1.DecodeEuiccPackageResult(res.DER); err != nil || r.Signed == nil || r.Signed.Data.CounterValue != 1 {
		t.Fatalf("result DER = %+v, %v", r, err)
	}

	list := e.queue(t, e.certEID, "psmos", `{"psmos": [{"list_profile_info": {}}]}`)

	listed := e.runPackage(t, ipad, list.ID)
	if listed.State != "done" || len(listed.Results) != 1 {
		t.Fatalf("listProfileInfo package = %+v", listed)
	}

	profiles := listed.Results[0].Profiles
	if len(profiles) != 2 || profiles[1].ICCID != eimOtherICCID || profiles[1].State != "enabled" || profiles[0].State != "disabled" ||
		profiles[1].Name != "B" || profiles[1].Class != "operational" {
		t.Fatalf("profiles = %+v", profiles)
	}
}
