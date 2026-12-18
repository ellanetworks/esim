package ipasim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const (
	testEID    = "89049032123451234512345678901235"
	testEimID  = "eim.example.com"
	notifyAddr = "smdp.example.com"
)

var (
	iccidA = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1}
	iccidB = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf2}
	iccidC = rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3}
	ciSKI  = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
)

func ptr[T any](v T) *T { return &v }

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func selfSigned(t *testing.T, k *ecdsa.PrivateKey, cn string) []byte {
	t.Helper()

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func spki(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func notifyAll() []rspasn1.NotificationConfigurationInformation {
	return []rspasn1.NotificationConfigurationInformation{{
		ProfileManagementOperation: rspasn1.NamedBits(rspasn1.NotificationEnable, rspasn1.NotificationDisable, rspasn1.NotificationDelete),
		NotificationAddress:        notifyAddr,
	}}
}

type fixture struct {
	t      *testing.T
	u      *EUICC
	euicc  *ecdsa.PrivateKey
	token  *int64
	count  int64
	eimKey *ecdsa.PrivateKey
}

func newFixture(t *testing.T, withToken bool) *fixture {
	t.Helper()

	euiccKey, eumKey := newKey(t), newKey(t)
	u := &EUICC{Base: &euiccsim.EUICC{
		EID: testEID, Key: euiccKey, Certificate: selfSigned(t, euiccKey, "eUICC"), EUM: selfSigned(t, eumKey, "EUM"),
		CISKI: ciSKI, FreeMemory: 64 << 10, SVN: rspasn1.VersionType{2, 3, 0}, Capability: euiccsim.Capabilities(1, 2),
	}}

	for _, p := range []Profile{
		{ICCID: iccidA, Enabled: true, Class: rspasn1.ProfileClassOperational, ServiceProviderName: "SP A", Name: "Profile A", Notifications: notifyAll()},
		{ICCID: iccidB, Class: rspasn1.ProfileClassOperational, ServiceProviderName: "SP B", Name: "Profile B", FallbackAllowed: true, Notifications: notifyAll()},
		{ICCID: iccidC, Class: rspasn1.ProfileClassTest, Name: "Profile C"},
	} {
		if err := u.InstallProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	f := &fixture{t: t, u: u, euicc: euiccKey, eimKey: newKey(t)}

	cfg := rspasn1.EimConfigurationData{EimID: testEimID, CounterValue: ptr(int64(0)), EimPublicKey: spki(t, f.eimKey)}
	if withToken {
		cfg.AssociationToken = ptr(rspasn1.RequestAssociationToken)
	}

	resp := f.addInitialEim(cfg)
	if resp.Error != nil || len(resp.Ok) != 1 {
		t.Fatalf("AddInitialEim = %+v", resp)
	}

	f.token = resp.Ok[0].AssociationToken

	return f
}

func (f *fixture) addInitialEim(cfgs ...rspasn1.EimConfigurationData) *rspasn1.AddInitialEimResponse {
	f.t.Helper()

	der, err := (&rspasn1.AddInitialEimRequest{EimConfigurations: cfgs}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}

	out, err := f.u.AddInitialEim(der)
	if err != nil {
		f.t.Fatal(err)
	}

	resp, err := rspasn1.DecodeAddInitialEimResponse(out)
	if err != nil {
		f.t.Fatal(err)
	}

	return resp
}

func (f *fixture) eimConfigs(id *string) []rspasn1.EimConfigurationData {
	f.t.Helper()

	der, err := (&rspasn1.GetEimConfigurationDataRequest{SearchEimID: id}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}

	out, err := f.u.GetEimConfigurationData(der)
	if err != nil {
		f.t.Fatal(err)
	}

	resp, err := rspasn1.DecodeGetEimConfigurationDataResponse(out)
	if err != nil {
		f.t.Fatal(err)
	}

	return resp.EimConfigurations
}

func eid(t *testing.T) rspasn1.Octet16 {
	t.Helper()

	u := &EUICC{Base: &euiccsim.EUICC{EID: testEID}}

	e, err := u.EID()
	if err != nil {
		t.Fatal(err)
	}

	return e
}

func (f *fixture) signedPackage(psmos []rspasn1.Psmo, ecos []rspasn1.Eco) rspasn1.EuiccPackageSigned {
	f.count++

	return rspasn1.EuiccPackageSigned{
		EimID: testEimID, EID: eid(f.t), CounterValue: f.count, EimTransactionID: rspasn1.TransactionID{0xAA, byte(f.count)},
		Psmos: psmos, Ecos: ecos,
	}
}

func (f *fixture) sign(s rspasn1.EuiccPackageSigned, key *ecdsa.PrivateKey, token *int64) []byte {
	f.t.Helper()

	tbs, err := s.SignedData(token)
	if err != nil {
		f.t.Fatal(err)
	}

	sig, err := signer.SignPlain(key, tbs)
	if err != nil {
		f.t.Fatal(err)
	}

	der, err := (&rspasn1.EuiccPackageRequest{Signed: s, EimSignature: sig}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}

	return der
}

func (f *fixture) loadDER(der []byte) *rspasn1.EuiccPackageResult {
	f.t.Helper()

	out, err := f.u.LoadEuiccPackage(der)
	if err != nil {
		f.t.Fatal(err)
	}

	res, err := rspasn1.DecodeEuiccPackageResult(out)
	if err != nil {
		f.t.Fatal(err)
	}

	return res
}

func (f *fixture) send(psmos []rspasn1.Psmo, ecos []rspasn1.Eco) *rspasn1.EuiccPackageResultDataSigned {
	f.t.Helper()

	res := f.loadDER(f.sign(f.signedPackage(psmos, ecos), f.eimKey, f.token))
	if res.Signed == nil {
		f.t.Fatalf("result = %+v, want euiccPackageResultSigned", res)
	}

	f.verifyResult(res, f.token)

	return &res.Signed.Data
}

func (f *fixture) verifyResult(res *rspasn1.EuiccPackageResult, token *int64) {
	f.t.Helper()

	var (
		tbs []byte
		sig []byte
		err error
	)

	switch {
	case res.Signed != nil:
		tbs, err = res.Signed.Data.SignedData(token)
		sig = res.Signed.EUICCSignEPR
	case res.ErrorSigned != nil:
		tbs, err = res.ErrorSigned.Data.SignedData(token)
		sig = res.ErrorSigned.EUICCSignEPE
	default:
		f.t.Fatalf("result %+v is not signed", res)
	}

	if err != nil {
		f.t.Fatal(err)
	}

	if err := signer.VerifyPlain(&f.euicc.PublicKey, tbs, sig); err != nil {
		f.t.Fatalf("eUICC signature: %v", err)
	}
}

func (f *fixture) profile(iccid rspasn1.ICCID) *Profile {
	for _, p := range f.u.Profiles() {
		if p.ICCID == iccid {
			return &p
		}
	}

	return nil
}

func (f *fixture) notifications() []rspasn1.OtherSignedNotification {
	f.t.Helper()

	var out []rspasn1.OtherSignedNotification

	for _, der := range f.u.PendingNotifications(nil, nil) {
		n, err := rspasn1.DecodePendingNotification(der)
		if err != nil {
			f.t.Fatal(err)
		}

		if n.OtherSignedNotification == nil {
			f.t.Fatalf("notification %x is not an OtherSignedNotification", der)
		}

		out = append(out, *n.OtherSignedNotification)
	}

	return out
}
