package ipasim

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

type fakeEim struct {
	t        *testing.T
	mu       sync.Mutex
	queue    []rspasn1.GetEimPackageResponse
	provided []rspasn1.ProvideEimPackageResult
	ack      bool
}

func (e *fakeEim) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := e.t

	switch {
	case r.Method != http.MethodPost || r.URL.Path != "/gsma/rsp2/asn1":
		t.Errorf("request %s %s", r.Method, r.URL.Path)
	case r.Header.Get("Content-Type") != "application/x-gsma-rsp-asn1":
		t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
	case r.Header.Get("X-Admin-Protocol") != "gsma/rsp/v1.3.0":
		t.Errorf("X-Admin-Protocol = %q", r.Header.Get("X-Admin-Protocol"))
	case r.Header.Get("User-Agent") != "gsma-rsp-ipad":
		t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return
	}

	msg, err := rspasn1.DecodeEsipaMessageFromIpaToEim(body)
	if err != nil {
		t.Errorf("decode request: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var out rspasn1.EsipaMessageFromEimToIpa

	switch {
	case msg.GetEimPackage != nil:
		if msg.GetEimPackage.EID != eid(t) {
			t.Errorf("GetEimPackage EID = %x", msg.GetEimPackage.EID)
		}

		if len(e.queue) == 0 {
			code := rspasn1.EimPackageErrorNoEimPackageAvailable
			out.GetEimPackage = &rspasn1.GetEimPackageResponse{Error: &code}
		} else {
			out.GetEimPackage = &e.queue[0]
			e.queue = e.queue[1:]
		}
	case msg.ProvideEimPackageResult != nil:
		e.provided = append(e.provided, *msg.ProvideEimPackageResult)
		out.ProvideEimPackageResult = e.acknowledge(msg.ProvideEimPackageResult)
	default:
		t.Errorf("unexpected message %+v", msg)
	}

	der, err := out.Encode()
	if err != nil {
		t.Error(err)
		return
	}

	w.Header().Set("Content-Type", "application/x-gsma-rsp-asn1")
	w.Header().Set("X-Admin-Protocol", "gsma/rsp/v1.3.0")
	_, _ = w.Write(der)
}

func (e *fakeEim) acknowledge(p *rspasn1.ProvideEimPackageResult) *rspasn1.ProvideEimPackageResultResponse {
	if !e.ack {
		return &rspasn1.ProvideEimPackageResultResponse{Empty: true}
	}

	var seqs []int64

	r := p.Result
	if r.EPRAndNotifications != nil {
		r.EuiccPackageResult = &r.EPRAndNotifications.EuiccPackageResult

		for _, der := range r.EPRAndNotifications.Notifications {
			n, err := rspasn1.DecodePendingNotification(der)
			if err != nil {
				e.t.Error(err)
				continue
			}

			seqs = append(seqs, n.OtherSignedNotification.TBSOtherNotification.SeqNumber)
		}
	}

	if r.EuiccPackageResult != nil && r.EuiccPackageResult.Signed != nil {
		seqs = append(seqs, r.EuiccPackageResult.Signed.Data.SeqNumber)
	}

	return &rspasn1.ProvideEimPackageResultResponse{EimAcknowledgements: &rspasn1.EimAcknowledgements{SeqNumbers: seqs}}
}

func TestIPAdRetrievesAndProcessesPackages(t *testing.T) {
	f := newFixture(t, true)

	pkg, err := rspasn1.DecodeEuiccPackageRequest(f.sign(f.signedPackage([]rspasn1.Psmo{{Disable: &iccidA}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}}, nil), f.eimKey, f.token))
	if err != nil {
		t.Fatal(err)
	}

	eim := &fakeEim{t: t, ack: true, queue: []rspasn1.GetEimPackageResponse{
		{EuiccPackageRequest: pkg},
		{IpaEuiccDataRequest: &rspasn1.IpaEuiccDataRequest{
			TagList: []byte{0x84, 0xA8, 0xA0, 0xBF, 0x20, 0xBF, 0x22, 0xA6, 0x81, 0x9F, 0x7F}, EimTransactionID: rspasn1.TransactionID{7},
		}},
	}}

	srv := httptest.NewServer(eim)
	defer srv.Close()

	features := rspasn1.NamedBits(rspasn1.IpaFeatureDirectRspServerCommunication)
	d := &IPAd{EUICC: f.u, URL: srv.URL, HTTP: srv.Client(), Capabilities: rspasn1.IpaCapabilities{IpaFeatures: features}}

	steps, err := d.Run(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}

	if len(steps) != 3 || steps[0].Outcome != OutcomeEuiccPackage || steps[1].Outcome != OutcomeIpaEuiccData || steps[2].Outcome != OutcomeNoPackage {
		t.Fatalf("steps = %+v", steps)
	}

	if len(eim.provided) != 2 {
		t.Fatalf("provided %d results", len(eim.provided))
	}

	first := eim.provided[0]
	if first.EID == nil || *first.EID != eid(t) || first.Result.EPRAndNotifications == nil || len(first.Result.EPRAndNotifications.Notifications) != 2 {
		t.Fatalf("first ProvideEimPackageResult = %+v", first)
	}

	epr := first.Result.EPRAndNotifications.EuiccPackageResult
	f.verifyResult(&epr, f.token)

	if len(steps[0].Acknowledged) != 3 {
		t.Fatalf("acknowledged = %v", steps[0].Acknowledged)
	}

	if !f.profile(iccidB).Enabled {
		t.Fatal("package not applied")
	}

	data := eim.provided[1].Result.IpaEuiccDataResponse
	if data == nil || data.Data == nil {
		t.Fatalf("second ProvideEimPackageResult = %+v", eim.provided[1])
	}

	got := data.Data

	switch {
	case got.AssociationToken == nil || *got.AssociationToken != *f.token:
		t.Fatalf("associationToken = %v", got.AssociationToken)
	case got.IpaCapabilities == nil || got.IpaCapabilities.IpaFeatures.At(rspasn1.IpaFeatureDirectRspServerCommunication) != 1:
		t.Fatalf("ipaCapabilities = %+v", got.IpaCapabilities)
	case got.Notifications == nil || len(got.Notifications) != 0:
		t.Fatalf("notifications after acknowledgement = %d", len(got.Notifications))
	case got.EUICCInfo1 == nil || got.EUICCInfo2 == nil || got.EUICCCertificate == nil || got.EUMCertificate != nil:
		t.Fatalf("eUICC data = %+v", got)
	case !iotInfo2(t, got.EUICCInfo2):
		t.Fatalf("euiccInfo2 lacks the SGP.32 fields: %x", got.EUICCInfo2)
	case got.DefaultSmdpAddress != nil || got.EuiccPackageResults != nil:
		t.Fatalf("unrequested or absent data present = %+v", got)
	case len(got.EimTransactionID) != 1 || got.EimTransactionID[0] != 7:
		t.Fatalf("eimTransactionId = %x", got.EimTransactionID)
	}

	if rest := f.u.EuiccPackageResults(nil); len(rest) != 0 {
		t.Fatalf("acknowledged result still stored: %+v", rest)
	}
}

func TestIPAdEcoPackageWithoutAcknowledgement(t *testing.T) {
	f := newFixture(t, false)

	pkg, err := rspasn1.DecodeEuiccPackageRequest(f.sign(f.signedPackage(nil, []rspasn1.Eco{{ListEim: true}}), f.eimKey, nil))
	if err != nil {
		t.Fatal(err)
	}

	eim := &fakeEim{t: t, queue: []rspasn1.GetEimPackageResponse{{EuiccPackageRequest: pkg}}}
	srv := httptest.NewServer(eim)

	defer srv.Close()

	d := &IPAd{EUICC: f.u, URL: srv.URL, HTTP: srv.Client()}

	step, err := d.Poll(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if step.Outcome != OutcomeEuiccPackage || eim.provided[0].Result.EuiccPackageResult == nil || step.Acknowledged != nil {
		t.Fatalf("step = %+v, provided %+v", step, eim.provided[0])
	}

	if len(f.u.EuiccPackageResults(nil)) != 1 {
		t.Fatal("unacknowledged result was removed")
	}
}

func TestIPAdErrors(t *testing.T) {
	f := newFixture(t, false)

	code := rspasn1.EimPackageErrorEIDNotFound
	eim := &fakeEim{t: t, queue: []rspasn1.GetEimPackageResponse{
		{ProfileDownloadTriggerRequest: &rspasn1.ProfileDownloadTriggerRequest{ProfileDownloadData: &rspasn1.ProfileDownloadData{ContactDefaultSmdp: true}}},
		{Error: &code},
	}}

	srv := httptest.NewServer(eim)
	defer srv.Close()

	d := &IPAd{EUICC: f.u, URL: srv.URL, HTTP: srv.Client()}

	if _, err := d.Poll(t.Context()); !errors.Is(err, ErrProfileDownloadNotSupported) {
		t.Fatalf("Poll = %v, want ErrProfileDownloadNotSupported", err)
	}

	var pkgErr *EimPackageError
	if _, err := d.Poll(t.Context()); !errors.As(err, &pkgErr) || pkgErr.Code != code {
		t.Fatalf("Poll = %v, want eidNotFound", err)
	}
}

func TestIPAdEimURL(t *testing.T) {
	f := newFixture(t, false)
	d := &IPAd{EUICC: f.u}

	if _, err := d.baseURL(); !errors.Is(err, ErrNoEim) {
		t.Fatalf("baseURL without FQDN = %v", err)
	}

	f.u.st.eims[0].config.EimFQDN = ptr("eim.example.com:8443")

	if got, err := d.baseURL(); err != nil || got != "https://eim.example.com:8443" {
		t.Fatalf("baseURL = %q, %v", got, err)
	}
}

func TestIpaEuiccDataErrors(t *testing.T) {
	f := newFixture(t, false)
	d := &IPAd{EUICC: f.u}

	if r := d.IpaEuiccData(&rspasn1.IpaEuiccDataRequest{TagList: []byte{0xBF}}); r.Error == nil || r.Error.ErrorCode != rspasn1.IpaEuiccDataErrorIncorrectTagList {
		t.Fatalf("bad tag list = %+v", r)
	}

	if r := d.IpaEuiccData(&rspasn1.IpaEuiccDataRequest{TagList: []byte{0xA6}, EUICCCIPKIDToBeUsed: []byte{9}}); r.Error == nil ||
		r.Error.ErrorCode != rspasn1.IpaEuiccDataErrorEUICCCIPKIDNotFound {
		t.Fatalf("unknown CI = %+v", r)
	}

	if r := d.IpaEuiccData(&rspasn1.IpaEuiccDataRequest{TagList: []byte{0xA6, 0x84}, EUICCCIPKIDToBeUsed: ciSKI[:2]}); r.Data == nil ||
		r.Data.EUICCCertificate == nil || r.Data.AssociationToken != nil {
		t.Fatalf("truncated CI = %+v", r)
	}

	f.u.st.profiles[0].EcallIndication = true

	if r := d.IpaEuiccData(&rspasn1.IpaEuiccDataRequest{TagList: []byte{0xA6}}); r.Error == nil || r.Error.ErrorCode != rspasn1.IpaEuiccDataErrorEcallActive {
		t.Fatalf("ecall = %+v", r)
	}
}

func iotInfo2(t *testing.T, der []byte) bool {
	t.Helper()

	info, err := rspasn1.DecodeEUICCInfo2(der)
	if err != nil {
		t.Fatal(err)
	}

	return info.IpaMode != nil && *info.IpaMode == rspasn1.IpaModeIPAd && info.IoTSpecificInfo != nil && len(info.IoTSpecificInfo.IoTVersions) == 1
}
