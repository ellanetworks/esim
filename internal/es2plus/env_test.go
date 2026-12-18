package es2plus_test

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/es2plus"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/labpki"
	"github.com/ellanetworks/esim/internal/logging/logtest"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	pkiData     = "../pki/testdata/"
	signerData  = "../signer/testdata/"
	smdpAddress = "smdp.lab.example"
	smdsAddress = "testrootsmds.example.com"
	requester   = "2.999.20"
	iccid1      = "89000123456789012341"
	iccid2      = "89000123456789012358"
	otherEID    = "89049032123451234512345678901332"
	mid1        = "MATCHING-ID-1"
	mid2        = "MATCHING-ID-2"
	cc          = "1234"
)

var smdsTime = time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return time.Now().Add(c.offset)
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.offset += d
}

type operator struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	client tls.Certificate
	server tls.Certificate
}

func newOperator(t *testing.T, name string) *operator {
	t.Helper()

	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	o := &operator{ca: ca, caKey: key}
	o.client = o.issue(t, name+" client", x509.ExtKeyUsageClientAuth)
	o.server = o.issue(t, name+" server", x509.ExtKeyUsageServerAuth)

	return o
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func (o *operator) issue(t *testing.T, cn string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()

	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, o.ca, &key.PublicKey, o.caKey)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func (o *operator) anchor() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: o.ca.Raw}))
}

type receiver struct {
	mu       sync.Mutex
	bodies   []map[string]any
	headers  []http.Header
	attempts []map[string]any
	failures int
	status   int
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)

	r.mu.Lock()
	defer r.mu.Unlock()

	var attempt map[string]any

	_ = json.Unmarshal(body, &attempt)
	r.attempts = append(r.attempts, attempt)

	if r.status != 0 {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(r.status)

		return
	}

	if r.failures > 0 {
		r.failures--

		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	var m map[string]any

	_ = json.Unmarshal(body, &m)

	m["path"] = req.URL.Path
	r.bodies = append(r.bodies, m)
	r.headers = append(r.headers, req.Header.Clone())

	w.WriteHeader(http.StatusNoContent)
}

func (r *receiver) received() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]map[string]any(nil), r.bodies...)
}

type smds struct {
	mu       sync.Mutex
	requests []map[string]any
	paths    []string
	answer   string
}

func (s *smds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	var m map[string]any

	_ = json.Unmarshal(body, &m)

	s.mu.Lock()
	s.requests = append(s.requests, m)
	s.paths = append(s.paths, r.URL.Path)
	answer := s.answer
	s.mu.Unlock()

	if answer == "" {
		answer = `{"header":{"functionExecutionStatus":{"status":"Executed-Success"}}}`
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, answer)
}

func (s *smds) calls() ([]string, []map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.paths...), append([]map[string]any(nil), s.requests...)
}

func (s *smds) waitCalls(t *testing.T, want int) ([]string, []map[string]any) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		paths, reqs := s.calls()
		if len(paths) >= want || time.Now().After(deadline) {
			return paths, reqs
		}

		time.Sleep(10 * time.Millisecond)
	}
}

type env struct {
	t           *testing.T
	db          *db.DB
	es2         *httptest.Server
	es9         *httptest.Server
	ci          *x509.Certificate
	store       *pki.Store
	eid         string
	euicc       []byte
	eum         []byte
	euiccSK     signer.Signer
	op          *operator
	receiver    *receiver
	smds        *smds
	calls       int
	smdsAddr    string
	receiverURL string
	rec         *logtest.Recorder
	clock       *clock
	metrics     *prometheus.Registry
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func newEnv(t *testing.T) *env {
	t.Helper()

	ctx := t.Context()
	dir := t.TempDir()
	now := time.Now()

	ci, err := pki.ParseCertificate(read(t, pkiData+"variant_o/CERT_CI_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := signer.LoadFile(pkiData + "variant_o/SK_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	set, err := labpki.Mint(labpki.Request{
		FQDN: smdpAddress, Organization: "Ella Test", SMDPOID: labpki.DefaultSMDPOID, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(0, 0, 30), CI: ci, CIKey: ciKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := set.Write(dir, false); err != nil {
		t.Fatal(err)
	}

	creds, err := es9plus.LoadCredentials([]string{pkiData + "variant_o/CERT_CI_SIG_NIST.pem"},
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

	database, err := db.Open(ctx, filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })

	dbtest.Unlock(t, database)

	e := &env{t: t, db: database, ci: ci, store: creds.CIs, op: newOperator(t, "operator"), receiver: &receiver{}, smds: &smds{}}

	e.startReceiver()
	e.startSMDS()

	rec := &logtest.Recorder{}
	e.rec = rec
	metrics := es2plus.NewMetrics()
	es12Metrics := es12.NewMetrics()
	e.metrics = prometheus.NewRegistry()
	e.metrics.MustRegister(metrics.Collectors()...)
	e.metrics.MustRegister(es12Metrics.Collectors()...)

	e.clock = &clock{}

	es2 := es2plus.New(es2plus.Config{
		DB: database, SMDPAddress: smdpAddress, SMDPOID: creds.SMDPOID.String(), Certificate: tlsCert, Logger: rec.Logger(),
		Now:     e.clock.Now,
		Metrics: metrics, Interval: 10 * time.Millisecond,
		SMDS: &es12.Client{
			Certificate: tlsCert, CIs: creds.CIs, RSPServerAddress: smdpAddress, RequesterID: creds.SMDPOID.String(),
			Now: func() time.Time { return smdsTime }, Metrics: es12Metrics, Timeout: 2 * time.Second,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer

				if address == smdsAddress+":443" {
					address = e.smdsAddr
				}

				return d.DialContext(ctx, network, address)
			},
		},
	})

	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		es2.Run(runCtx)
	}()

	t.Cleanup(func() {
		stop()
		<-done
	})

	e.es2 = httptest.NewUnstartedServer(es2.Handler())
	e.es2.TLS = es2.TLSConfig(runCtx, tlsCert)
	e.es2.StartTLS()
	t.Cleanup(e.es2.Close)

	e.es9 = httptest.NewUnstartedServer(es9plus.New(es9plus.Config{
		Address: smdpAddress, Credentials: creds, DB: database, Logger: rec.Logger(), ES2Plus: es2,
	}).Handler())
	e.es9.TLS = es9plus.TLSConfig(tlsCert)
	e.es9.StartTLS()
	t.Cleanup(e.es9.Close)

	e.euicc, e.eum = read(t, pkiData+"variant_o/CERT_EUICC_SIG_NIST.der"), read(t, pkiData+"variant_o/CERT_EUM_SIG_NIST.der")

	chain, err := creds.CIs.VerifyEUICCChain(e.euicc, e.eum, ci.SubjectKeyId, []pki.Variant{pki.VariantO}, now)
	if err != nil {
		t.Fatal(err)
	}

	e.eid = chain.EID

	if e.euiccSK, err = signer.LoadFile(signerData + "SK_EUICC_SIG_NIST.pem"); err != nil {
		t.Fatal(err)
	}

	if _, err := database.CreateProfileType(ctx, testType(), now); err != nil {
		t.Fatal(err)
	}

	e.createProfile(iccid1, "001010123456789")
	e.createProfile(iccid2, "001010123456790")

	if _, err := database.CreateES2PlusClient(ctx, db.ES2PlusClient{
		Name: "operator", FunctionRequesterIdentifier: requester, TrustAnchor: e.op.anchor(), NotificationURL: e.receiverURL,
	}, now); err != nil {
		t.Fatal(err)
	}

	return e
}

func (e *env) startReceiver() {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	srv := httptest.NewUnstartedServer(e.receiver)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{e.op.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	e.t.Cleanup(srv.Close)

	e.receiverURL = srv.URL
}

func (e *env) startSMDS() {
	key := loadKey(e.t, pkiData+"variant_o/SK_S_SM_DS_TLS_NIST.pem")

	srv := httptest.NewUnstartedServer(e.smds)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{read(e.t, pkiData+"variant_o/CERT_S_SM_DS_VARO_TLS_NIST.der")}, PrivateKey: key}},
		ClientAuth:   tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	e.t.Cleanup(srv.Close)

	e.smdsAddr = srv.Listener.Addr().String()
}

func loadKey(t *testing.T, path string) any {
	t.Helper()

	block, rest := pem.Decode(read(t, path))
	for block != nil && block.Type == "EC PARAMETERS" {
		block, rest = pem.Decode(rest)
	}

	if block == nil {
		t.Fatalf("%s: no PEM key", path)
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		key, err = x509.ParseECPrivateKey(block.Bytes)
	}

	if err != nil {
		t.Fatal(err)
	}

	return key
}

func testType() upp.Type {
	return upp.Type{
		Name: "lab", ISIM: true, SUCIScheme: upp.SUCINull, SPN: "Ella", SMSCAddress: "15550100",
		PIN:                  upp.PINPolicy{PIN1Enabled: false, PINAttempts: 3, PUKAttempts: 10},
		AllowFieldTestEUICCs: true,
		Metadata:             upp.Metadata{ServiceProviderName: "Ella", ProfileName: "lab", Notifications: upp.DefaultNotifications(smdpAddress)},
	}
}

func (e *env) createProfile(iccid, imsi string) {
	ki, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	copy(ki[len(ki)-4:], iccid[len(iccid)-4:])

	opc, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f00")
	s := upp.Subscriber{ICCID: iccid, IMSI: imsi, MNCLength: 2, Ki: ki, OPc: opc, MSISDN: "15551234", PIN1: "0000", PUK1: "12345678"}

	res, err := upp.Build(testType(), s)
	if err != nil {
		e.t.Fatal(err)
	}

	if _, err := e.db.CreateProfile(e.t.Context(), db.NewProfile{
		Profile: db.Profile{ProfileType: "lab", ICCID: iccid, IMSI: imsi, MNCLength: 2, MSISDN: s.MSISDN, ISIM: true},
		Ki:      ki, OPc: opc, UPP: res.Package.Encode(),
		Codes: db.ProfileCodes{PIN1: s.PIN1, PUK1: s.PUK1, PIN2: res.PIN2, PUK2: res.PUK2, ADM1: res.ADM1},
	}, time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) operatorClient(cert tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
	}}}
}

type response map[string]any

func (r response) status() (string, string, string) {
	header, _ := r["header"].(map[string]any)
	st, _ := header["functionExecutionStatus"].(map[string]any)
	data, _ := st["statusCodeData"].(map[string]any)
	status, _ := st["status"].(string)
	subject, _ := data["subjectCode"].(string)
	reason, _ := data["reasonCode"].(string)

	return status, subject, reason
}

func (e *env) callAs(client *http.Client, req, function string, body map[string]any) response {
	e.t.Helper()

	if _, ok := body["header"]; !ok {
		e.calls++
		body["header"] = map[string]any{"functionRequesterIdentifier": req, "functionCallIdentifier": fmt.Sprintf("call-%s-%d", function,
			e.calls)}
	}

	raw, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}

	r, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.es2.URL+"/gsma/rsp2/es2plus/"+function, bytes.NewReader(raw))
	if err != nil {
		e.t.Fatal(err)
	}

	r.Header.Set("X-Admin-Protocol", "gsma/rsp/v2.5.0")
	r.Header.Set("Content-Type", "application/json;charset=UTF-8")

	resp, err := client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Admin-Protocol") != "gsma/rsp/v2.7.0" {
		e.t.Fatalf("%s: HTTP %d, protocol %q", function, resp.StatusCode, resp.Header.Get("X-Admin-Protocol"))
	}

	var out response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatal(err)
	}

	return out
}

func (e *env) call(function string, body map[string]any) response {
	e.t.Helper()

	return e.callAs(e.operatorClient(e.op.client), requester, function, body)
}

func (e *env) ok(function string, body map[string]any) response {
	e.t.Helper()

	r := e.call(function, body)
	if st, subject, reason := r.status(); st != "Executed-Success" {
		e.t.Fatalf("%s = %s %s/%s", function, st, subject, reason)
	}

	return r
}

func (e *env) fails(function string, body map[string]any, subject, reason string) {
	e.t.Helper()

	r := e.call(function, body)

	st, gotSubject, gotReason := r.status()
	if st != "Failed" || (subject != "" && (gotSubject != subject || gotReason != reason)) {
		e.t.Fatalf("%s = %s %s/%s, want Failed %s/%s", function, st, gotSubject, gotReason, subject, reason)
	}
}

func (e *env) lpa() *euiccsim.LPA {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	return &euiccsim.LPA{
		BaseURL: e.es9.URL,
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS12,
		}}},
		Binding: euiccsim.BindingJSON,
		EUICC: &euiccsim.EUICC{
			EID: e.eid, Certificate: e.euicc, EUM: e.eum, Key: e.euiccSK, CIs: e.store, CISKI: e.ci.SubjectKeyId,
			FreeMemory: 64 << 10, SVN: rspasn1.VersionType{2, 2, 0}, Capability: euiccsim.Capabilities(1, 2, 4, 8),
		},
	}
}

func (e *env) download(mid string) {
	e.t.Helper()

	res, f, err := e.lpa().Download(e.t.Context(), "LPA:1$"+smdpAddress+"$"+mid, cc)
	if err != nil || f != nil {
		e.t.Fatalf("Download: %v %v", f, err)
	}

	if res.ICCID != iccid1 {
		e.t.Fatalf("downloaded ICCID = %s", res.ICCID)
	}

	if s := e.state(); s != db.StateInstalled {
		e.t.Fatalf("state = %s, want installed", s)
	}
}

func (e *env) state() db.ProfileState {
	e.t.Helper()

	p, err := e.db.GetProfile(e.t.Context(), iccid1)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.State
}

func (e *env) notifications(want int) []map[string]any {
	e.t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		got := e.receiver.received()
		if len(got) >= want || time.Now().After(deadline) {
			if len(got) != want {
				e.t.Fatalf("received %d notifications, want %d: %v", len(got), want, got)
			}

			return got
		}

		time.Sleep(10 * time.Millisecond)
	}
}

func (e *env) endUserRejection() {
	e.t.Helper()

	l := e.lpa()
	ctx := e.t.Context()

	s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
	if f != nil || err != nil {
		e.t.Fatal(f, err)
	}

	if f, err := l.AuthenticateClient(ctx, s, mid1); f != nil || err != nil {
		e.t.Fatal(f, err)
	}

	if f, err := l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection); f != nil || err != nil {
		e.t.Fatal(f, err)
	}
}
