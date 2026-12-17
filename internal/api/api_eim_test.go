package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"golang.org/x/crypto/bcrypt"
)

const (
	eimPKIData    = "../pki/testdata/variant_o/"
	testEimID     = "eim.example.com"
	testEID       = "89049032123451234512345678900001"
	otherEID      = "89049032123451234512345678901299"
	eimICCID      = "8901000000000000001"
	eimOtherICCID = "8901000000000000002"
	testESipa     = "0.0.0.0:5051"
	eimRegisterB  = `{"eid": "` + testEID + `"}`
)

type eimTestAPI struct {
	*testAPI
	core     *eim.EIM
	key      *ecdsa.PrivateKey
	cis      *pki.Store
	ci       *x509.Certificate
	certEID  string
	euiccPEM string
	eumPEM   string
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newEIMTestAPI(t *testing.T) *eimTestAPI {
	t.Helper()

	path := filepath.Join(t.TempDir(), "eim.db")

	store, err := db.EIM.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })
	dbtest.Unlock(t, store)

	e := &eimTestAPI{testAPI: &testAPI{store: store, path: path, now: testNow}, cis: pki.NewStore()}

	cis, err := e.cis.LoadFile(eimPKIData + "CERT_CI_SIG_NIST.pem")
	if err != nil {
		t.Fatal(err)
	}

	e.ci = cis[0].Certificate

	if e.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}

	euiccDER, eumDER := readFile(t, eimPKIData+"CERT_EUICC_SIG_NIST.der"), readFile(t, eimPKIData+"CERT_EUM_SIG_NIST.der")

	chain, err := e.cis.VerifyEUICCChain(euiccDER, eumDER, e.ci.SubjectKeyId, []pki.Variant{pki.VariantO}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	e.certEID, e.euiccPEM, e.eumPEM = chain.EID, certPEM(euiccDER), certPEM(eumDER)
	e.core = eim.New(eim.Config{ID: testEimID, DB: store, Signer: e.key, CIs: e.cis})

	cfg := api.Config{
		Auth: store, OIDC: testOIDC(t, store), OIDCCookieKey: func() []byte { return []byte("fedcba9876543210fedcba9876543210") },
		AuditLogs: store, JWTSecret: func() []byte { return testJWTSecret }, BcryptCost: bcrypt.MinCost,
		Now: func() time.Time { return e.now }, Logger: slog.New(slog.NewJSONHandler(&e.logs, nil)),
		Product: api.EIM(api.EIMConfig{
			Core: e.core, Store: store, Identity: config.EIM{ID: testEimID, IDType: config.EimIDTypeFQDN}, ESipaAddress: testESipa,
			PublicKey: &e.key.PublicKey,
		}),
	}

	e.handler = api.NewHandler(cfg)
	e.token = initialize(t, e.handler)

	return e
}

func jsonBody(t *testing.T, v any) string {
	t.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func (e *eimTestAPI) register(t *testing.T, body string) api.EUICC {
	t.Helper()

	code, result, msg := e.do(t, http.MethodPost, "/api/v1/euiccs", body)
	if code != http.StatusCreated {
		t.Fatalf("register = %d %q", code, msg)
	}

	return decode[api.EUICC](t, result)
}

func (e *eimTestAPI) queue(t *testing.T, eid, kind, body string) api.EimPackage {
	t.Helper()

	code, result, msg := e.do(t, http.MethodPost, "/api/v1/euiccs/"+eid+"/"+kind, body)
	if code != http.StatusCreated {
		t.Fatalf("queue %s = %d %q", kind, code, msg)
	}

	return decode[api.EimPackage](t, result)
}

func TestEIMRegisterEUICC(t *testing.T) {
	e := newEIMTestAPI(t)

	got := e.register(t, `{"eid": "`+testEID+`", "counter_value": 5}`)
	if got.EID != testEID || got.CounterValue != 5 || got.MaxCounterValue != db.DefaultMaxCounterValue || got.EUICCCertificate != "" ||
		got.CreatedAt == "" || got.LastSeenAt != "" {
		t.Fatalf("registered = %+v", got)
	}

	if events := e.auditEvents(t, "register_euicc"); len(events) != 1 ||
		events[0] != testAdmin+": eUICC "+testEID+" registered: counter value 5, without certificates" {
		t.Fatalf("audit = %v", events)
	}

	withCerts := e.register(t, jsonBody(t, map[string]any{
		"eid": e.certEID, "euicc_certificate": e.euiccPEM, "eum_certificate": e.eumPEM,
	}))
	if withCerts.EUICCCertificate != e.euiccPEM || withCerts.EUMCertificate != e.eumPEM {
		t.Fatalf("registered with certificates = %+v", withCerts)
	}

	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"duplicate":          {eimRegisterB, http.StatusConflict},
		"short EID":          {`{"eid": "8904"}`, http.StatusBadRequest},
		"hex EID":            {`{"eid": "8904903212345123451234567890123A"}`, http.StatusBadRequest},
		"negative counter":   {`{"eid": "` + otherEID + `", "counter_value": -1}`, http.StatusBadRequest},
		"counter at the max": {`{"eid": "` + otherEID + `", "counter_value": 8388607}`, http.StatusBadRequest},
		"unknown field":      {`{"eid": "` + otherEID + `", "tag": "x"}`, http.StatusBadRequest},
		"not PEM":            {`{"eid": "` + otherEID + `", "euicc_certificate": "abc", "eum_certificate": "abc"}`, http.StatusBadRequest},
		"eUICC cert only":    {jsonBody(t, map[string]any{"eid": otherEID, "euicc_certificate": e.euiccPEM}), http.StatusBadRequest},
		"swapped":            {jsonBody(t, map[string]any{"eid": otherEID, "euicc_certificate": e.eumPEM, "eum_certificate": e.euiccPEM}), http.StatusBadRequest},
		"certificates of another EID": {jsonBody(t, map[string]any{
			"eid": otherEID, "euicc_certificate": e.euiccPEM, "eum_certificate": e.eumPEM,
		}), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, msg := e.do(t, http.MethodPost, "/api/v1/euiccs", tc.body); code != tc.code {
				t.Fatalf("POST = %d %q, want %d", code, msg, tc.code)
			}
		})
	}

	if events := e.auditEvents(t, "register_euicc"); len(events) != 2 {
		t.Fatalf("audit after refusals = %v", events)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)
	if code, _, _ := e.doAs(t, readOnly, http.MethodPost, "/api/v1/euiccs", `{"eid": "`+otherEID+`"}`); code != http.StatusForbidden {
		t.Fatalf("read-only register = %d", code)
	}
}

func TestEIMListAndGetEUICCs(t *testing.T) {
	e := newEIMTestAPI(t)

	for _, eid := range []string{testEID, otherEID, "89049032000000000000000000000001"} {
		e.register(t, `{"eid": "`+eid+`"}`)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)

	code, result, _ := e.doAs(t, readOnly, http.MethodGet, "/api/v1/euiccs?eid=890490321234&per_page=1", "")

	list := decode[api.ListEUICCsResponse](t, result)
	if code != http.StatusOK || list.TotalCount != 2 || len(list.Items) != 1 || list.Items[0].EID != testEID || list.PerPage != 1 {
		t.Fatalf("list = %d %+v", code, list)
	}

	code, result, _ = e.do(t, http.MethodGet, "/api/v1/euiccs?page=2&per_page=2", "")

	list = decode[api.ListEUICCsResponse](t, result)
	if code != http.StatusOK || list.TotalCount != 3 || len(list.Items) != 1 || list.Items[0].EID != otherEID {
		t.Fatalf("page 2 = %d %+v", code, list)
	}

	for _, q := range []string{"eid=89x", "eid=" + strings.Repeat("1", 33), "per_page=0", "page=x"} {
		if code, _, _ := e.do(t, http.MethodGet, "/api/v1/euiccs?"+q, ""); code != http.StatusBadRequest {
			t.Errorf("list ?%s = %d", q, code)
		}
	}

	code, result, _ = e.doAs(t, readOnly, http.MethodGet, "/api/v1/euiccs/"+testEID, "")
	if got := decode[api.EUICC](t, result); code != http.StatusOK || got.EID != testEID {
		t.Fatalf("get = %d %+v", code, got)
	}

	for _, eid := range []string{"89049032123451234512345678900000", "abc"} {
		if code, _, _ := e.do(t, http.MethodGet, "/api/v1/euiccs/"+eid, ""); code != http.StatusNotFound {
			t.Errorf("get %s = %d", eid, code)
		}
	}
}

func TestEIMDeleteEUICC(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	p := e.queue(t, testEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)

	if code, _, msg := e.do(t, http.MethodDelete, "/api/v1/euiccs/"+testEID, ""); code != http.StatusConflict {
		t.Fatalf("delete with a queued package = %d %q", code, msg)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)
	if code, _, _ := e.doAs(t, readOnly, http.MethodDelete, "/api/v1/euiccs/"+testEID, ""); code != http.StatusForbidden {
		t.Fatalf("read-only delete = %d", code)
	}

	if err := e.core.Cancel(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}

	if code, _, msg := e.do(t, http.MethodDelete, "/api/v1/euiccs/"+testEID, ""); code != http.StatusOK {
		t.Fatalf("delete = %d %q", code, msg)
	}

	if events := e.auditEvents(t, "delete_euicc"); len(events) != 1 || events[0] != testAdmin+": eUICC "+testEID+" deleted" {
		t.Fatalf("audit = %v", events)
	}

	if code, _, _ := e.do(t, http.MethodDelete, "/api/v1/euiccs/"+testEID, ""); code != http.StatusNotFound {
		t.Fatalf("delete again = %d", code)
	}

	if code, _, _ := e.do(t, http.MethodGet, "/api/v1/packages/"+fmt.Sprint(p.ID), ""); code != http.StatusNotFound {
		t.Fatalf("package of a deleted eUICC = %d", code)
	}
}

func TestEIMQueuePSMOs(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	every := jsonBody(t, map[string]any{"psmos": []map[string]any{
		{"list_profile_info": map[string]any{"profile_class": "operational", "tags": "5A9F70"}},
		{"get_rat": map[string]any{}},
		{"configure_immediate_enable": map[string]any{"immediate_enable": true, "default_smdp_oid": "2.999.1", "default_smdp_address": "smdp.example.com"}},
		{"set_fallback_attribute": map[string]any{"iccid": eimICCID}},
		{"unset_fallback_attribute": map[string]any{}},
		{"set_default_dp_address": map[string]any{"address": "smdp.example.com"}},
		{"enable": map[string]any{"iccid": eimOtherICCID, "rollback": true}},
		{"disable": map[string]any{"iccid": eimICCID}},
		{"delete": map[string]any{"iccid": eimICCID}},
	}})

	p := e.queue(t, testEID, "psmos", every)
	if p.EID != testEID || p.Kind != "psmo" || p.State != "queued" || p.CounterValue == nil || *p.CounterValue != 1 ||
		p.CreatedBy != testAdmin || len(p.TransactionID) != 32 {
		t.Fatalf("queued = %+v", p)
	}

	if events := e.auditEvents(t, "queue_psmos"); len(events) != 1 || !strings.Contains(events[0], "PSMOs queued for eUICC "+testEID+
		": listProfileInfo, getRAT, configureImmediateEnable, setFallbackAttribute "+eimICCID) {
		t.Fatalf("audit = %v", events)
	}

	code, result, _ := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/packages/%d", p.ID), "")

	detail := decode[api.EimPackageDetail](t, result)
	if code != http.StatusOK || detail.ID != p.ID || len(detail.Results) != 0 {
		t.Fatalf("package = %d %+v", code, detail)
	}

	req, err := rspasn1.DecodeEuiccPackageRequest(detail.DER)
	if err != nil {
		t.Fatal(err)
	}

	psmos := req.Signed.Psmos
	if len(psmos) != 9 || psmos[6].Enable == nil || !psmos[6].Enable.RollbackFlag || req.Signed.CounterValue != 1 ||
		hex.EncodeToString(psmos[6].Enable.ICCID[:]) != "981000000000000000f2" || *psmos[0].ListProfileInfo.SearchProfileClass != 2 ||
		psmos[2].ConfigureImmediateEnable.DefaultSmdpOID.String() != "2.999.1" || *psmos[5].SetDefaultDpAddress != "smdp.example.com" {
		t.Fatalf("signed PSMOs = %+v", req.Signed)
	}

	for name, tc := range map[string]struct {
		eid, body string
		code      int
	}{
		"no PSMO":             {testEID, `{"psmos": []}`, http.StatusBadRequest},
		"two commands":        {testEID, `{"psmos": [{"get_rat": {}, "unset_fallback_attribute": {}}]}`, http.StatusBadRequest},
		"no command":          {testEID, `{"psmos": [{}]}`, http.StatusBadRequest},
		"bad ICCID":           {testEID, `{"psmos": [{"enable": {"iccid": "1234"}}]}`, http.StatusBadRequest},
		"unknown field":       {testEID, `{"psmos": [{"enable": {"iccid": "` + eimICCID + `", "x": 1}}]}`, http.StatusBadRequest},
		"two enables":         {testEID, `{"psmos": [{"enable": {"iccid": "` + eimICCID + `"}}, {"enable": {"iccid": "` + eimOtherICCID + `"}}]}`, http.StatusBadRequest},
		"list after enable":   {testEID, `{"psmos": [{"enable": {"iccid": "` + eimICCID + `"}}, {"list_profile_info": {}}]}`, http.StatusBadRequest},
		"two search criteria": {testEID, `{"psmos": [{"list_profile_info": {"iccid": "` + eimICCID + `", "profile_class": "test"}}]}`, http.StatusBadRequest},
		"bad class":           {testEID, `{"psmos": [{"list_profile_info": {"profile_class": "x"}}]}`, http.StatusBadRequest},
		"bad OID":             {testEID, `{"psmos": [{"configure_immediate_enable": {"default_smdp_oid": "x"}}]}`, http.StatusBadRequest},
		"empty address":       {testEID, `{"psmos": [{"set_default_dp_address": {"address": ""}}]}`, http.StatusBadRequest},
		"unknown eUICC":       {otherEID, `{"psmos": [{"get_rat": {}}]}`, http.StatusNotFound},
		"invalid EID":         {"abc", `{"psmos": [{"get_rat": {}}]}`, http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, msg := e.do(t, http.MethodPost, "/api/v1/euiccs/"+tc.eid+"/psmos", tc.body); code != tc.code {
				t.Fatalf("POST = %d %q, want %d", code, msg, tc.code)
			}
		})
	}

	if events := e.auditEvents(t, "queue_psmos"); len(events) != 1 {
		t.Fatalf("audit after refusals = %v", events)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)
	if code, _, _ := e.doAs(t, readOnly, http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", `{"psmos": [{"get_rat": {}}]}`); code != http.StatusForbidden {
		t.Fatalf("read-only queue = %d", code)
	}

	manager := e.userLogin(t, "nm@example.com", db.RoleNetworkManager)
	if code, _, msg := e.doAs(t, manager, http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", `{"psmos": [{"get_rat": {}}]}`); code != http.StatusCreated {
		t.Fatalf("network manager queue = %d %q", code, msg)
	}
}

func TestEIMCounterExhausted(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, `{"eid": "`+testEID+`", "counter_value": 8388606}`)
	e.queue(t, testEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)

	if code, _, msg := e.do(t, http.MethodPost, "/api/v1/euiccs/"+testEID+"/psmos", `{"psmos": [{"get_rat": {}}]}`); code != http.StatusConflict {
		t.Fatalf("queue past the max = %d %q", code, msg)
	}
}

func publicKeyPEM(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func TestEIMQueueECOs(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	other := publicKeyPEM(t)
	body := jsonBody(t, map[string]any{"ecos": []map[string]any{
		{"list_eim": map[string]any{}},
		{"add_eim": map[string]any{
			"eim_id": "eim2.example.com", "eim_id_type": "fqdn", "counter_value": 0, "association_token": true, "eim_public_key": other,
			"eim_supported_protocols": []string{"retrieve_https"}, "euicc_ci_pkid": "F54172BDF98A95D65CBEB88A38A1C11D800A85C3",
		}},
		{"update_eim": map[string]any{"eim_id": "eim3.example.com", "counter_value": 10}},
		{"delete_eim": map[string]any{"eim_id": "eim4.example.com"}},
	}})

	p := e.queue(t, testEID, "ecos", body)
	if p.Kind != "eco" || p.State != "queued" || *p.CounterValue != 1 {
		t.Fatalf("queued = %+v", p)
	}

	if events := e.auditEvents(t, "queue_ecos"); len(events) != 1 || !strings.HasSuffix(events[0],
		": listEim, addEim eim2.example.com, updateEim eim3.example.com, deleteEim eim4.example.com") {
		t.Fatalf("audit = %v", events)
	}

	_, result, _ := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/packages/%d", p.ID), "")

	req, err := rspasn1.DecodeEuiccPackageRequest(decode[api.EimPackageDetail](t, result).DER)
	if err != nil {
		t.Fatal(err)
	}

	if ecos := req.Signed.Ecos; len(ecos) != 4 || !ecos[0].ListEim || ecos[1].AddEim == nil || ecos[1].AddEim.AssociationToken == nil ||
		*ecos[1].AddEim.AssociationToken != rspasn1.RequestAssociationToken || len(ecos[1].AddEim.EUICCCIPKID) != 20 ||
		*ecos[3].DeleteEim != "eim4.example.com" {
		t.Fatalf("signed eCOs = %+v", ecos)
	}

	ownKey := publicKeyPEM(t)

	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"no eCO":             {`{"ecos": []}`, http.StatusBadRequest},
		"two commands":       {`{"ecos": [{"list_eim": {}, "delete_eim": {"eim_id": "x"}}]}`, http.StatusBadRequest},
		"bad key":            {`{"ecos": [{"add_eim": {"eim_id": "x", "eim_id_type": "fqdn", "counter_value": 0, "eim_public_key": "x"}}]}`, http.StatusBadRequest},
		"key and cert":       {jsonBody(t, map[string]any{"ecos": []map[string]any{{"add_eim": map[string]any{"eim_id": "x", "eim_public_key": other, "eim_certificate": e.euiccPEM}}}}), http.StatusBadRequest},
		"add without key":    {`{"ecos": [{"add_eim": {"eim_id": "x", "eim_id_type": "fqdn", "counter_value": 0}}]}`, http.StatusBadRequest},
		"bad id type":        {`{"ecos": [{"add_eim": {"eim_id": "x", "eim_id_type": "dns"}}]}`, http.StatusBadRequest},
		"bad protocol":       {`{"ecos": [{"update_eim": {"eim_id": "x", "eim_supported_protocols": ["smtp"]}}]}`, http.StatusBadRequest},
		"update own key":     {jsonBody(t, map[string]any{"ecos": []map[string]any{{"update_eim": map[string]any{"eim_id": testEimID, "eim_public_key": ownKey}}}}), http.StatusBadRequest},
		"update nothing":     {`{"ecos": [{"update_eim": {"eim_id": "x"}}]}`, http.StatusBadRequest},
		"delete empty eimId": {`{"ecos": [{"delete_eim": {"eim_id": ""}}]}`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, msg := e.do(t, http.MethodPost, "/api/v1/euiccs/"+testEID+"/ecos", tc.body); code != tc.code {
				t.Fatalf("POST = %d %q, want %d", code, msg, tc.code)
			}
		})
	}

	if code, _, _ := e.do(t, http.MethodPost, "/api/v1/euiccs/"+otherEID+"/ecos", `{"ecos": [{"list_eim": {}}]}`); code != http.StatusNotFound {
		t.Fatalf("unknown eUICC = %d", code)
	}

	for _, role := range []db.Role{db.RoleReadOnly, db.RoleNetworkManager} {
		token := e.userLogin(t, fmt.Sprintf("u%d@example.com", role), role)
		if code, _, _ := e.doAs(t, token, http.MethodPost, "/api/v1/euiccs/"+testEID+"/ecos", `{"ecos": [{"list_eim": {}}]}`); code != http.StatusForbidden {
			t.Fatalf("role %d queue eCO = %d", role, code)
		}
	}
}

func TestEIMListPackages(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)
	e.register(t, `{"eid": "`+otherEID+`"}`)

	first := e.queue(t, testEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)
	e.queue(t, testEID, "ecos", `{"ecos": [{"list_eim": {}}]}`)
	e.queue(t, otherEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)

	if err := e.core.Cancel(t.Context(), first.ID); err != nil {
		t.Fatal(err)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)

	for q, want := range map[string]int{
		"":                                 3,
		"eid=" + testEID:                   2,
		"eid=" + testEID + "&kind=psmo":    1,
		"state=cancelled":                  1,
		"state=queued&kind=psmo":           1,
		"kind=ipa_euicc_data":              0,
		"eid=" + testEID + "&state=queued": 1,
	} {
		code, result, msg := e.doAs(t, readOnly, http.MethodGet, "/api/v1/packages?"+q, "")

		list := decode[api.ListEimPackagesResponse](t, result)
		if code != http.StatusOK || list.TotalCount != want || len(list.Items) != want {
			t.Errorf("list ?%s = %d %q %+v, want %d", q, code, msg, list, want)
		}
	}

	_, result, _ := e.do(t, http.MethodGet, "/api/v1/packages?per_page=1", "")
	if list := decode[api.ListEimPackagesResponse](t, result); len(list.Items) != 1 || list.Items[0].EID != otherEID {
		t.Fatalf("newest first = %+v", list)
	}

	for _, q := range []string{"state=lost", "kind=x", "eid=123", "per_page=101"} {
		if code, _, _ := e.do(t, http.MethodGet, "/api/v1/packages?"+q, ""); code != http.StatusBadRequest {
			t.Errorf("list ?%s = %d", q, code)
		}
	}

	code, result, _ := e.doAs(t, readOnly, http.MethodGet, fmt.Sprintf("/api/v1/packages/%d", first.ID), "")
	if got := decode[api.EimPackageDetail](t, result); code != http.StatusOK || got.State != "cancelled" || got.CompletedAt == "" {
		t.Fatalf("get cancelled = %d %+v", code, got)
	}

	for _, id := range []string{"999", "x", "-1"} {
		if code, _, _ := e.do(t, http.MethodGet, "/api/v1/packages/"+id, ""); code != http.StatusNotFound {
			t.Errorf("get %s = %d", id, code)
		}
	}
}

func TestEIMIdentity(t *testing.T) {
	e := newEIMTestAPI(t)
	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)

	code, result, _ := e.doAs(t, readOnly, http.MethodGet, "/api/v1/eim", "")

	id := decode[api.EIMIdentity](t, result)
	if code != http.StatusOK || id.EimID != testEimID || id.EimIDType != "fqdn" || id.FQDN != testEimID || id.ESipaAddress != testESipa {
		t.Fatalf("identity = %d %+v", code, id)
	}

	block, _ := pem.Decode([]byte(id.PublicKey))
	if block == nil {
		t.Fatalf("public key = %q", id.PublicKey)
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil || !e.key.PublicKey.Equal(pub) {
		t.Fatalf("public key = %v, %v", pub, err)
	}
}

func TestEIMExportConfigurationData(t *testing.T) {
	e := newEIMTestAPI(t)
	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)

	code, result, msg := e.doAs(t, readOnly, http.MethodPost, "/api/v1/eim/configuration-data", jsonBody(t, map[string]any{
		"counter_value": 7, "association_token": true, "trusted_tls_certificate": e.euiccPEM, "euicc_ci_pkid": "0102",
	}))

	data := decode[api.ConfigurationData](t, result)
	if code != http.StatusOK || data.Hex != strings.ToUpper(hex.EncodeToString(data.DER)) {
		t.Fatalf("export = %d %q %+v", code, msg, data)
	}

	want, err := eim.ConfigurationData(eim.ConfigData{
		EIM: config.EIM{ID: testEimID, IDType: config.EimIDTypeFQDN}, PublicKey: &e.key.PublicKey, CounterValue: 7,
		AssociationToken: true, TLSCertificate: readFile(t, eimPKIData+"CERT_EUICC_SIG_NIST.der"), EUICCCIPKID: []byte{1, 2},
	})
	if err != nil {
		t.Fatal(err)
	}

	wantDER, err := want.Encode()
	if err != nil || string(wantDER) != string(data.DER) {
		t.Fatalf("export = %X, want %X (%v)", data.DER, wantDER, err)
	}

	_, result, _ = e.do(t, http.MethodPost, "/api/v1/eim/configuration-data", `{"add_initial_eim_request": true}`)

	req, err := rspasn1.DecodeAddInitialEimRequest(decode[api.ConfigurationData](t, result).DER)
	if err != nil || len(req.EimConfigurations) != 1 || req.EimConfigurations[0].EimID != testEimID {
		t.Fatalf("AddInitialEimRequest = %+v, %v", req, err)
	}

	for name, body := range map[string]string{
		"no body":       ``,
		"bad PEM":       `{"trusted_tls_certificate": "x"}`,
		"bad hex":       `{"euicc_ci_pkid": "zz"}`,
		"counter":       `{"counter_value": 8388608}`,
		"unknown field": `{"format": "hex"}`,
	} {
		if code, _, _ := e.do(t, http.MethodPost, "/api/v1/eim/configuration-data", body); code != http.StatusBadRequest {
			t.Errorf("%s = %d", name, code)
		}
	}

	if events := e.auditEvents(t, "export_config_data"); len(events) != 0 {
		t.Fatalf("export is audited: %v", events)
	}
}
