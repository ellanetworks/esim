package esipa_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/eim/esipa"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const testEID = "89049032123451234512345678901235"

type fakeCore struct {
	get          *rspasn1.GetEimPackageRequest
	provided     *rspasn1.ProvideEimPackageResult
	response     *rspasn1.GetEimPackageResponse
	initiate     *rspasn1.InitiateAuthenticationResponseEsipa
	authenticate *rspasn1.AuthenticateClientResponseEsipa
	relayed      *eim.RelayedStatus
}

func (f *fakeCore) GetEimPackage(_ context.Context, r *rspasn1.GetEimPackageRequest) (*rspasn1.GetEimPackageResponse, error) {
	f.get = r
	return f.response, nil
}

func (f *fakeCore) ProvideEimPackageResult(_ context.Context, r *rspasn1.ProvideEimPackageResult) (*rspasn1.ProvideEimPackageResultResponse, error) {
	f.provided = r
	return &rspasn1.ProvideEimPackageResultResponse{EimAcknowledgements: &rspasn1.EimAcknowledgements{SeqNumbers: []int64{5}}}, nil
}

func (f *fakeCore) InitiateAuthentication(context.Context, *rspasn1.InitiateAuthenticationRequestEsipa) (*rspasn1.InitiateAuthenticationResponseEsipa, *eim.RelayedStatus, error) {
	if f.initiate != nil {
		return f.initiate, nil, nil
	}

	return &rspasn1.InitiateAuthenticationResponseEsipa{Error: rspasn1.InitiateAuthenticationErrorInvalidEimTransactionID}, nil, nil
}

func (f *fakeCore) AuthenticateClient(context.Context, *rspasn1.AuthenticateClientRequestEsipa) (*rspasn1.AuthenticateClientResponseEsipa, *eim.RelayedStatus, error) {
	if f.authenticate != nil {
		return f.authenticate, nil, nil
	}

	code := rspasn1.AuthenticateClientErrorPPRNotAllowed

	return &rspasn1.AuthenticateClientResponseEsipa{Error: &code}, f.relayed, nil
}

func (f *fakeCore) GetBoundProfilePackage(context.Context, *rspasn1.GetBoundProfilePackageRequestEsipa) (*rspasn1.GetBoundProfilePackageResponseEsipa, *eim.RelayedStatus, error) {
	return &rspasn1.GetBoundProfilePackageResponseEsipa{Error: rspasn1.GetBoundProfilePackageErrorMetadataMismatch}, nil, nil
}

func (f *fakeCore) CancelSession(context.Context, *rspasn1.CancelSessionRequestEsipa) (*rspasn1.CancelSessionResponseEsipa, *eim.RelayedStatus, error) {
	return &rspasn1.CancelSessionResponseEsipa{Ok: true}, nil, nil
}

func (f *fakeCore) HandleNotification(_ context.Context, r *rspasn1.HandleNotificationEsipa) error {
	f.provided = r.ProvideEimPackageResult
	return nil
}

func eid(t *testing.T) rspasn1.Octet16 {
	t.Helper()

	var out rspasn1.Octet16

	for i := range out {
		out[i] = (testEID[2*i]-'0')<<4 | (testEID[2*i+1] - '0')
	}

	return out
}

func post(t *testing.T, h http.Handler, path, contentType string, body []byte, protocol string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)

	if protocol != "" {
		req.Header.Set("X-Admin-Protocol", protocol)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return rec
}

func encode(t *testing.T, msg *rspasn1.EsipaMessageFromIpaToEim) []byte {
	t.Helper()

	der, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func decode(t *testing.T, resp *httptest.ResponseRecorder) *rspasn1.EsipaMessageFromEimToIpa {
	t.Helper()

	body := resp.Body.Bytes()

	if resp.Code != http.StatusOK || resp.Header().Get("Content-Type") != esipa.ContentTypeASN1 ||
		resp.Header().Get("X-Admin-Protocol") != esipa.AdminProtocol {
		t.Fatalf("HTTP %d, headers %v: %s", resp.Code, resp.Header(), body)
	}

	msg, err := rspasn1.DecodeEsipaMessageFromEimToIpa(body)
	if err != nil {
		t.Fatal(err)
	}

	return msg
}

func TestHeaders(t *testing.T) {
	t.Parallel()

	h := esipa.New(esipa.Config{Core: &fakeCore{}}).Handler()
	body := encode(t, &rspasn1.EsipaMessageFromIpaToEim{GetEimPackage: &rspasn1.GetEimPackageRequest{EID: eid(t)}})

	for _, tc := range []struct {
		name, contentType, protocol string
		status                      int
	}{
		{"no protocol", esipa.ContentTypeASN1, "", http.StatusBadRequest},
		{"not an admin protocol", esipa.ContentTypeASN1, "gsma/rsp/2.5", http.StatusBadRequest},
		{"wrong content type", "application/json", esipa.AdminProtocol, http.StatusUnsupportedMediaType},
		{"malformed", esipa.ContentTypeASN1, esipa.AdminProtocol, http.StatusBadRequest},
	} {
		b := body
		if tc.name == "malformed" {
			b = []byte{0x30, 0x01}
		}

		if resp := post(t, h, esipa.PathASN1, tc.contentType, b, tc.protocol); resp.Code != tc.status {
			t.Errorf("%s: HTTP %d, want %d", tc.name, resp.Code, tc.status)
		}
	}
}

func TestASN1(t *testing.T) {
	t.Parallel()

	noPackage := rspasn1.EimPackageErrorNoEimPackageAvailable
	core := &fakeCore{response: &rspasn1.GetEimPackageResponse{Error: &noPackage}}
	h := esipa.New(esipa.Config{Core: core}).Handler()
	id := eid(t)

	msg := decode(t, post(t, h, esipa.PathASN1, esipa.ContentTypeASN1,
		encode(t, &rspasn1.EsipaMessageFromIpaToEim{GetEimPackage: &rspasn1.GetEimPackageRequest{EID: id}}), "gsma/rsp/v1.2.0"))
	if msg.GetEimPackage == nil || *msg.GetEimPackage.Error != noPackage || core.get.EID != id {
		t.Fatalf("GetEimPackage: %+v", msg)
	}

	msg = decode(t, post(t, h, esipa.PathASN1, esipa.ContentTypeASN1,
		encode(t, &rspasn1.EsipaMessageFromIpaToEim{GetEimPackage: &rspasn1.GetEimPackageRequest{EID: id}}), "gsma/rsp/v2.1.0"))
	if msg.GetEimPackage == nil || *msg.GetEimPackage.Error != noPackage {
		t.Fatalf("GetEimPackage with the SGP.33-3 X-Admin-Protocol: %+v", msg)
	}

	result := rspasn1.EimPackageResult{ResponseError: &rspasn1.EimPackageResultResponseError{ErrorCode: 127}}

	msg = decode(t, post(t, h, esipa.PathASN1, esipa.ContentTypeASN1, encode(t, &rspasn1.EsipaMessageFromIpaToEim{
		ProvideEimPackageResult: &rspasn1.ProvideEimPackageResult{EID: &id, Result: result},
	}), esipa.AdminProtocol))
	if msg.ProvideEimPackageResult == nil || msg.ProvideEimPackageResult.EimAcknowledgements.SeqNumbers[0] != 5 {
		t.Fatalf("ProvideEimPackageResult: %+v", msg)
	}

	resp := post(t, h, esipa.PathASN1, esipa.ContentTypeASN1, encode(t, &rspasn1.EsipaMessageFromIpaToEim{
		HandleNotification: &rspasn1.HandleNotificationEsipa{ProvideEimPackageResult: &rspasn1.ProvideEimPackageResult{EID: &id, Result: result}},
	}), esipa.AdminProtocol)
	if resp.Code != http.StatusNoContent || core.provided == nil {
		t.Fatalf("HandleNotification: HTTP %d", resp.Code)
	}

	msg = decode(t, post(t, h, esipa.PathASN1, esipa.ContentTypeASN1, encode(t, &rspasn1.EsipaMessageFromIpaToEim{
		InitiateAuthentication: &rspasn1.InitiateAuthenticationRequestEsipa{EUICCChallenge: id},
	}), esipa.AdminProtocol))
	if msg.InitiateAuthentication == nil || msg.InitiateAuthentication.Error != rspasn1.InitiateAuthenticationErrorInvalidEimTransactionID {
		t.Fatalf("InitiateAuthentication: %+v", msg)
	}
}

func postJSON(t *testing.T, h http.Handler, function string, in any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()

	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}

	resp := post(t, h, esipa.PathJSON+function, esipa.ContentTypeJSON, body, esipa.AdminProtocol)

	var out map[string]any

	if resp.Code == http.StatusOK {
		if resp.Header().Get("Content-Type") != esipa.ContentTypeJSON {
			t.Fatalf("Content-Type %q", resp.Header().Get("Content-Type"))
		}

		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
	}

	return resp, out
}

func status(out map[string]any) (string, string) {
	st := out["header"].(map[string]any)["functionExecutionStatus"].(map[string]any)

	data, _ := st["statusCodeData"].(map[string]any)
	if data == nil {
		return st["status"].(string), ""
	}

	return st["status"].(string), data["subjectCode"].(string) + "/" + data["reasonCode"].(string)
}

func TestJSON(t *testing.T) {
	t.Parallel()

	tx := rspasn1.TransactionID{1, 2, 3}
	core := &fakeCore{response: &rspasn1.GetEimPackageResponse{IpaEuiccDataRequest: &rspasn1.IpaEuiccDataRequest{
		TagList: []byte{0x84}, EimTransactionID: tx,
	}}}
	h := esipa.New(esipa.Config{Core: core}).Handler()

	resp, out := postJSON(t, h, "getEimPackage", map[string]any{"eidValue": testEID, "notifyStateChange": true, "stateChangeCause": 1})
	if resp.Code != http.StatusOK || core.get.EID != eid(t) || !core.get.NotifyStateChange {
		t.Fatalf("getEimPackage: HTTP %d, %+v", resp.Code, core.get)
	}

	if st, _ := status(out); st != "Executed-Success" {
		t.Fatalf("status %s", st)
	}

	der, err := base64.StdEncoding.DecodeString(out["ipaEuiccDataRequest"].(string))
	if err != nil {
		t.Fatal(err)
	}

	if req, err := rspasn1.DecodeIpaEuiccDataRequest(der); err != nil || !bytes.Equal(req.EimTransactionID, tx) {
		t.Fatalf("ipaEuiccDataRequest: %+v, %v", req, err)
	}

	for _, tc := range []struct{ eid, code string }{{"", "8.1.1/2.2"}, {"8904903212345123451234567890123A", "8.1.1/2.1"}} {
		_, out := postJSON(t, h, "getEimPackage", map[string]any{"eidValue": tc.eid})
		if st, code := status(out); st != "Failed" || code != tc.code {
			t.Errorf("eidValue %q: %s %s", tc.eid, st, code)
		}
	}

	unknown := rspasn1.EimPackageErrorEIDNotFound
	core.response = &rspasn1.GetEimPackageResponse{Error: &unknown}

	if _, out := postJSON(t, h, "getEimPackage", map[string]any{"eidValue": testEID}); out["eimPackageError"] != float64(unknown) {
		t.Fatalf("unknown EID: %v", out)
	} else if _, code := status(out); code != "8.1.1/3.9" {
		t.Fatalf("unknown EID status %s", code)
	}

	result, err := (&rspasn1.EimPackageResult{ResponseError: &rspasn1.EimPackageResultResponseError{EimTransactionID: tx, ErrorCode: 127}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	_, out = postJSON(t, h, "provideEimPackageResult", map[string]any{"eidValue": testEID, "eimPackageResult": result})
	if core.provided == nil || core.provided.EID == nil || core.provided.Result.ResponseError == nil {
		t.Fatalf("provideEimPackageResult: %+v", core.provided)
	}

	if acks, err := base64.StdEncoding.DecodeString(out["eimAcknowledgements"].(string)); err != nil || !bytes.Equal(acks, []byte{0xBF, 0x53, 0x03, 0x80, 0x01, 0x05}) {
		t.Fatalf("eimAcknowledgements % X, %v", acks, err)
	}

	core.provided = nil

	provide, err := (&rspasn1.ProvideEimPackageResult{Result: rspasn1.EimPackageResult{
		ResponseError: &rspasn1.EimPackageResultResponseError{ErrorCode: 127},
	}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	if resp, _ := postJSON(t, h, "handleNotification", map[string]any{"provideEimPackageResult": provide}); resp.Code != http.StatusNoContent ||
		core.provided == nil {
		t.Fatalf("handleNotification: HTTP %d", resp.Code)
	}

	for function, want := range map[string]int{
		"initiateAuthentication": http.StatusBadRequest, "transferEimPackage": http.StatusNotImplemented, "unknown": http.StatusNotFound,
	} {
		if resp, _ := postJSON(t, h, function, map[string]any{}); resp.Code != want {
			t.Errorf("%s: HTTP %d, want %d", function, resp.Code, want)
		}
	}

	for function, tc := range map[string]struct {
		body    map[string]any
		code    int
		subject string
		reason  string
	}{
		"initiateAuthentication": {map[string]any{"euiccChallenge": make([]byte, 16), "eimTransactionId": "0A0B"}, http.StatusOK, "8.31.2", "3.10"},
		"authenticateClient":     {map[string]any{"transactionId": "0A0B", "authenticateServerResponse": []byte{1}}, http.StatusOK, "8.2.8", "1.2"},
		"getBoundProfilePackage": {map[string]any{"transactionId": "0A0B", "prepareDownloadResponse": []byte{1}}, http.StatusOK, "8.2.9", "3.11"},
		"cancelSession":          {map[string]any{"transactionId": "0A0B", "cancelSessionResponse": []byte{1}}, http.StatusOK, "", ""},
	} {
		resp, out := postJSON(t, h, function, tc.body)
		if resp.Code != tc.code {
			t.Errorf("%s: HTTP %d, want %d", function, resp.Code, tc.code)
			continue
		}

		header, _ := out["header"].(map[string]any)
		status, _ := header["functionExecutionStatus"].(map[string]any)
		data, _ := status["statusCodeData"].(map[string]any)

		if tc.subject == "" {
			if status["status"] != "Executed-Success" || resp.Header().Get("Content-Type") != esipa.ContentTypeJSON {
				t.Errorf("%s: %v", function, out)
			}

			continue
		}

		if status["status"] != "Failed" || data["subjectCode"] != tc.subject || data["reasonCode"] != tc.reason {
			t.Errorf("%s: %v", function, out)
		}
	}

	if resp := post(t, h, esipa.PathJSON+"getEimPackage", esipa.ContentTypeJSON, []byte(`{"eidValue":`), esipa.AdminProtocol); resp.Code !=
		http.StatusBadRequest {
		t.Fatalf("malformed JSON: HTTP %d", resp.Code)
	}

	if resp := post(t, h, esipa.PathJSON+"getEimPackage", "application/json", []byte(strings.Repeat(" ", 2<<20)), esipa.AdminProtocol); resp.Code !=
		http.StatusBadRequest {
		t.Fatalf("oversized body: HTTP %d", resp.Code)
	}
}

func TestJSONRelaysSMDPStatus(t *testing.T) {
	core := &fakeCore{relayed: &eim.RelayedStatus{Subject: "8.2", Reason: "1.2", Message: "the Profile is not released"}}
	h := esipa.New(esipa.Config{Core: core}).Handler()

	resp, out := postJSON(t, h, "authenticateClient", map[string]any{"transactionId": "0A0B", "authenticateServerResponse": []byte{1}})
	if resp.Code != http.StatusOK {
		t.Fatalf("HTTP %d", resp.Code)
	}

	header, _ := out["header"].(map[string]any)
	status, _ := header["functionExecutionStatus"].(map[string]any)
	data, _ := status["statusCodeData"].(map[string]any)

	if status["status"] != "Failed" || data["subjectCode"] != "8.2" || data["reasonCode"] != "1.2" || data["message"] != "the Profile is not released" {
		t.Fatalf("statusCodeData %v", out)
	}
}

func TestJSONFieldsIncludeTagAndLength(t *testing.T) {
	signed1, err := (&rspasn1.ServerSigned1{TransactionID: []byte{0x0A, 0x0B}, ServerAddress: "smdp.example.com"}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := rspasn1.DecodeServerSigned1(signed1)
	if err != nil {
		t.Fatal(err)
	}

	core := &fakeCore{
		initiate: &rspasn1.InitiateAuthenticationResponseEsipa{Ok: &rspasn1.InitiateAuthenticationOkEsipa{
			ServerSigned1: *decoded, ServerSignature1: []byte{1, 2, 3}, EUICCCIPKIDToBeUsed: []byte{}, ServerCertificate: []byte{0x30, 0x00},
		}},
		authenticate: &rspasn1.AuthenticateClientResponseEsipa{OkDP: &rspasn1.AuthenticateClientOkDPEsipa{
			SmdpSigned2: []byte{0x30, 0x00}, SmdpSignature2: []byte{4, 5}, SmdpCertificate: []byte{0x30, 0x00}, HashCc: bytes.Repeat([]byte{7}, 32),
		}},
	}
	h := esipa.New(esipa.Config{Core: core}).Handler()

	field := func(out map[string]any, name string) []byte {
		t.Helper()

		s, _ := out[name].(string)

		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		return b
	}

	_, out := postJSON(t, h, "initiateAuthentication", map[string]any{"euiccChallenge": make([]byte, 16)})

	for name, want := range map[string][]byte{
		"serverSignature1":            {0x5F, 0x37, 0x03, 1, 2, 3},
		"euiccCiPKIdentifierToBeUsed": {0x04, 0x00},
		"serverSigned1":               signed1,
	} {
		if got := field(out, name); !bytes.Equal(got, want) {
			t.Errorf("%s % X, want % X", name, got, want)
		}
	}

	_, out = postJSON(t, h, "authenticateClient", map[string]any{"transactionId": "0A0B", "authenticateServerResponse": []byte{1}})

	for name, want := range map[string][]byte{
		"smdpSignature2": {0x5F, 0x37, 0x02, 4, 5},
		"hashCc":         append([]byte{0x04, 0x20}, bytes.Repeat([]byte{7}, 32)...),
	} {
		if got := field(out, name); !bytes.Equal(got, want) {
			t.Errorf("%s % X, want % X", name, got, want)
		}
	}
}
