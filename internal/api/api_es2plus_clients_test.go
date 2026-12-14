package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
)

func selfSigned(t *testing.T, key any, pub any, ca bool) string {
	t.Helper()

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Operator CA"}, NotBefore: testNow.Add(-time.Hour),
		NotAfter: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), IsCA: ca, BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func operatorAnchor(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return selfSigned(t, key, &key.PublicKey, true)
}

func clientBody(t *testing.T, fields map[string]any) string {
	t.Helper()

	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func TestES2PlusClients(t *testing.T) {
	a := newTestAPI(t)
	anchor := operatorAnchor(t)

	body := clientBody(t, map[string]any{
		"name": "operator", "function_requester_identifier": "2.999.20", "trust_anchor": anchor,
		"notification_url": "https://operator.example.com",
	})

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/es2plus-clients", body); code != http.StatusCreated {
		t.Fatalf("POST ES2+ client = %d %q", code, msg)
	}

	if events := a.auditEvents(t, "create_es2plus_client"); len(events) != 1 {
		t.Fatalf("create events = %v", events)
	}

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/es2plus-clients", body); code != http.StatusConflict {
		t.Fatalf("duplicate POST = %d", code)
	}

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/es2plus-clients/operator", "")

	got := decode[api.ES2PlusClient](t, result)
	if code != http.StatusOK || got.FunctionRequesterIdentifier != "2.999.20" || got.TrustAnchorSubject != "CN=Operator CA" ||
		got.TrustAnchorExpiresAt != "2030-01-02T03:04:05.000Z" || got.NotificationURL != "https://operator.example.com" ||
		got.TrustAnchor != anchor {
		t.Fatalf("GET ES2+ client = %d %+v", code, got)
	}

	code, _, msg := a.do(t, http.MethodPut, "/api/v1/es2plus-clients/operator", clientBody(t, map[string]any{
		"function_requester_identifier": "2.999.21", "trust_anchor": anchor,
	}))
	if code != http.StatusOK {
		t.Fatalf("PUT ES2+ client = %d %q", code, msg)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/es2plus-clients", "")

	list := decode[api.ListES2PlusClientsResponse](t, result)
	if code != http.StatusOK || list.TotalCount != 1 || list.Items[0].NotificationURL != "" ||
		list.Items[0].FunctionRequesterIdentifier != "2.999.21" {
		t.Fatalf("list = %d %+v", code, list)
	}

	if code, _, _ := a.do(t, http.MethodPut, "/api/v1/es2plus-clients/none", clientBody(t, map[string]any{
		"function_requester_identifier": "2.999.22", "trust_anchor": anchor,
	})); code != http.StatusNotFound {
		t.Fatalf("PUT unknown = %d", code)
	}

	if rec := serve(a.handler, request(http.MethodDelete, "/api/v1/es2plus-clients/operator", "", a.token)); rec.Code !=
		http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("DELETE = %d %q", rec.Code, rec.Body.String())
	}

	if events := a.auditEvents(t, "delete_es2plus_client"); len(events) != 1 {
		t.Fatalf("delete events = %v", events)
	}

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/es2plus-clients/operator", ""); code != http.StatusNotFound {
		t.Fatalf("GET deleted = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/es2plus-clients/operator", ""); code != http.StatusNotFound {
		t.Fatalf("DELETE deleted = %d", code)
	}
}

func TestES2PlusClientValidation(t *testing.T) {
	a := newTestAPI(t)
	anchor := operatorAnchor(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotAfter: testNow.Add(time.Hour)}
	parent := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "other"}, NotAfter: testNow.Add(time.Hour)}

	leaf, err := x509.CreateCertificate(rand.Reader, leafTmpl, parent, &ecKey.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}

	for name, fields := range map[string]map[string]any{
		"bad name":         {"name": "a b", "function_requester_identifier": "2.999.1", "trust_anchor": anchor},
		"long name":        {"name": strings.Repeat("a", 65), "function_requester_identifier": "2.999.1", "trust_anchor": anchor},
		"bad oid":          {"name": "op", "function_requester_identifier": "operator", "trust_anchor": anchor},
		"no anchor":        {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": ""},
		"two anchors":      {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": anchor + anchor},
		"rsa anchor":       {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": selfSigned(t, rsaKey, &rsaKey.PublicKey, true)},
		"leaf anchor":      {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}))},
		"http url":         {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": anchor, "notification_url": "http://operator.example.com"},
		"url with query":   {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": anchor, "notification_url": "https://operator.example.com/?a=b"},
		"unknown field":    {"name": "op", "function_requester_identifier": "2.999.1", "trust_anchor": anchor, "other": true},
		"oid leading zero": {"name": "op", "function_requester_identifier": "2.0999.1", "trust_anchor": anchor},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, msg := a.do(t, http.MethodPost, "/api/v1/es2plus-clients", clientBody(t, fields)); code != http.StatusBadRequest {
				t.Fatalf("POST = %d %q", code, msg)
			}
		})
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/es2plus-clients", clientBody(t, map[string]any{
		"name": "self-signed", "function_requester_identifier": "2.999.1", "trust_anchor": selfSigned(t, ecKey, &ecKey.PublicKey, false),
	})); code != http.StatusCreated {
		t.Fatalf("POST self-signed leaf = %d %q", code, msg)
	}
}

func TestES2PlusOrderInAPI(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusCreated {
		t.Fatalf("POST profile = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/es2plus-clients", clientBody(t, map[string]any{
		"name": "operator", "function_requester_identifier": "2.999.20", "trust_anchor": operatorAnchor(t),
	})); code != http.StatusCreated {
		t.Fatalf("POST ES2+ client = %d %q", code, msg)
	}

	client, err := a.store.GetES2PlusClient(t.Context(), "operator")
	if err != nil {
		t.Fatal(err)
	}

	const iccid = "89000123456789012341"

	if _, err := a.store.DownloadOrder(t.Context(), db.ES2PlusOrder{ICCID: iccid, ClientID: client.ID}, testNow); err != nil {
		t.Fatal(err)
	}

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/profiles/"+iccid+"/order", "")
	if o := decode[api.Order](t, result); code != http.StatusOK || o.State != "allocated" || o.ES2PlusClient != "operator" ||
		o.SMDSAddress != "" || o.SMDSEventRegistered {
		t.Fatalf("GET order = %d %+v", code, o)
	}

	if code, _, msg := a.do(t, http.MethodGet, "/api/v1/profiles/"+iccid+"/order/activation-code?reason=test", ""); code !=
		http.StatusConflict || msg != "The download order has no MatchingID" {
		t.Fatalf("GET activation code = %d %q", code, msg)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/"+iccid, ""); code != http.StatusConflict {
		t.Fatalf("DELETE allocated profile = %d", code)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles/"+iccid+"/es2plus-notifications", "")
	if list := decode[api.ListES2PlusNotificationsResponse](t, result); code != http.StatusOK || len(list.Items) != 0 {
		t.Fatalf("GET notifications = %d %+v", code, list)
	}

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012359/es2plus-notifications", ""); code !=
		http.StatusNotFound {
		t.Fatalf("GET notifications of an unknown profile = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/"+iccid+"/order", ""); code != http.StatusOK {
		t.Fatalf("DELETE order = %d", code)
	}
}
