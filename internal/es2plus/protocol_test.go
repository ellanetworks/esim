package es2plus_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func (e *env) raw(client *http.Client, path, protocol, contentType, body string) (int, http.Header, response) {
	e.t.Helper()

	r, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.es2.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}

	if protocol != "" {
		r.Header.Set("X-Admin-Protocol", protocol)
	}

	r.Header.Set("Content-Type", contentType)

	resp, err := client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	var out response

	_ = json.NewDecoder(resp.Body).Decode(&out)

	return resp.StatusCode, resp.Header, out
}

// SGP.22 v2.5 section 6.1.1
func TestUnknownClientCertificate(t *testing.T) {
	e := newEnv(t)
	stranger := newOperator(t, "stranger")

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.es2.URL+"/gsma/rsp2/es2plus/downloadOrder", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}

	if resp, err := e.operatorClient(stranger.client).Do(r); err == nil {
		_ = resp.Body.Close()

		t.Fatal("a client with an unknown certificate connected")
	}

	r, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, e.es2.URL+"/gsma/rsp2/es2plus/downloadOrder", strings.NewReader("{}"))

	if resp, err := e.operatorClient(tls.Certificate{}).Do(r); err == nil {
		_ = resp.Body.Close()

		t.Fatal("a client without a certificate connected")
	}
}

// SGP.02 v4.2 section 5.1.6.4
func TestRequesterMismatch(t *testing.T) {
	e := newEnv(t)
	other := newOperator(t, "other")

	if _, err := e.db.CreateES2PlusClient(t.Context(), db.ES2PlusClient{
		Name: "other", FunctionRequesterIdentifier: "2.999.21", TrustAnchor: other.anchor(),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	r := e.callAs(e.operatorClient(other.client), requester, "downloadOrder", map[string]any{"iccid": iccid1})
	if st, subject, reason := r.status(); st != "Failed" || subject != "1.1" || reason != "1.1" {
		t.Fatalf("status = %s %s/%s", st, subject, reason)
	}

	r = e.callAs(e.operatorClient(e.op.client), "2.999.99", "downloadOrder", map[string]any{"iccid": iccid1})
	if st, subject, reason := r.status(); st != "Failed" || subject != "1.1" || reason != "1.1" {
		t.Fatalf("status = %s %s/%s", st, subject, reason)
	}

	r = e.callAs(e.operatorClient(other.client), "2.999.21", "downloadOrder", map[string]any{"iccid": iccid1})
	if st, _, _ := r.status(); st != "Executed-Success" {
		t.Fatalf("status = %s", st)
	}

	o, err := e.db.GetOrder(t.Context(), iccid1)
	if err != nil || o.ClientName != "other" {
		t.Fatalf("order client = %q (%v)", o.ClientName, err)
	}
}

// SGP.22 v2.5 section 6.2
// SGP.22 v2.5 section 6.5.1.3
func TestRequestFormat(t *testing.T) {
	e := newEnv(t)
	client := e.operatorClient(e.op.client)
	valid := `{"header":{"functionRequesterIdentifier":"` + requester + `","functionCallIdentifier":"1"},"iccid":"` + iccid1 + `"}`

	for name, tc := range map[string]struct {
		protocol, contentType, body string
		subject, reason             string
	}{
		"no protocol":       {contentType: "application/json", body: valid, subject: "1.3.2", reason: "2.2"},
		"other protocol":    {protocol: "gsma/rsp/v1.0.0", contentType: "application/json", body: valid, subject: "1.3.2", reason: "3.1"},
		"not JSON":          {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: "{", subject: "1.3.1", reason: "2.1"},
		"no header":         {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: `{"iccid":"` + iccid1 + `"}`, subject: "1.6", reason: "2.2"},
		"no call id":        {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: `{"header":{"functionRequesterIdentifier":"` + requester + `"},"iccid":"` + iccid1 + `"}`, subject: "1.6", reason: "2.2"},
		"invalid ICCID":     {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: strings.Replace(valid, iccid1, "123", 1), subject: "1.6", reason: "2.1"},
		"invalid EID":       {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: strings.Replace(valid, `"iccid"`, `"eid":"12","iccid"`, 1), subject: "1.6", reason: "2.1"},
		"padded ICCID":      {protocol: "gsma/rsp/v2.7.0", contentType: "application/json;charset=UTF-8", body: strings.Replace(valid, iccid1, "8900012345678901234F", 1), subject: "8.2.1", reason: "3.9"},
		"v3 protocol":       {protocol: "gsma/rsp/v3.1.0", contentType: "application/json", body: valid},
		"no requester":      {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: `{"header":{"functionCallIdentifier":"1"},"iccid":"` + iccid1 + `"}`, subject: "1.6", reason: "2.2"},
		"unknown requester": {protocol: "gsma/rsp/v2.5.0", contentType: "application/json", body: strings.Replace(valid, requester, "2.999.1", 1), subject: "1.1", reason: "1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			code, header, out := e.raw(client, "/gsma/rsp2/es2plus/downloadOrder", tc.protocol, tc.contentType, tc.body)
			if code != http.StatusOK || header.Get("Content-Type") != "application/json" {
				t.Fatalf("HTTP %d %q", code, header.Get("Content-Type"))
			}

			st, subject, reason := out.status()

			switch {
			case tc.subject == "" && st != "Executed-Success":
				t.Fatalf("status = %s %s/%s", st, subject, reason)
			case tc.subject != "" && (st != "Failed" || subject != tc.subject || reason != tc.reason):
				t.Fatalf("status = %s %s/%s, want %s/%s", st, subject, reason, tc.subject, tc.reason)
			}

			if tc.subject == "" {
				_, _, _ = e.raw(client, "/gsma/rsp2/es2plus/cancelOrder", "gsma/rsp/v2.5.0", "application/json",
					strings.Replace(valid, `"iccid"`, `"finalProfileStatusIndicator":"Available","iccid"`, 1))
			}
		})
	}

	if code, _, _ := e.raw(client, "/gsma/rsp2/es2plus/downloadOrder", "gsma/rsp/v2.5.0", "text/plain", valid); code !=
		http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain = HTTP %d", code)
	}

	if code, _, _ := e.raw(client, "/gsma/rsp2/es2plus/handleDownloadProgressInfo", "gsma/rsp/v2.5.0", "application/json", valid); code !=
		http.StatusNotFound {
		t.Fatalf("unknown function = HTTP %d", code)
	}

	code, _, _ := e.raw(client, "/gsma/rsp2/es2plus/downloadOrder", "gsma/rsp/v2.5.0", "application/json",
		`{"header":{"functionRequesterIdentifier":"`+requester+`","functionCallIdentifier":"1"},"iccid":"`+iccid2+`","pad":"`+
			strings.Repeat("a", 70<<10)+`"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("large body = HTTP %d", code)
	}
}

// SGP.22 v2.5 section 6.5
func TestResponseEscaping(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.es2.URL+"/gsma/rsp2/es2plus/confirmOrder",
		bytes.NewReader([]byte(`{"header":{"functionRequesterIdentifier":"`+requester+`","functionCallIdentifier":"<&>"},"iccid":"`+iccid1+
			`","matchingId":"`+mid1+`","releaseFlag":true}`)))
	if err != nil {
		t.Fatal(err)
	}

	r.Header.Set("X-Admin-Protocol", "gsma/rsp/v2.7.0")
	r.Header.Set("Content-Type", "application/json")

	resp, err := e.operatorClient(e.op.client).Do(r)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = resp.Body.Close() }()

	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out["matchingId"] != mid1 {
		t.Fatalf("response = %v (%v)", out, err)
	}

	if resp.Header.Get("X-Admin-Protocol") != "gsma/rsp/v2.7.0" {
		t.Fatalf("protocol = %q", resp.Header.Get("X-Admin-Protocol"))
	}
}

func TestMetricsAndAudit(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.fails("downloadOrder", map[string]any{"iccid": "89000123456789012366"}, "8.2.1", "3.9")
	e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true))
	e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Available"})
	e.smds.waitCalls(t, 2)

	deadline := time.Now().Add(5 * time.Second)
	for counter(t, e.metrics, "ellaesim_smds_event_deletions_total", "", "deleted") != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if err := testutil.GatherAndCompare(e.metrics, strings.NewReader(`
# HELP ellaesim_es12_requests_total ES12 requests to SM-DSs, by function and result: success, failure, unreachable or timeout.
# TYPE ellaesim_es12_requests_total counter
ellaesim_es12_requests_total{function="deleteEvent",result="failure"} 0
ellaesim_es12_requests_total{function="deleteEvent",result="success"} 1
ellaesim_es12_requests_total{function="deleteEvent",result="timeout"} 0
ellaesim_es12_requests_total{function="deleteEvent",result="unreachable"} 0
ellaesim_es12_requests_total{function="registerEvent",result="failure"} 0
ellaesim_es12_requests_total{function="registerEvent",result="success"} 1
ellaesim_es12_requests_total{function="registerEvent",result="timeout"} 0
ellaesim_es12_requests_total{function="registerEvent",result="unreachable"} 0
# HELP ellaesim_smds_event_deletions_total SM-DS event deletion attempts, by result: deleted, retried or failed.
# TYPE ellaesim_smds_event_deletions_total counter
ellaesim_smds_event_deletions_total{result="deleted"} 1
ellaesim_smds_event_deletions_total{result="failed"} 0
ellaesim_smds_event_deletions_total{result="retried"} 0
`), "ellaesim_es12_requests_total", "ellaesim_smds_event_deletions_total"); err != nil {
		t.Fatal(err)
	}

	if got := counter(t, e.metrics, "ellaesim_es2plus_requests_total", "confirmOrder", "8.9/5.1"); got != 0 {
		t.Fatalf("confirmOrder 8.9/5.1 = %v", got)
	}

	if !exported(t, e.metrics, "ellaesim_es2plus_requests_total", "confirmOrder", "8.9/5.1") {
		t.Fatal("confirmOrder 8.9/5.1 is not exported before the first failure")
	}

	if got := counter(t, e.metrics, "ellaesim_es2plus_requests_total", "downloadOrder", "8.2.1/3.9"); got != 1 {
		t.Fatalf("downloadOrder 8.2.1/3.9 = %v", got)
	}

	if got := counter(t, e.metrics, "ellaesim_es2plus_requests_total", "confirmOrder", "success"); got != 1 {
		t.Fatalf("confirmOrder success = %v", got)
	}

	actions := map[string]string{}

	for _, r := range e.rec.Messages(t, "audit event") {
		action, _ := r["action"].(string)
		actor, _ := r["actor"].(string)
		actions[action] = actor
	}

	for _, a := range []string{"es2plus_download_order", "es2plus_confirm_order", "es2plus_cancel_order"} {
		if actions[a] != "es2plus:operator" {
			t.Fatalf("audit %s actor = %q (%v)", a, actions[a], actions)
		}
	}
}

func exported(t *testing.T, g prometheus.Gatherer, name, function, result string) bool {
	t.Helper()

	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range families {
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}

			if f.GetName() == name && labels["function"] == function && labels["result"] == result {
				return true
			}
		}
	}

	return false
}

func counter(t *testing.T, g prometheus.Gatherer, name, function, result string) float64 {
	t.Helper()

	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range families {
		if f.GetName() != name {
			continue
		}

		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}

			if labels["function"] == function && labels["result"] == result {
				return m.GetCounter().GetValue()
			}
		}
	}

	return 0
}
