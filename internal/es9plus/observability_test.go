package es9plus_test

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/logging/logtest"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const testCC = "86429731"

var allowedAttributes = []string{
	"http.", "url.", "server.", "client.", "network.", "user_agent.", "rpc.", "db.", "error.type",
	"ella.esim.certificate.role",
}

func TestDownloadSpans(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", testCC)

			if _, f, err := e.lpa(b.binding).Download(t.Context(), code, testCC); err != nil || f != nil {
				t.Fatalf("Download: %v %v", f, err)
			}

			spans := e.spans.Ended()
			traces := map[trace.TraceID][]sdktrace.ReadOnlySpan{}

			for _, s := range spans {
				traces[s.SpanContext().TraceID()] = append(traces[s.SpanContext().TraceID()], s)
			}

			want := map[string][]string{
				"ES9+/initiateAuthentication": {"sign", "CreateRSPSession"},
				"ES9+/authenticateClient":     {"verify eUICC chain", "sign", "Authenticate"},
				"ES9+/getBoundProfilePackage": {"bind BPP", "Bind", "ProfilePackage"},
				"ES9+/handleNotification":     {"RecordInstallationResult"},
			}
			seen := map[string]bool{}

			for id, ss := range traces {
				var server, function sdktrace.ReadOnlySpan

				names := map[string]bool{}

				for _, s := range ss {
					names[s.Name()] = true

					switch {
					case s.SpanKind() == trace.SpanKindServer:
						if server != nil {
							t.Fatalf("trace %s has two server spans", id)
						}

						server = s
					case strings.HasPrefix(s.Name(), "ES9+/"):
						if function != nil {
							t.Fatalf("trace %s has two function spans", id)
						}

						function = s
					}
				}

				if server == nil || function == nil || function.Parent().SpanID() != server.SpanContext().SpanID() {
					t.Fatalf("trace %s: server %v function %v, want a function span under the server span", id, server, function)
				}

				seen[function.Name()] = true

				for _, child := range want[function.Name()] {
					if !names[child] {
						t.Errorf("trace of %s has no span %q: %v", function.Name(), child, names)
					}
				}

				code := attributeValue(function, "rpc.response.status_code")
				if code != "success" {
					t.Errorf("%s: rpc.response.status_code = %q", function.Name(), code)
				}
			}

			for name := range want {
				if !seen[name] {
					t.Errorf("no trace for %s", name)
				}
			}

			assertNoSecretsInSpans(t, e, spans, code)
			assertLogsInSpans(t, e, spans)

			for function, wantCount := range map[string]float64{
				"initiateAuthentication": 1, "authenticateClient": 1, "getBoundProfilePackage": 1, "handleNotification": 1,
			} {
				got := metricValue(t, e, "ellaesim_es9plus_requests_total", map[string]string{
					"function": function, "result": "success",
				})
				if got != wantCount {
					t.Errorf("requests of %s = %v, want %v", function, got, wantCount)
				}
			}

			if got := metricValue(t, e, "ellaesim_profile_installations_total", map[string]string{"result": "installed"}); got != 1 {
				t.Errorf("installations = %v, want 1", got)
			}
		})
	}
}

func TestFailedFunctionSpan(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", testCC)

	_, f, err := e.lpa(euiccsim.BindingJSON).Download(t.Context(), code, "00000000")
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.2.7", "3.8", 0)

	for _, s := range e.spans.Ended() {
		if s.Name() != "ES9+/getBoundProfilePackage" {
			continue
		}

		if code := attributeValue(s, "rpc.response.status_code"); code != "8.2.7/3.8" {
			t.Errorf("rpc.response.status_code = %q", code)
		}

		if s.Status().Code.String() != "Error" {
			t.Errorf("status = %v", s.Status())
		}

		if got := metricValue(t, e, "ellaesim_es9plus_requests_total", map[string]string{
			"function": "getBoundProfilePackage", "result": "8.2.7/3.8",
		}); got != 1 {
			t.Errorf("failed requests = %v, want 1", got)
		}

		return
	}

	t.Fatal("no getBoundProfilePackage span")
}

func attributeValue(s sdktrace.ReadOnlySpan, key string) string {
	for _, kv := range s.Attributes() {
		if string(kv.Key) == key {
			return kv.Value.String()
		}
	}

	return ""
}

func assertNoSecretsInSpans(t *testing.T, e *env, spans []sdktrace.ReadOnlySpan, activationCode string) {
	t.Helper()

	secrets, err := e.db.ProfileSecrets(t.Context(), testICCID)
	if err != nil {
		t.Fatal(err)
	}

	order, err := e.db.GetOrder(t.Context(), testICCID)
	if err != nil {
		t.Fatal(err)
	}

	forbidden := []string{
		matchingID(t, activationCode), testCC, testKi, testOPc, hex.EncodeToString(secrets.Ki), hex.EncodeToString(secrets.OPc),
		secrets.Codes.PUK1, secrets.Codes.PIN2, secrets.Codes.PUK2, secrets.Codes.ADM1, testICCID, e.eid, order.EID,
	}

	for _, s := range spans {
		texts := []string{s.Name(), s.Status().Description}

		for _, kv := range s.Attributes() {
			if !slices.ContainsFunc(allowedAttributes, func(p string) bool { return strings.HasPrefix(string(kv.Key), p) }) {
				t.Errorf("span %q has attribute %s, which is not allowed", s.Name(), kv.Key)
			}

			texts = append(texts, kv.Value.String())
		}

		for _, ev := range s.Events() {
			texts = append(texts, ev.Name)
			for _, kv := range ev.Attributes {
				texts = append(texts, kv.Value.String())
			}
		}

		for _, text := range texts {
			for _, secret := range forbidden {
				if secret != "" && strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
					t.Errorf("span %q carries %q", s.Name(), text)
				}
			}
		}
	}
}

func assertLogsInSpans(t *testing.T, e *env, spans []sdktrace.ReadOnlySpan) {
	t.Helper()

	byID := map[string]trace.SpanContext{}
	for _, s := range spans {
		byID[s.SpanContext().SpanID().String()] = s.SpanContext()
	}

	audits := e.rec.Messages(t, "audit event")
	if len(audits) == 0 {
		t.Fatal("no audit events")
	}

	for _, r := range audits {
		id, _ := r["span_id"].(string)

		sc, ok := byID[id]
		if !ok {
			t.Fatalf("audit event %v is not in a span", r)
		}

		logtest.InSpan(t, r, sc)

		for _, key := range []string{"action", "actor", "ip", "details"} {
			if _, ok := r[key].(string); !ok {
				t.Errorf("audit event %v has no %s", r, key)
			}
		}
	}
}

func metricValue(t *testing.T, e *env, name string, labels map[string]string) float64 {
	t.Helper()

	families, err := e.metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range families {
		if f.GetName() != name {
			continue
		}

		for _, m := range f.GetMetric() {
			match := len(m.GetLabel()) == len(labels)

			for _, l := range m.GetLabel() {
				if labels[l.GetName()] != l.GetValue() {
					match = false
				}
			}

			if match {
				return m.GetCounter().GetValue()
			}
		}
	}

	return 0
}

func TestASN1RejectionsAreCounted(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingASN1)

	for _, tc := range []struct {
		protocol, contentType, body string
		result                      string
	}{
		{"", "application/x-gsma-rsp-asn1", "", "1.3.2/2.2"},
		{"gsma/rsp/v9", "application/x-gsma-rsp-asn1", "", "1.3.2/3.1"},
		{"gsma/rsp/v2.5.0", "text/plain", "", "1.3.1/2.1"},
		{"gsma/rsp/v2.5.0", "application/x-gsma-rsp-asn1", "garbage", "1.3.1/2.1"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/gsma/rsp2/asn1",
			strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}

		if tc.protocol != "" {
			req.Header.Set("X-Admin-Protocol", tc.protocol)
		}

		req.Header.Set("Content-Type", tc.contentType)

		resp, err := l.Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = resp.Body.Close()

		if resp.StatusCode < 400 {
			t.Errorf("%s: status = %d", tc.result, resp.StatusCode)
		}
	}

	for result, want := range map[string]float64{"1.3.2/2.2": 1, "1.3.2/3.1": 1, "1.3.1/2.1": 2} {
		got := metricValue(t, e, "ellaesim_es9plus_requests_total", map[string]string{
			"function": "unknown", "result": result,
		})
		if got != want {
			t.Errorf("unknown %s = %v, want %v", result, got, want)
		}
	}
}
