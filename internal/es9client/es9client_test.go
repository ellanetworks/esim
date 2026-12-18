package es9client_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ellanetworks/esim/internal/es9client"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func server(t *testing.T, handler http.HandlerFunc) *es9client.Client {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	return &es9client.Client{BaseURL: srv.URL, HTTP: srv.Client()}
}

func TestHTTPFailure(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Admin-Protocol", "gsma/rsp/v2.5.0")
		w.WriteHeader(http.StatusTeapot)
	})

	for _, binding := range []es9client.Binding{es9client.BindingJSON, es9client.BindingASN1} {
		c.Binding = binding

		f, err := c.HandleNotification(t.Context(), []byte{0x30, 0x00})
		if err != nil {
			t.Fatal(err)
		}

		if f == nil || f.HTTP != http.StatusTeapot || f.Error() != "HTTP 418" {
			t.Fatalf("binding %d: failure = %+v", binding, f)
		}

		if c.ResponseAdminProtocol != "gsma/rsp/v2.5.0" {
			t.Fatalf("binding %d: response admin protocol = %q", binding, c.ResponseAdminProtocol)
		}
	}
}

func TestJSONStatusFailure(t *testing.T) {
	var gotPath, gotProtocol, gotType, gotAgent string

	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotProtocol, gotType, gotAgent = r.URL.Path, r.Header.Get("X-Admin-Protocol"), r.Header.Get("Content-Type"),
			r.Header.Get("User-Agent")

		_, _ = w.Write([]byte(`{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"3.8",` +
			`"message":"refused"}}}}`))
	})

	f, err := c.CancelSession(t.Context(), &rspasn1.CancelSessionRequestEs9{TransactionID: []byte{0xab}})
	if err != nil {
		t.Fatal(err)
	}

	if f == nil || f.Subject != "8.1" || f.Reason != "3.8" || f.Message != "refused" || f.Error() != "8.1/3.8" {
		t.Fatalf("failure = %+v", f)
	}

	if gotPath != "/gsma/rsp2/es9plus/cancelSession" || gotProtocol != "gsma/rsp/v2.1.0" || gotType != "application/json;charset=UTF-8" ||
		gotAgent != "gsma-rsp-lpad" {
		t.Fatalf("request path %q, protocol %q, content type %q, user agent %q", gotPath, gotProtocol, gotType, gotAgent)
	}
}

func TestNotificationNoContent(t *testing.T) {
	var gotPath, gotType string

	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotType = r.URL.Path, r.Header.Get("Content-Type")

		w.WriteHeader(http.StatusNoContent)
	})
	c.Binding = es9client.BindingASN1

	f, err := c.HandleNotification(t.Context(), []byte{0x30, 0x00})
	if err != nil || f != nil {
		t.Fatalf("failure = %+v, err = %v", f, err)
	}

	if gotPath != "/gsma/rsp2/asn1" || gotType != "application/x-gsma-rsp-asn1" {
		t.Fatalf("request path %q, content type %q", gotPath, gotType)
	}
}

func TestDefaultAdminProtocol(t *testing.T) {
	var got string

	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Admin-Protocol")

		w.WriteHeader(http.StatusNoContent)
	})

	if _, err := c.HandleNotification(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	if got != es9client.DefaultAdminProtocol {
		t.Fatalf("X-Admin-Protocol = %q", got)
	}
}
