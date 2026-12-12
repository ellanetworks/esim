package api_test

import (
	"net/http"
	"testing"
	"testing/fstest"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/logging/logtest"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestAPISpans(t *testing.T) {
	store := openStore(t)
	rec := tracetest.NewSpanRecorder()

	cfg := testConfig(t, store)
	cfg.Frontend = fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}
	cfg.TracerProvider = sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	h := api.NewHandler(cfg)
	token := initialize(t, h)

	for _, path := range []string{"/", "/api/v1/livez", "/api/v1/readyz", "/api/v1/metrics", "/api/v1/pprof/heap"} {
		serve(h, request(http.MethodGet, path, "", token))
	}

	before := len(rec.Ended())

	req := request(http.MethodGet, "/api/v1/profile-types", "", token)
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")

	if rec := serve(h, req); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/profile-types = %d %s", rec.Code, rec.Body)
	}

	spans := rec.Ended()
	for _, s := range spans[:before] {
		if s.SpanKind() == trace.SpanKindServer && s.Name() != "POST /api/v1/init" {
			t.Errorf("unexpected span %q before the request", s.Name())
		}
	}

	var server sdktrace.ReadOnlySpan

	for _, s := range spans[before:] {
		if s.SpanKind() == trace.SpanKindServer {
			if server != nil {
				t.Fatalf("two server spans for one request")
			}

			server = s
		}
	}

	if server == nil || server.Name() != "GET /api/v1/profile-types" || server.Parent().IsValid() {
		t.Fatalf("server span %v, want GET /api/v1/profile-types without a parent", server)
	}

	if links := server.Links(); len(links) != 1 || links[0].SpanContext.TraceID().String() != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("links = %+v, want one to the caller's trace context", links)
	}

	attrs := attribute.NewSet(server.Attributes()...)
	if route, _ := attrs.Value("http.route"); route.AsString() != "/api/v1/profile-types" {
		t.Errorf("http.route = %q", route.AsString())
	}

	if code, _ := attrs.Value("http.response.status_code"); code.AsInt64() != http.StatusOK {
		t.Errorf("http.response.status_code = %v", code.AsInt64())
	}

	for _, s := range spans[before:] {
		if s == server {
			continue
		}

		if s.SpanContext().TraceID() != server.SpanContext().TraceID() {
			t.Errorf("span %q is in another trace", s.Name())
		}
	}
}

func TestAPILogs(t *testing.T) {
	const callerTraceID = "0af7651916cd43dd8448eb211c80319c"

	for _, traced := range []bool{true, false} {
		t.Run(map[bool]string{true: "traced", false: "untraced"}[traced], func(t *testing.T) {
			var logs logtest.Recorder

			store := openStore(t)
			rec := tracetest.NewSpanRecorder()

			cfg := testConfig(t, store)
			if traced {
				cfg.TracerProvider = sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
			}

			cfg.Logger = logs.Logger()
			h := api.NewHandler(cfg)
			initialize(t, h)

			req := request(http.MethodGet, "/api/v1/profiles", "", "not-a-token")
			req.Header.Set("traceparent", "00-"+callerTraceID+"-b7ad6b7169203331-01")
			serve(h, req)

			got := logs.Messages(t, "audit event")
			if len(got) == 0 {
				t.Fatal("no audit event")
			}

			r := got[len(got)-1]

			if !traced {
				logtest.NoSpan(t, r)
				return
			}

			for _, s := range rec.Ended() {
				if s.Name() == "GET /api/v1/profiles" {
					logtest.InSpan(t, r, s.SpanContext())
					return
				}
			}

			t.Fatal("no span GET /api/v1/profiles")
		})
	}
}
