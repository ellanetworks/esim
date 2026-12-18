package tracing

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestNewProvider(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "esim-west")
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")

	tp, err := NewProvider(t.Context(), "ella-test", "127.0.0.1:1", "v1.2.3", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	rec := tracetest.NewSpanRecorder()
	tp.RegisterSpanProcessor(rec)

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 100*time.Millisecond)
		defer cancel()

		_ = tp.Shutdown(ctx)
	})

	_, span := tp.Tracer("test").Start(t.Context(), "span")
	span.End()

	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("recorded %d spans, want 1", len(spans))
	}

	res := attribute.NewSet(spans[0].Resource().Attributes()...)
	service, _ := res.Value("service.name")
	version, _ := res.Value("service.version")

	if service.AsString() != "ella-test" || version.AsString() != "v1.2.3" {
		t.Fatalf("service %q version %q, want ella-test v1.2.3", service.AsString(), version.AsString())
	}
}

func TestStartChild(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))

	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")

	_, child := Start(ctx, "child", trace.WithSpanKind(trace.SpanKindClient))
	End(child, errors.New("boom"))
	parent.End()

	spans := rec.Ended()
	if len(spans) != 2 {
		t.Fatalf("recorded %d spans, want 2", len(spans))
	}

	c := spans[0]
	if c.Name() != "child" || c.Parent().SpanID() != parent.SpanContext().SpanID() || c.Status().Code != codes.Error {
		t.Fatalf("child %q parent %v status %v", c.Name(), c.Parent().SpanID(), c.Status())
	}
}

func TestStartWithoutSpan(t *testing.T) {
	ctx, span := Start(t.Context(), "orphan")
	End(span, nil)

	if trace.SpanFromContext(ctx).IsRecording() {
		t.Fatal("a span without a parent is recorded")
	}
}
