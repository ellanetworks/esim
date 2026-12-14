package es2plus

import (
	"context"
	"time"

	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	resultSuccess = "success"
	resultError   = "error"

	notificationDelivered = "delivered"
	notificationRetried   = "retried"
	notificationFailed    = "failed"

	rpcSystem = "es2plus"
)

var functions = []string{functionDownloadOrder, functionConfirmOrder, functionCancelOrder, functionReleaseProfile}

type Metrics struct {
	requests      *prometheus.CounterVec
	duration      *prometheus.HistogramVec
	notifications *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_es2plus_requests_total",
			Help: "ES2+ requests, by function and result: success, error, or the subject and reason codes of the failure.",
		}, []string{"function", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:                            "ellaesim_es2plus_request_duration_seconds",
			Help:                            "Duration of ES2+ requests, by function.",
			Buckets:                         []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
			NativeHistogramBucketFactor:     1.1,
			NativeHistogramMaxBucketNumber:  100,
			NativeHistogramMinResetDuration: time.Hour,
		}, []string{"function"}),
		notifications: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_es2plus_notifications_total",
			Help: "ES2+ download progress notification attempts, by result: delivered, retried or failed.",
		}, []string{"result"}),
	}

	for _, f := range functions {
		m.duration.WithLabelValues(f)

		for _, r := range []string{resultSuccess, resultError} {
			m.requests.WithLabelValues(f, r)
		}
	}

	for _, r := range []string{notificationDelivered, notificationRetried, notificationFailed} {
		m.notifications.WithLabelValues(r)
	}

	return m
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests, m.duration, m.notifications}
}

func (m *Metrics) notification(result string) {
	if m != nil {
		m.notifications.WithLabelValues(result).Inc()
	}
}

func (s *Server) observe(ctx context.Context, function string) (context.Context, func(*Status, error)) {
	start := s.cfg.Now()

	ctx, span := tracing.Start(ctx, "ES2+/"+function, trace.WithAttributes(
		semconv.RPCSystemNameKey.String(rpcSystem),
		semconv.RPCMethod(function),
	))

	return ctx, func(st *Status, err error) {
		defer span.End()

		result := resultSuccess

		switch {
		case err != nil:
			result = resultError

			span.SetAttributes(semconv.ErrorTypeOther)
			span.SetStatus(codes.Error, err.Error())
		case st != nil:
			result = st.Subject + "/" + st.Reason
			span.SetAttributes(semconv.ErrorTypeKey.String(result))
			span.SetStatus(codes.Error, "")
		}

		span.SetAttributes(semconv.RPCResponseStatusCode(result))

		if m := s.cfg.Metrics; m != nil {
			m.requests.WithLabelValues(function, result).Inc()
			m.duration.WithLabelValues(function).Observe(s.cfg.Now().Sub(start).Seconds())
		}
	}
}
