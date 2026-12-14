package es2plus

import (
	"context"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	resultSuccess = "success"
	resultError   = "error"

	rpcSystem      = "es2plus"
	backlogTimeout = 5 * time.Second
)

type outcome int

const (
	outcomeDone outcome = iota
	outcomeRetried
	outcomeFailed
)

var (
	functions = []string{functionDownloadOrder, functionConfirmOrder, functionCancelOrder, functionReleaseProfile}

	notificationResults = [...]string{outcomeDone: "delivered", outcomeRetried: "retried", outcomeFailed: "failed"}
	deletionResults     = [...]string{outcomeDone: "deleted", outcomeRetried: "retried", outcomeFailed: "failed"}

	failureResults = []string{
		subjectRequester + "/" + reasonUnknownRequester,
		subjectProvider + "/" + reasonExecution,
		subjectProvider + "/" + reasonBusy,
		subjectProtocolFormat + "/" + reasonInvalid,
		subjectProtocolVersion + "/" + reasonMissing,
		subjectProtocolVersion + "/" + reasonUnsupported,
		subjectFunction + "/" + reasonInvalid,
		subjectFunction + "/" + reasonMissing,
		subjectFunction + "/" + reasonConditional,
		subjectEID + "/" + reasonMissing,
		subjectEID + "/" + reasonInvalidAssoc,
		subjectICCID + "/" + reasonNotAllowed,
		subjectICCID + "/" + reasonInUse,
		subjectICCID + "/" + reasonTransition,
		subjectICCID + "/" + reasonUnknown,
		subjectICCID + "/" + reasonInvalidAssoc,
		subjectProfileType + "/" + reasonUnknown,
		subjectProfileType + "/" + reasonUnavailable,
		subjectProfileType + "/" + reasonRefused,
		subjectMatchingID + "/" + reasonInvalid,
		subjectMatchingID + "/" + reasonInUse,
		subjectMatchingID + "/" + reasonInvalidAssoc,
		subjectSMDS + "/" + reasonExecution,
		subjectSMDS + "/" + reasonInaccessible,
	}
)

type Metrics struct {
	requests      *prometheus.CounterVec
	duration      *prometheus.HistogramVec
	notifications *prometheus.CounterVec
	deletions     *prometheus.CounterVec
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
		deletions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_smds_event_deletions_total",
			Help: "SM-DS event deletion attempts, by result: deleted, retried or failed.",
		}, []string{"result"}),
	}

	for _, f := range functions {
		m.duration.WithLabelValues(f)

		for _, r := range append([]string{resultSuccess, resultError}, failureResults...) {
			m.requests.WithLabelValues(f, r)
		}
	}

	for i := range notificationResults {
		m.notifications.WithLabelValues(notificationResults[i])
		m.deletions.WithLabelValues(deletionResults[i])
	}

	return m
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests, m.duration, m.notifications, m.deletions}
}

func (m *Metrics) notification(o outcome) {
	if m != nil {
		m.notifications.WithLabelValues(notificationResults[o]).Inc()
	}
}

func (m *Metrics) eventDeletion(o outcome) {
	if m != nil {
		m.deletions.WithLabelValues(deletionResults[o]).Inc()
	}
}

type backlog struct {
	db   *db.DB
	desc *prometheus.Desc
}

func NewBacklog(d *db.DB) prometheus.Collector {
	return &backlog{db: d, desc: prometheus.NewDesc("ellaesim_es2plus_backlog",
		"Pending ES2+ work, by queue: notifications or smds_event_deletions.", []string{"queue"}, nil)}
}

func (b *backlog) Describe(ch chan<- *prometheus.Desc) {
	ch <- b.desc
}

func (b *backlog) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), backlogTimeout)
	defer cancel()

	notifications, deletions, err := b.db.ES2PlusBacklog(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(b.desc, err)
		return
	}

	ch <- prometheus.MustNewConstMetric(b.desc, prometheus.GaugeValue, float64(notifications), "notifications")

	ch <- prometheus.MustNewConstMetric(b.desc, prometheus.GaugeValue, float64(deletions), "smds_event_deletions")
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
