package db

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/prometheus/client_golang/prometheus"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	poolWrite = "write"
	poolRead  = "read"
)

type metrics struct {
	duration *prometheus.HistogramVec
	errors   *prometheus.CounterVec
}

func newMetrics() metrics {
	m := metrics{
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:                            "ellaesim_database_query_duration_seconds",
			Help:                            "Duration of database calls, the wait for the connection, statements, transaction and row scanning included, by connection pool.",
			Buckets:                         []float64{.0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 5},
			NativeHistogramBucketFactor:     1.1,
			NativeHistogramMaxBucketNumber:  100,
			NativeHistogramMinResetDuration: time.Hour,
		}, []string{"pool"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_database_query_errors_total",
			Help: "Database calls that failed, by connection pool. A record not found or in conflict is a result, not a failure.",
		}, []string{"pool"}),
	}

	for _, pool := range []string{poolWrite, poolRead} {
		m.duration.WithLabelValues(pool)
		m.errors.WithLabelValues(pool)
	}

	return m
}

func (d *DB) observe(ctx context.Context, operation, pool string, err *error) func() {
	start := time.Now()

	_, span := tracing.Start(ctx, operation, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		semconv.DBSystemNameSQLite, semconv.DBOperationName(operation),
	))

	return func() {
		elapsed := time.Since(start).Seconds()

		if sc := span.SpanContext(); sc.IsSampled() {
			d.metrics.duration.WithLabelValues(pool).(prometheus.ExemplarObserver).ObserveWithExemplar(elapsed,
				prometheus.Labels{"trace_id": sc.TraceID().String(), "span_id": sc.SpanID().String()})
		} else {
			d.metrics.duration.WithLabelValues(pool).Observe(elapsed)
		}

		if failed(*err) {
			d.metrics.errors.WithLabelValues(pool).Inc()
			tracing.End(span, *err)

			return
		}

		span.End()
	}
}

func failed(err error) bool {
	return err != nil && !slices.ContainsFunc(outcomes, func(o error) bool { return errors.Is(err, o) })
}

var outcomes = []error{ErrNotFound, ErrDuplicate, ErrLastPasswordAdmin, ErrTooManyUsers, ErrNoPassword}

func (d *DB) Collectors() []prometheus.Collector {
	return []prometheus.Collector{d.metrics.duration, d.metrics.errors, storageCollector{path: d.path}}
}

var storageDesc = prometheus.NewDesc(
	"ellaesim_database_storage_bytes",
	"Size of the database on disk, by file: the database and its write-ahead log.",
	[]string{"file"}, nil,
)

type storageCollector struct {
	path string
}

func (c storageCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- storageDesc
}

func (c storageCollector) Collect(ch chan<- prometheus.Metric) {
	for _, f := range []struct{ label, path string }{
		{"main", c.path}, {"wal", c.path + "-wal"},
	} {
		size, err := fileSize(f.path)
		if err != nil {
			ch <- prometheus.NewInvalidMetric(storageDesc, err)
			continue
		}

		ch <- prometheus.MustNewConstMetric(storageDesc, prometheus.GaugeValue, float64(size), f.label)
	}
}

func fileSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}

	if err != nil {
		return 0, err
	}

	return fi.Size(), nil
}
