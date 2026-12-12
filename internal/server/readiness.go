package server

import (
	"context"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/prometheus/client_golang/prometheus"
)

const readinessTick = time.Second

var checkNames = []string{CheckDatabase}

type readinessMetrics struct {
	checks *prometheus.GaugeVec
}

func newReadinessMetrics() *readinessMetrics {
	m := &readinessMetrics{
		checks: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ellaesim_ready_check",
			Help: "1 when the readiness check passes, 0 when it fails.",
		}, []string{"check"}),
	}

	for _, name := range checkNames {
		m.checks.WithLabelValues(name)
	}

	return m
}

func (m *readinessMetrics) collectors() []prometheus.Collector {
	return []prometheus.Collector{m.checks}
}

func (m *readinessMetrics) observe(checks []api.Check) {
	for _, c := range checks {
		v := 0.0
		if c.OK {
			v = 1
		}

		m.checks.WithLabelValues(c.Name).Set(v)
	}
}

func (m *readinessMetrics) run(ctx context.Context, ready func(context.Context) []api.Check) {
	ticker := time.NewTicker(readinessTick)
	defer ticker.Stop()

	for {
		checkCtx, cancel := context.WithTimeout(ctx, readinessTick)
		m.observe(ready(checkCtx))
		cancel()

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func readiness(database *db.DB) func(ctx context.Context) []api.Check {
	return func(ctx context.Context) []api.Check {
		check := api.Check{Name: CheckDatabase, OK: true}

		if err := database.Ping(ctx); err != nil {
			check = api.Check{Name: CheckDatabase, Detail: err.Error()}
		}

		return []api.Check{check}
	}
}
