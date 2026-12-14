package server

import (
	"context"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/prometheus/client_golang/prometheus"
)

const profilesTimeout = 5 * time.Second

var profilesDesc = prometheus.NewDesc(
	"ellaesim_profiles",
	"Profiles, by state.",
	[]string{"state"}, nil,
)

type profilesCollector struct {
	database *db.DB
}

func (c profilesCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- profilesDesc
}

func (c profilesCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), profilesTimeout)
	defer cancel()

	counts, err := c.database.CountProfilesByState(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(profilesDesc, err)
		return
	}

	for _, state := range db.ProfileStates {
		ch <- prometheus.MustNewConstMetric(profilesDesc, prometheus.GaugeValue, float64(counts[state]), string(state))
	}
}

var certificateExpiryDesc = prometheus.NewDesc(
	"ellaesim_certificate_expiry_timestamp_seconds",
	"Time the SM-DP+ certificate expires, in seconds since the epoch, by role.",
	[]string{"role"}, nil,
)

type certificatesCollector struct {
	expiries map[string]time.Time
}

func certificateExpiries(e *ES9Plus) map[string]time.Time {
	expiries := map[string]time.Time{
		"dpauth": e.Credentials.DPAuth.Certificate.NotAfter,
		"dppb":   e.Credentials.DPPb.Certificate.NotAfter,
	}

	if e.TLS != nil && len(e.TLS.Certificates) > 0 && e.TLS.Certificates[0].Leaf != nil {
		expiries["dptls"] = e.TLS.Certificates[0].Leaf.NotAfter
	}

	if o := e.ES2Plus; o != nil && o.Certificate.Leaf != nil {
		expiries["es2plus"] = o.Certificate.Leaf.NotAfter
	}

	return expiries
}

func (c certificatesCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- certificateExpiryDesc
}

func (c certificatesCollector) Collect(ch chan<- prometheus.Metric) {
	for role, notAfter := range c.expiries {
		ch <- prometheus.MustNewConstMetric(certificateExpiryDesc, prometheus.GaugeValue, float64(notAfter.Unix()), role)
	}
}
