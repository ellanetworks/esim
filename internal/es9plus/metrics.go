package es9plus

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	functionInitiateAuthentication = "initiateAuthentication"
	functionAuthenticateClient     = "authenticateClient"
	functionGetBoundProfilePackage = "getBoundProfilePackage"
	functionHandleNotification     = "handleNotification"
	functionCancelSession          = "cancelSession"
	functionUnknown                = "unknown"

	resultSuccess = "success"
	resultError   = "error"

	installationInstalled = "installed"
	installationFailed    = "failed"
)

var functions = []string{
	functionInitiateAuthentication, functionAuthenticateClient, functionGetBoundProfilePackage, functionHandleNotification,
	functionCancelSession,
}

var failureResults = []string{
	subjectProtocolFormat + "/" + reasonInvalid,
	subjectProtocolFormat + "/" + reasonMissing,
	subjectProtocolVersion + "/" + reasonMissing,
	subjectProtocolVersion + "/" + reasonUnsupported,
	subjectEUICC + "/" + reasonVerification,
	subjectEUICC + "/" + reasonInsufficientMem,
	subjectEID + "/" + reasonRefused,
	subjectEUMCertificate + "/" + reasonVerification,
	subjectEUMCertificate + "/" + reasonExpired,
	subjectEUICCCert + "/" + reasonVerification,
	subjectEUICCCert + "/" + reasonExpired,
	subjectProfile + "/" + reasonNotAllowed,
	subjectProfileType + "/" + reasonStoppedOnWarning,
	subjectMatchingID + "/" + reasonRefused,
	subjectCC + "/" + reasonMissing,
	subjectCC + "/" + reasonRefused,
	subjectCC + "/" + reasonRetriesExceeded,
	subjectSMDP + "/" + reasonInvalidAssoc,
	subjectSMDPAddress + "/" + reasonRefused,
	subjectSecurityConfig + "/" + reasonUnsupported,
	subjectSVN + "/" + reasonUnsupported,
	subjectSMDPCertificate + "/" + reasonUnavailable,
	subjectDownloadOrder + "/" + reasonRetriesExceeded,
	subjectTransactionID + "/" + reasonUnknown,
	subjectCIPublicKey + "/" + reasonUnknown,
}

var unknownResults = []string{
	subjectProtocolFormat + "/" + reasonInvalid,
	subjectProtocolVersion + "/" + reasonMissing,
	subjectProtocolVersion + "/" + reasonUnsupported,
}

type Metrics struct {
	requests      *prometheus.CounterVec
	duration      *prometheus.HistogramVec
	installations *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_es9plus_requests_total",
			Help: "ES9+ requests, by function and result: success, error, or the subject and reason codes of the failure.",
		}, []string{"function", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:                            "ellaesim_es9plus_request_duration_seconds",
			Help:                            "Duration of ES9+ requests, by function.",
			Buckets:                         []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
			NativeHistogramBucketFactor:     1.1,
			NativeHistogramMaxBucketNumber:  100,
			NativeHistogramMinResetDuration: time.Hour,
		}, []string{"function"}),
		installations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ellaesim_profile_installations_total",
			Help: "Profile installation results reported by eUICCs, by result.",
		}, []string{"result"}),
	}

	for _, f := range functions {
		m.duration.WithLabelValues(f)

		for _, r := range append([]string{resultSuccess, resultError}, failureResults...) {
			m.requests.WithLabelValues(f, r)
		}
	}

	m.duration.WithLabelValues(functionUnknown)

	for _, r := range unknownResults {
		m.requests.WithLabelValues(functionUnknown, r)
	}

	for _, r := range []string{installationInstalled, installationFailed} {
		m.installations.WithLabelValues(r)
	}

	return m
}

func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.requests, m.duration, m.installations}
}

func (m *Metrics) observe(function, result string, d time.Duration) {
	if m == nil {
		return
	}

	m.requests.WithLabelValues(function, result).Inc()
	m.duration.WithLabelValues(function).Observe(d.Seconds())
}

func (m *Metrics) installation(result string) {
	if m != nil {
		m.installations.WithLabelValues(result).Inc()
	}
}
