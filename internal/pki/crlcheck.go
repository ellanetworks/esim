package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	crlFetchTimeout  = 10 * time.Second
	crlRefreshPeriod = time.Hour
	crlRetryPeriod   = time.Minute
	crlTickPeriod    = time.Minute
	maxCRLBytes      = 4 << 20
)

type CRLChecker struct {
	store  *Store
	client *http.Client
	logger *slog.Logger
	now    func() time.Time
	expiry *prometheus.GaugeVec

	mu      sync.Mutex
	sources map[string]*crlSource
	files   map[string]time.Time
}

type crlSource struct {
	mu        sync.Mutex
	url       string
	file      string
	issuer    *x509.Certificate
	crl       *CRL
	err       error
	fetchedAt time.Time
	retryAt   time.Time
}

// SGP.22 v2.5 section 4.6.1
func NewCRLChecker(store *Store, files []string, logger *slog.Logger) (*CRLChecker, error) {
	c := &CRLChecker{
		store:   store,
		client:  &http.Client{Timeout: crlFetchTimeout},
		logger:  logger,
		now:     time.Now,
		sources: map[string]*crlSource{},
		files:   map[string]time.Time{},
		expiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ellaesim_crl_next_update_timestamp_seconds",
			Help: "Time the CRL held for a distribution point expires, in seconds since the epoch, by url. 0 when no CRL is held.",
		}, []string{"url"}),
	}

	for _, path := range files {
		if err := c.loadFile(path); err != nil {
			return nil, err
		}
	}

	return c, nil
}

func (c *CRLChecker) Collectors() []prometheus.Collector { return []prometheus.Collector{c.expiry} }

func (c *CRLChecker) loadFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("CRL file %s: %w", path, err)
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("CRL file %s: %w", path, err)
	}

	crl, issuer, err := c.parseCIIssued(data)
	if err != nil {
		return fmt.Errorf("CRL file %s: %w", path, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.files[path] = info.ModTime()

	for _, u := range crl.URLs {
		src, ok := c.sources[u]
		if !ok {
			src = &crlSource{url: u}
			c.sources[u] = src
		}

		src.mu.Lock()

		if older(crl, src.crl) {
			src.mu.Unlock()

			return fmt.Errorf("CRL file %s: %w: cRLNumber %s is lower than %s", path, ErrInvalidCRL, crl.List.Number, src.crl.List.Number)
		}

		src.file, src.issuer, src.crl, src.err = path, issuer, crl, nil
		c.observe(src)
		src.mu.Unlock()
	}

	return nil
}

func (c *CRLChecker) parseCIIssued(data []byte) (*CRL, *x509.Certificate, error) {
	der, err := DecodeCRL(data)
	if err != nil {
		return nil, nil, err
	}

	list, err := parseRevocationList(der)
	if err != nil {
		return nil, nil, err
	}

	ci, ok := c.store.Lookup(list.AuthorityKeyId)
	if !ok {
		return nil, nil, fmt.Errorf("%w: issued by no configured CI: authority key identifier %X", ErrInvalidCRL, list.AuthorityKeyId)
	}

	crl, err := ParseCRL(der, ci.Certificate)
	if err != nil {
		return nil, nil, err
	}

	return crl, ci.Certificate, nil
}

func older(crl, than *CRL) bool {
	return than != nil && crl.List.Number != nil && than.List.Number != nil && crl.List.Number.Cmp(than.List.Number) < 0
}

// SGP.22 v2.5 section 2.7
// SGP.22 v2.5 section 4.5.2.2
// SGP.22 v3.1 section 4.6.1
func (c *CRLChecker) CheckRevocation(cert, issuer *x509.Certificate, now time.Time) error {
	urls := CRLURLs(cert)
	if len(urls) == 0 {
		if cert.Equal(issuer) || !c.issuedByCI(issuer) {
			return nil
		}

		return fmt.Errorf("%w: certificate serial %s has no HTTP cRLDistributionPoints", ErrCRLUnavailable, cert.SerialNumber)
	}

	var (
		errs    []error
		covered bool
	)

	for _, u := range urls {
		crl, err := c.crl(u, issuer, now)
		if err != nil {
			errs = append(errs, err)

			continue
		}

		if !crl.Covers(cert) {
			errs = append(errs, fmt.Errorf("the CRL from %s does not cover the certificate", u))

			continue
		}

		if crl.Revoked(cert) {
			return fmt.Errorf("%w: serial %s is listed in the CRL from %s", ErrRevoked, cert.SerialNumber, u)
		}

		covered = true
	}

	if covered {
		return nil
	}

	return fmt.Errorf("%w: %w", ErrCRLUnavailable, errors.Join(errs...))
}

func (c *CRLChecker) issuedByCI(issuer *x509.Certificate) bool {
	ci, ok := c.store.Lookup(issuer.SubjectKeyId)

	return ok && ci.Certificate.Equal(issuer)
}

func (c *CRLChecker) source(u string, issuer *x509.Certificate) *crlSource {
	c.mu.Lock()
	defer c.mu.Unlock()

	src, ok := c.sources[u]
	if !ok {
		src = &crlSource{url: u, issuer: issuer}
		c.sources[u] = src
	}

	return src
}

func (c *CRLChecker) crl(u string, issuer *x509.Certificate, now time.Time) (*CRL, error) {
	src := c.source(u, issuer)

	src.mu.Lock()
	defer src.mu.Unlock()

	if !src.issuer.Equal(issuer) {
		return nil, fmt.Errorf("the CRL from %s is issued by %q, not %q", u, src.issuer.Subject, issuer.Subject)
	}

	if src.file == "" && (src.crl == nil || now.After(src.crl.List.NextUpdate)) && !now.Before(src.retryAt) {
		c.fetch(context.Background(), src, now)
	}

	if src.crl == nil {
		return nil, fmt.Errorf("no CRL from %s: %w", u, src.err)
	}

	if err := src.crl.Current(now); err != nil {
		return nil, err
	}

	return src.crl, nil
}

// SGP.22 v2.5 section 4.6.1
func (c *CRLChecker) fetch(ctx context.Context, src *crlSource, now time.Time) {
	crl, err := c.download(ctx, src)
	if err == nil && older(crl, src.crl) {
		err = fmt.Errorf("%w: cRLNumber %s is lower than %s", ErrInvalidCRL, crl.List.Number, src.crl.List.Number)
	}

	if err != nil {
		c.logger.WarnContext(ctx, "CRL download failed", "url", src.url, "error", err)

		src.err, src.retryAt = err, now.Add(crlRetryPeriod)
		c.observe(src)

		return
	}

	c.logger.InfoContext(ctx, "CRL updated", "url", src.url, "number", crl.List.Number, "next_update", crl.List.NextUpdate,
		"revoked", len(crl.List.RevokedCertificateEntries))

	src.crl, src.err, src.fetchedAt, src.retryAt = crl, nil, now, time.Time{}
	c.observe(src)
}

func (c *CRLChecker) observe(src *crlSource) {
	var next float64
	if src.crl != nil {
		next = float64(src.crl.List.NextUpdate.Unix())
	}

	c.expiry.WithLabelValues(src.url).Set(next)
}

// SGP.22 v2.5 section 4.5.2.1.3
func (c *CRLChecker) download(ctx context.Context, src *crlSource) (*CRL, error) {
	ctx, cancel := context.WithTimeout(ctx, crlFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.client.Do(req) // #nosec G107 G704
	if err != nil {
		return nil, err
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes+1))
	if err != nil {
		return nil, err
	}

	if len(body) > maxCRLBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalidCRL, maxCRLBytes)
	}

	der, err := DecodeCRL(body)
	if err != nil {
		return nil, err
	}

	crl, err := ParseCRL(der, src.issuer)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(crl.URLs, src.url) {
		return nil, fmt.Errorf("%w: issuing distribution point %v does not name %s", ErrInvalidCRL, crl.URLs, src.url)
	}

	return crl, nil
}

// SGP.22 v2.5 section 4.6.1
func (c *CRLChecker) Run(ctx context.Context) {
	ticker := time.NewTicker(crlTickPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Refresh(ctx, c.now())
		}
	}
}

func (c *CRLChecker) Refresh(ctx context.Context, now time.Time) {
	c.mu.Lock()
	files := make(map[string]time.Time, len(c.files))
	sources := make([]*crlSource, 0, len(c.sources))

	for path, mod := range c.files {
		files[path] = mod
	}

	for _, src := range c.sources {
		sources = append(sources, src)
	}
	c.mu.Unlock()

	for path, mod := range files {
		if info, err := os.Stat(path); err == nil && !info.ModTime().Equal(mod) {
			if err := c.loadFile(path); err != nil {
				c.logger.WarnContext(ctx, "CRL file not reloaded", "path", path, "error", err)
			}
		}
	}

	for _, src := range sources {
		src.mu.Lock()

		if src.file == "" && src.due(now) {
			c.fetch(ctx, src, now)
		}

		src.mu.Unlock()
	}
}

func (s *crlSource) due(now time.Time) bool {
	if now.Before(s.retryAt) {
		return false
	}

	if s.crl == nil {
		return true
	}

	next := s.fetchedAt.Add(crlRefreshPeriod)
	if s.crl.List.NextUpdate.Before(next) {
		next = s.crl.List.NextUpdate
	}

	return !now.Before(next)
}

var _ RevocationChecker = (*CRLChecker)(nil)
