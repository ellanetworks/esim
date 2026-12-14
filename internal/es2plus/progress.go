package es2plus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/google/uuid"
)

const (
	functionHandleProgress = "handleDownloadProgressInfo"
	deliveryTimeout        = 30 * time.Second
	timestampLayout        = "2006-01-02T15:04:05Z"
)

// SGP.22 v2.5 section 5.3.5
// SGP.22 v2.5 section 6.5.2.5
type progressBody struct {
	EID                     string          `json:"eid,omitempty"`
	ICCID                   string          `json:"iccid"`
	ProfileType             string          `json:"profileType"`
	Timestamp               string          `json:"timestamp"`
	NotificationPointID     int             `json:"notificationPointId"`
	NotificationPointStatus executionStatus `json:"notificationPointStatus"`
	ResultData              []byte          `json:"resultData,omitempty"`
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 5.3.5
func (s *Server) Progress(o db.Order, eid string, p es9plus.ProgressPoint) *db.Progress {
	st := executionStatus{Status: statusSuccess}

	if p.Failed {
		st.Status = statusFailed

		if p.Subject != "" {
			st.StatusCodeData = &statusCodeData{SubjectCode: p.Subject, ReasonCode: p.Reason}
		}
	}

	if eid == "" {
		eid = o.EID
	}

	body, err := marshal(progressBody{
		EID: eid, ICCID: o.ICCID, ProfileType: o.ProfileType, Timestamp: s.cfg.Now().UTC().Format(timestampLayout),
		NotificationPointID: p.Point, NotificationPointStatus: st, ResultData: p.ResultData,
	})
	if err != nil {
		s.cfg.Logger.Error("ES2+ progress notification not built", "iccid", o.ICCID, "error", err)
		return nil
	}

	return &db.Progress{Point: p.Point, Body: body}
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SGP.22 v2.5 section 3.6.3
func (s *Server) DeleteEvent(ctx context.Context, o db.Order, ip string) {
	if !o.SMDSRegistered || s.cfg.SMDS == nil {
		return
	}

	ctx = context.WithoutCancel(ctx)

	if err := s.cfg.SMDS.DeleteEvent(ctx, o.SMDSAddress, o.EID, o.MatchingID); err != nil {
		s.auditor.Log(ctx, "smds_delete_event_failed", "system", ip, fmt.Sprintf("Event of profile %s not deleted from SM-DS %s: %v",
			o.ICCID, o.SMDSAddress, err))

		return
	}

	if err := s.cfg.DB.SetSMDSRegistered(ctx, o.ID, false); err != nil {
		s.cfg.Logger.WarnContext(ctx, "SM-DS registration not cleared", "iccid", o.ICCID, "error", err)
	}
}

func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()

	for {
		s.deliver(ctx)

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) deliver(ctx context.Context) {
	pending, err := s.cfg.DB.PendingNotifications(ctx, deliveryBatch)
	if err != nil {
		s.cfg.Logger.WarnContext(ctx, "ES2+ notifications not listed", "error", err)
		return
	}

	now := s.cfg.Now()
	blocked := map[int64]bool{}

	for _, n := range pending {
		if blocked[n.ProfileID] {
			continue
		}

		if n.NextAttemptAt.After(now) {
			blocked[n.ProfileID] = true
			continue
		}

		if !s.attempt(ctx, n, now) {
			blocked[n.ProfileID] = true
		}
	}
}

func retryDelay(attempts int) time.Duration {
	d := firstRetry

	for range attempts {
		if d >= maxRetry {
			return maxRetry
		}

		d *= 2
	}

	return min(d, maxRetry)
}

func (s *Server) attempt(ctx context.Context, n db.ES2PlusNotification, now time.Time) bool {
	err := s.send(ctx, n)
	if err == nil {
		if err := s.cfg.DB.NotificationDelivered(ctx, n.ID, s.cfg.Now()); err != nil {
			s.cfg.Logger.WarnContext(ctx, "ES2+ notification not marked delivered", "id", n.ID, "error", err)
		}

		s.cfg.Metrics.notification(notificationDelivered)

		return true
	}

	s.cfg.Logger.InfoContext(ctx, "ES2+ notification not delivered", "client", n.ClientName, "iccid", n.ICCID, "error", err)

	next := now.Add(retryDelay(n.Attempts))
	if next.Sub(n.CreatedAt) <= retryPeriod {
		if err := s.cfg.DB.NotificationRetry(ctx, n.ID, next); err != nil {
			s.cfg.Logger.WarnContext(ctx, "ES2+ notification retry not scheduled", "id", n.ID, "error", err)
		}

		s.cfg.Metrics.notification(notificationRetried)

		return false
	}

	if err := s.cfg.DB.NotificationFailed(ctx, n.ID); err != nil {
		s.cfg.Logger.WarnContext(ctx, "ES2+ notification not marked failed", "id", n.ID, "error", err)
	}

	s.cfg.Metrics.notification(notificationFailed)
	s.auditor.Log(ctx, "es2plus_notification_failed", "system", "", fmt.Sprintf(
		"Download progress notification %d of profile %s not delivered to ES2+ client %s: %v", n.Point, n.ICCID, n.ClientName, err))

	return true
}

// SGP.22 v2.5 section 5.3.5
// SGP.22 v2.5 section 6.1
// SGP.22 v2.5 section 6.3
// SGP.22 v2.5 section 6.5.1.3
func (s *Server) send(ctx context.Context, n db.ES2PlusNotification) error {
	base, err := url.Parse(n.NotificationURL)
	if err != nil {
		return err
	}

	tlsConfig, err := clientTLS(s.cfg.Certificate, n.TrustAnchor, base.Hostname())
	if err != nil {
		return err
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(n.Body, &fields); err != nil {
		return err
	}

	header, err := json.Marshal(requestHeader{FunctionRequesterIdentifier: s.cfg.SMDPOID, FunctionCallIdentifier: uuid.NewString()})
	if err != nil {
		return err
	}

	fields["header"] = header

	body, err := marshal(fields)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()

	target := strings.TrimSuffix(n.NotificationURL, "/") + pathPrefix + functionHandleProgress

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set(headerAdminProtocol, adminProtocol)
	req.Header.Set("Content-Type", contentTypeJSON)

	transport := &http.Transport{TLSClientConfig: tlsConfig}
	defer transport.CloseIdleConnections()

	resp, err := (&http.Client{Transport: transport}).Do(req) // #nosec G704
	if err != nil {
		return err
	}

	defer func() { _ = resp.Body.Close() }()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))

	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}

	return nil
}
