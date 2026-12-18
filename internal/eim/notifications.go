package eim

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

var (
	errMissingCertificates = errors.New("eim: the eUICC certificates are needed to restore a compact Notification")
	errNoRestoreData       = errors.New("eim: no RSP session data to restore a compact Profile Installation Result")
)

type restoredNotification struct {
	seq         int64
	der         []byte
	destination string
	pir         *rspasn1.ProfileInstallationResult
	session     *db.EimRSPSession
}

// SGP.32 v1.3 section 5.14.6
func (m *EIM) storeNotifications(ctx context.Context, e db.ManagedEUICC, list [][]byte) ([]int64, error) {
	var (
		acks   []int64
		stored []db.NewEimNotification
	)

	for _, der := range list {
		n, err := m.restoreNotification(ctx, e, der)
		if err != nil && n.seq == 0 {
			m.cfg.Logger.WarnContext(ctx, "discarded a pending Notification without a sequence number", slog.String("eid", e.EID),
				slog.Any("error", err))

			continue
		}

		if errors.Is(err, errMissingCertificates) {
			m.cfg.Logger.InfoContext(ctx, "a pending Notification waits for the eUICC certificates", slog.String("eid", e.EID),
				slog.Int64("seq_number", n.seq))

			if e.EID != "" {
				if err := m.requestCertificates(ctx, e.EID); err != nil {
					return nil, err
				}
			}

			continue
		}

		if err != nil {
			m.cfg.Logger.WarnContext(ctx, "cannot restore a pending Notification", slog.String("eid", e.EID), slog.Any("error", err))
			stored = append(stored, db.NewEimNotification{SeqNumber: n.seq, DER: der, Error: err.Error()})

			if errors.Is(err, errNoRestoreData) {
				acks = append(acks, n.seq)
			}

			continue
		}

		acks = append(acks, n.seq)
		stored = append(stored, db.NewEimNotification{SeqNumber: n.seq, DER: n.der, Destination: n.destination})

		if n.pir != nil {
			if err := m.installationResult(ctx, e.EID, n.pir, n.session); err != nil {
				return nil, err
			}
		}
	}

	return acks, m.cfg.DB.StoreEimNotifications(ctx, e.EID, stored, m.cfg.Now())
}

// SGP.32 v1.3 section 5.7.4
// SGP.32 v1.3 section 5.14.7
func (m *EIM) restoreNotification(ctx context.Context, e db.ManagedEUICC, der []byte) (restoredNotification, error) {
	n, err := rspasn1.DecodeEsipaPendingNotification(der)
	if err != nil {
		return restoredNotification{}, err
	}

	switch {
	case n.CompactProfileInstallationResult != nil:
		return m.restoreCompactPIR(ctx, n.CompactProfileInstallationResult)
	case n.CompactOtherSignedNotification != nil:
		c := n.CompactOtherSignedNotification
		out := restoredNotification{seq: c.TBSOtherNotification.SeqNumber, destination: c.TBSOtherNotification.NotificationAddress}

		if e.EUICCCertificate == nil || e.EUMCertificate == nil {
			return out, errMissingCertificates
		}

		out.der, err = c.Expand(rspasn1.OtherSignedNotificationRestoreData{EUICCCertificate: e.EUICCCertificate, EUMCertificate: e.EUMCertificate})

		return out, err
	}

	full, err := rspasn1.DecodePendingNotification(n.Full)
	if err != nil {
		return restoredNotification{}, err
	}

	out := restoredNotification{der: n.Full}

	switch {
	case full.ProfileInstallationResult != nil:
		pir := full.ProfileInstallationResult
		out.seq, out.destination, out.pir = pir.Data.NotificationMetadata.SeqNumber, pir.Data.NotificationMetadata.NotificationAddress, pir

		if s, err := m.cfg.DB.GetRetainedEimRSPSession(ctx, pir.Data.TransactionID, m.cfg.Now()); err == nil {
			out.destination, out.session = s.SMDPAddress, &s
		} else if !errors.Is(err, db.ErrNotFound) {
			return out, err
		}
	case full.OtherSignedNotification != nil:
		out.seq, out.destination = full.OtherSignedNotification.TBSOtherNotification.SeqNumber,
			full.OtherSignedNotification.TBSOtherNotification.NotificationAddress
	default:
		return out, errors.New("eim: empty pending Notification")
	}

	return out, nil
}

// SGP.32 v1.3 section 5.14.7
func (m *EIM) restoreCompactPIR(ctx context.Context, c *rspasn1.CompactProfileInstallationResult) (restoredNotification, error) {
	out := restoredNotification{seq: c.SeqNumber}

	s, err := m.cfg.DB.GetRetainedEimRSPSession(ctx, c.TransactionID, m.cfg.Now())
	if errors.Is(err, db.ErrNotFound) {
		return out, fmt.Errorf("%w: transaction %X", errNoRestoreData, []byte(c.TransactionID))
	}

	if err != nil {
		return out, err
	}

	restore := rspasn1.ProfileInstallationResultRestoreData{NotificationAddress: s.SMDPAddress}

	if s.SmdpCertificate != nil {
		chain, err := m.cfg.CIs.VerifyServerCertificate(s.SmdpCertificate, pki.RoleDPPb, s.CreatedAt)
		if err != nil {
			return out, err
		}

		restore.SMDPOID = chain.SMDPOID
	}

	if s.ProfileMetadata != nil {
		md, err := rspasn1.DecodeStoreMetadataRequest(s.ProfileMetadata)
		if err != nil {
			return out, err
		}

		restore.ICCID = &md.ICCID
	}

	if out.der, err = c.Expand(restore); err != nil {
		return out, err
	}

	full, err := rspasn1.DecodePendingNotification(out.der)
	if err != nil {
		return out, err
	}

	out.destination, out.pir, out.session = s.SMDPAddress, full.ProfileInstallationResult, &s

	return out, nil
}
