package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mattn/go-sqlite3"
)

var (
	ErrSessionStep      = errors.New("the RSP session is not at this step")
	ErrTooManySessions  = errors.New("too many live RSP sessions")
	ErrTooManyInitiated = errors.New("too many initiated RSP sessions from this source")
)

type SessionStep string

const (
	StepInitiated     SessionStep = "initiated"
	StepAuthenticated SessionStep = "authenticated"
)

type RSPSession struct {
	TransactionID    []byte
	Step             SessionStep
	ServerChallenge  []byte
	EUICCCISKI       []byte
	V3               bool
	Source           string
	SVN              []byte
	EID              string
	OrderID          int64
	EUICCCertificate []byte
	SmdpSignature2   []byte
	ProfileMetadata  []byte
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

func (d *DB) CreateRSPSession(ctx context.Context, s RSPSession, maxLive, maxInitiatedPerSource int) (err error) {
	defer d.observe(ctx, "CreateRSPSession", poolWrite, &err)()

	return d.exec(ctx, "create RSP session", func(tx querier) error {
		now := s.CreatedAt.UnixNano()

		var initiated int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM rsp_sessions WHERE source = ? AND step = ? AND expires_at > ?`,
			s.Source, string(StepInitiated), now).Scan(&initiated); err != nil {
			return err
		}

		if initiated >= maxInitiatedPerSource {
			return ErrTooManyInitiated
		}

		var live int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM rsp_sessions WHERE expires_at > ?`, now).Scan(&live); err != nil {
			return err
		}

		if live >= maxLive {
			return ErrTooManySessions
		}

		_, err := tx.ExecContext(ctx, `INSERT INTO rsp_sessions (transaction_id, step, server_challenge, euicc_ci_ski, v3,
			source, svn, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, s.TransactionID, string(StepInitiated),
			s.ServerChallenge, s.EUICCCISKI, s.V3, s.Source, s.SVN, now, s.ExpiresAt.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintPrimaryKey) {
			return ErrDuplicate
		}

		return err
	})
}

func (d *DB) GetRSPSession(ctx context.Context, txid []byte, now time.Time) (_ RSPSession, err error) {
	defer d.observe(ctx, "GetRSPSession", poolRead, &err)()

	var (
		s                    RSPSession
		step                 string
		eid                  sql.NullString
		orderID              sql.NullInt64
		createdAt, expiresAt int64
	)

	err = d.reader().QueryRowContext(ctx, `SELECT transaction_id, step, server_challenge, euicc_ci_ski, v3, source, svn, eid,
		order_id, euicc_certificate, smdp_signature2, profile_metadata, created_at, expires_at FROM rsp_sessions
		WHERE transaction_id = ? AND expires_at > ?`, txid, now.UnixNano()).Scan(&s.TransactionID, &step, &s.ServerChallenge,
		&s.EUICCCISKI, &s.V3, &s.Source, &s.SVN, &eid, &orderID, &s.EUICCCertificate, &s.SmdpSignature2, &s.ProfileMetadata,
		&createdAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RSPSession{}, ErrNotFound
	}

	if err != nil {
		return RSPSession{}, fmt.Errorf("get RSP session: %w", err)
	}

	s.Step, s.EID, s.OrderID = SessionStep(step), eid.String, orderID.Int64
	s.CreatedAt, s.ExpiresAt = time.Unix(0, createdAt).UTC(), time.Unix(0, expiresAt).UTC()

	return s, nil
}

func (d *DB) DeleteRSPSession(ctx context.Context, txid []byte) (err error) {
	defer d.observe(ctx, "DeleteRSPSession", poolWrite, &err)()

	return d.exec(ctx, "delete RSP session", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM rsp_sessions WHERE transaction_id = ?`, txid)
		return err
	})
}

func (d *DB) DeleteExpiredRSPSessions(ctx context.Context, now time.Time) (err error) {
	defer d.observe(ctx, "DeleteExpiredRSPSessions", poolWrite, &err)()

	return d.exec(ctx, "delete expired RSP sessions", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM rsp_sessions WHERE expires_at <= ?`, now.UnixNano())
		return err
	})
}

type EUICC struct {
	EID              string
	EUICCCertificate []byte
	EUMCertificate   []byte
	EUICCInfo2       []byte
	DeviceInfo       []byte
	UpdatedAt        time.Time
}

type Authentication struct {
	TransactionID   []byte
	OrderID         int64
	SmdpSignature2  []byte
	ProfileMetadata []byte
	EUICC           EUICC
	ExpiresAt       time.Time
}

// SGP.22 v2.5 section 5.6.3
func (d *DB) CountDownloadAttempt(ctx context.Context, orderID int64, maxAttempts int, now time.Time, progress *Progress) (exceeded bool, err error) {
	defer d.observe(ctx, "CountDownloadAttempt", poolWrite, &err)()

	err = d.exec(ctx, "count download attempt", func(tx querier) error {
		var attempts int

		if err := tx.QueryRowContext(ctx, `UPDATE profiles SET download_attempts = download_attempts + 1, updated_at = ?
			WHERE id = (SELECT profile_id FROM download_orders WHERE id = ?) RETURNING download_attempts`, now.UnixNano(),
			orderID).Scan(&attempts); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}

			return err
		}

		if attempts <= maxAttempts {
			return nil
		}

		exceeded = true

		var profileID int64

		if err := tx.QueryRowContext(ctx, `UPDATE profiles SET state = ? WHERE id = (SELECT profile_id FROM download_orders
			WHERE id = ?) RETURNING id`, string(StateError), orderID).Scan(&profileID); err != nil {
			return err
		}

		return queueProgress(ctx, tx, profileID, progress, now)
	})

	return exceeded, err
}

func (d *DB) Authenticate(ctx context.Context, a Authentication, now time.Time) (err error) {
	defer d.observe(ctx, "Authenticate", poolWrite, &err)()

	e := a.EUICC

	return d.exec(ctx, "authenticate RSP session", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE rsp_sessions SET step = ?, eid = ?, order_id = ?, euicc_certificate = ?,
			smdp_signature2 = ?, profile_metadata = ?, expires_at = ? WHERE transaction_id = ? AND step = ?`,
			string(StepAuthenticated), e.EID, a.OrderID, e.EUICCCertificate, a.SmdpSignature2, a.ProfileMetadata,
			a.ExpiresAt.UnixNano(), a.TransactionID, string(StepInitiated))
		if err != nil {
			return err
		}

		if err := checkAffected(res); err != nil {
			return ErrSessionStep
		}

		_, err = tx.ExecContext(ctx, `INSERT INTO euiccs (eid, euicc_certificate, eum_certificate, euicc_info2, device_info,
			updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (eid) DO UPDATE SET euicc_certificate = excluded.euicc_certificate,
			eum_certificate = excluded.eum_certificate, euicc_info2 = excluded.euicc_info2, device_info = excluded.device_info,
			updated_at = excluded.updated_at`, e.EID, e.EUICCCertificate, e.EUMCertificate, e.EUICCInfo2, e.DeviceInfo,
			now.UnixNano())

		return err
	})
}

func (d *DB) GetEUICC(ctx context.Context, eid string) (_ EUICC, err error) {
	defer d.observe(ctx, "GetEUICC", poolRead, &err)()

	var (
		e         EUICC
		updatedAt int64
	)

	err = d.reader().QueryRowContext(ctx, `SELECT eid, euicc_certificate, eum_certificate, euicc_info2, device_info, updated_at
		FROM euiccs WHERE eid = ?`, eid).Scan(&e.EID, &e.EUICCCertificate, &e.EUMCertificate, &e.EUICCInfo2, &e.DeviceInfo,
		&updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return EUICC{}, ErrNotFound
	}

	if err != nil {
		return EUICC{}, fmt.Errorf("get eUICC: %w", err)
	}

	e.UpdatedAt = time.Unix(0, updatedAt).UTC()

	return e, nil
}

// SGP.22 v2.5 section 3.1.6
func (d *DB) SetProfileState(ctx context.Context, profileID int64, from []ProfileState, to ProfileState, now time.Time, progress *Progress) (err error) {
	defer d.observe(ctx, "SetProfileState", poolWrite, &err)()

	return d.exec(ctx, "set profile state", func(tx querier) error {
		var state string

		err := tx.QueryRowContext(ctx, `SELECT state FROM profiles WHERE id = ?`, profileID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		if !containsState(from, ProfileState(state)) {
			return ErrProfileState
		}

		if _, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, updated_at = ? WHERE id = ?`, string(to), now.UnixNano(),
			profileID); err != nil {
			return err
		}

		return queueProgress(ctx, tx, profileID, progress, now)
	})
}

func containsState(states []ProfileState, s ProfileState) bool {
	for _, v := range states {
		if v == s {
			return true
		}
	}

	return false
}

// SGP.22 v2.5 section 5.6.2
func (d *DB) CountConfirmationCodeAttempt(ctx context.Context, orderID int64, maxAttempts int, now time.Time, progress *Progress) (exceeded bool, err error) {
	defer d.observe(ctx, "CountConfirmationCodeAttempt", poolWrite, &err)()

	err = d.exec(ctx, "count confirmation code attempt", func(tx querier) error {
		var (
			attempts  int
			profileID int64
		)

		if err := tx.QueryRowContext(ctx, `UPDATE download_orders SET cc_attempts = cc_attempts + 1 WHERE id = ?
			RETURNING cc_attempts, profile_id`, orderID).Scan(&attempts, &profileID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}

			return err
		}

		if attempts < maxAttempts {
			return nil
		}

		exceeded = true

		if _, err := tx.ExecContext(ctx, `UPDATE profiles SET state = ?, updated_at = ? WHERE id = ?`, string(StateError),
			now.UnixNano(), profileID); err != nil {
			return err
		}

		return queueProgress(ctx, tx, profileID, progress, now)
	})

	return exceeded, err
}

type Binding struct {
	OrderID          int64
	TransactionID    []byte
	EID              string
	BPP              []byte
	EUICCOtpk        []byte
	ProfileMetadata  []byte
	EUICCCertificate []byte
	SessionExpiresAt time.Time
	Progress         *Progress
}

type OrderBinding struct {
	ProfileMetadata  []byte
	EUICCCertificate []byte
}

func (d *DB) GetOrderBinding(ctx context.Context, orderID int64) (_ OrderBinding, err error) {
	defer d.observe(ctx, "GetOrderBinding", poolRead, &err)()

	var b OrderBinding

	err = d.reader().QueryRowContext(ctx, `SELECT profile_metadata, euicc_certificate FROM order_bindings WHERE order_id = ?`,
		orderID).Scan(&b.ProfileMetadata, &b.EUICCCertificate)
	if errors.Is(err, sql.ErrNoRows) {
		return OrderBinding{}, ErrNotFound
	}

	if err != nil {
		return OrderBinding{}, fmt.Errorf("get order binding: %w", err)
	}

	return b, nil
}

// SGP.22 v2.5 section 5.6.2
func (d *DB) Bind(ctx context.Context, o Order, b Binding, now time.Time) (err error) {
	defer d.observe(ctx, "Bind", poolWrite, &err)()

	sealed, err := d.sealSecret(b.BPP, bppSecret.at(o.ICCID))
	if err != nil {
		return err
	}

	return d.exec(ctx, "bind profile package", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE download_orders SET transaction_id = ?, eid = ?, bpp = ?, bpp_euicc_otpk = ?
			WHERE id = ? AND (eid IS NULL OR eid = ?)`, b.TransactionID, b.EID, sealed, b.EUICCOtpk, b.OrderID, b.EID)
		if err != nil {
			return err
		}

		if err := checkAffected(res); err != nil {
			return ErrProfileState
		}

		if _, err := tx.ExecContext(ctx, `INSERT INTO order_bindings (order_id, profile_metadata, euicc_certificate) VALUES (?, ?, ?)
			ON CONFLICT (order_id) DO UPDATE SET profile_metadata = excluded.profile_metadata,
			euicc_certificate = excluded.euicc_certificate`, b.OrderID, b.ProfileMetadata,
			b.EUICCCertificate); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `UPDATE rsp_sessions SET expires_at = min(expires_at, ?) WHERE transaction_id = ?`,
			b.SessionExpiresAt.UnixNano(), b.TransactionID); err != nil {
			return err
		}

		res, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, updated_at = ? WHERE id = ? AND state IN (?, ?)`,
			string(StateDownloaded), now.UnixNano(), o.ProfileID, string(StateReleased), string(StateDownloaded))
		if err != nil {
			return err
		}

		if err := checkAffected(res); err != nil {
			return err
		}

		return queueProgress(ctx, tx, o.ProfileID, b.Progress, now)
	})
}

type Notification struct {
	EID           string
	SeqNumber     int64
	Operation     int
	ICCID         string
	TransactionID []byte
	Result        string
	ReceivedAt    time.Time
}

func insertNotification(ctx context.Context, tx querier, n Notification) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO notifications (eid, seq_number, operation, iccid, transaction_id, result,
		received_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, n.EID, n.SeqNumber, n.Operation, nullableString(n.ICCID), n.TransactionID,
		n.Result, n.ReceivedAt.UnixNano())
	if isConstraint(err, sqlite3.ErrConstraintUnique) {
		return ErrDuplicate
	}

	return err
}

func (d *DB) RecordNotification(ctx context.Context, n Notification) (duplicate bool, err error) {
	defer d.observe(ctx, "RecordNotification", poolWrite, &err)()

	err = d.exec(ctx, "record notification", func(tx querier) error { return insertNotification(ctx, tx, n) })
	if errors.Is(err, ErrDuplicate) {
		return true, nil
	}

	return false, err
}

type InstallationResult struct {
	Notification Notification
	ProfileID    int64
	From         []ProfileState
	To           ProfileState
	Audit        []AuditLog
	Progress     *Progress
}

// SGP.22 v2.5 section 3.5
// SGP.21 v2.7 section 4.10.2
func (d *DB) RecordInstallationResult(ctx context.Context, r InstallationResult) (duplicate, applied bool, err error) {
	defer d.observe(ctx, "RecordInstallationResult", poolWrite, &err)()

	err = d.exec(ctx, "record installation result", func(tx querier) error {
		if err := insertNotification(ctx, tx, r.Notification); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM rsp_sessions WHERE transaction_id = ?`, r.Notification.TransactionID); err != nil {
			return err
		}

		var state string

		err := tx.QueryRowContext(ctx, `SELECT state FROM profiles WHERE id = ?`, r.ProfileID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}

		if err != nil || !containsState(r.From, ProfileState(state)) {
			return err
		}

		applied = true

		addPendingAudit(ctx, r.Audit...)

		if _, err := tx.ExecContext(ctx, `UPDATE profiles SET state = ?, updated_at = ? WHERE id = ?`, string(r.To),
			r.Notification.ReceivedAt.UnixNano(), r.ProfileID); err != nil {
			return err
		}

		if _, err = tx.ExecContext(ctx, `UPDATE download_orders SET bpp = NULL, bpp_euicc_otpk = NULL WHERE profile_id = ?`,
			r.ProfileID); err != nil {
			return err
		}

		return queueProgress(ctx, tx, r.ProfileID, r.Progress, r.Notification.ReceivedAt)
	})
	if errors.Is(err, ErrDuplicate) {
		return true, false, nil
	}

	return false, applied, err
}
