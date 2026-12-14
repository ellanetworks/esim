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
	ErrProfileTypeUnknown  = errors.New("unknown profile type")
	ErrProfileTypeMismatch = errors.New("the profile is of another profile type")
	ErrNoProfileAvailable  = errors.New("no profile of this type is available")
)

type ES2PlusClient struct {
	ID                          int64
	Name                        string
	FunctionRequesterIdentifier string
	TrustAnchor                 string
	NotificationURL             string
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
}

const es2plusClientColumns = `id, name, function_requester_identifier, trust_anchor, notification_url, created_at, updated_at`

func scanES2PlusClient(s scanner) (ES2PlusClient, error) {
	var (
		c                    ES2PlusClient
		createdAt, updatedAt int64
	)

	if err := s.Scan(&c.ID, &c.Name, &c.FunctionRequesterIdentifier, &c.TrustAnchor, &c.NotificationURL, &createdAt,
		&updatedAt); err != nil {
		return ES2PlusClient{}, err
	}

	c.CreatedAt, c.UpdatedAt = time.Unix(0, createdAt).UTC(), time.Unix(0, updatedAt).UTC()

	return c, nil
}

func (d *DB) CreateES2PlusClient(ctx context.Context, c ES2PlusClient, now time.Time) (_ int64, err error) {
	defer d.observe(ctx, "CreateES2PlusClient", poolWrite, &err)()

	return write(ctx, d, "create ES2+ client", func(tx querier) (int64, error) {
		res, err := tx.ExecContext(ctx, `INSERT INTO es2plus_clients (name, function_requester_identifier, trust_anchor,
			notification_url, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, c.Name, c.FunctionRequesterIdentifier,
			c.TrustAnchor, c.NotificationURL, now.UnixNano(), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return 0, ErrDuplicate
		}

		if err != nil {
			return 0, err
		}

		return res.LastInsertId()
	})
}

func (d *DB) getES2PlusClient(ctx context.Context, where string, arg any) (ES2PlusClient, error) {
	c, err := scanES2PlusClient(d.reader().QueryRowContext(ctx, `SELECT `+es2plusClientColumns+` FROM es2plus_clients WHERE `+
		where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return ES2PlusClient{}, ErrNotFound
	}

	if err != nil {
		return ES2PlusClient{}, fmt.Errorf("get ES2+ client: %w", err)
	}

	return c, nil
}

func (d *DB) GetES2PlusClient(ctx context.Context, name string) (_ ES2PlusClient, err error) {
	defer d.observe(ctx, "GetES2PlusClient", poolRead, &err)()

	return d.getES2PlusClient(ctx, `name = ?`, name)
}

func (d *DB) ES2PlusClientByRequester(ctx context.Context, requester string) (_ ES2PlusClient, err error) {
	defer d.observe(ctx, "ES2PlusClientByRequester", poolRead, &err)()

	return d.getES2PlusClient(ctx, `function_requester_identifier = ?`, requester)
}

func (d *DB) ES2PlusClientByID(ctx context.Context, id int64) (_ ES2PlusClient, err error) {
	defer d.observe(ctx, "ES2PlusClientByID", poolRead, &err)()

	return d.getES2PlusClient(ctx, `id = ?`, id)
}

func (d *DB) ListES2PlusClients(ctx context.Context, page, perPage int) (_ []ES2PlusClient, _ int, err error) {
	defer d.observe(ctx, "ListES2PlusClients", poolRead, &err)()

	var total int
	if err := d.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM es2plus_clients`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list ES2+ clients: %w", err)
	}

	clients := []ES2PlusClient{}

	if err := each(ctx, d.reader(), `SELECT `+es2plusClientColumns+` FROM es2plus_clients ORDER BY name LIMIT ? OFFSET ?`,
		func(s scanner) error {
			c, err := scanES2PlusClient(s)
			if err != nil {
				return err
			}

			clients = append(clients, c)

			return nil
		}, perPage, (page-1)*perPage); err != nil {
		return nil, 0, fmt.Errorf("list ES2+ clients: %w", err)
	}

	return clients, total, nil
}

func (d *DB) AllES2PlusClients(ctx context.Context) (_ []ES2PlusClient, err error) {
	defer d.observe(ctx, "AllES2PlusClients", poolRead, &err)()

	clients := []ES2PlusClient{}

	err = each(ctx, d.reader(), `SELECT `+es2plusClientColumns+` FROM es2plus_clients ORDER BY id`, func(s scanner) error {
		c, err := scanES2PlusClient(s)
		if err != nil {
			return err
		}

		clients = append(clients, c)

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list ES2+ clients: %w", err)
	}

	return clients, nil
}

func (d *DB) UpdateES2PlusClient(ctx context.Context, c ES2PlusClient, now time.Time) (err error) {
	defer d.observe(ctx, "UpdateES2PlusClient", poolWrite, &err)()

	return d.exec(ctx, "update ES2+ client", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE es2plus_clients SET function_requester_identifier = ?, trust_anchor = ?,
			notification_url = ?, updated_at = ? WHERE name = ?`, c.FunctionRequesterIdentifier, c.TrustAnchor, c.NotificationURL,
			now.UnixNano(), c.Name)
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return ErrDuplicate
		}

		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) DeleteES2PlusClient(ctx context.Context, name string) (err error) {
	defer d.observe(ctx, "DeleteES2PlusClient", poolWrite, &err)()

	return d.exec(ctx, "delete ES2+ client", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM es2plus_clients WHERE name = ?`, name)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

type ES2PlusOrder struct {
	ICCID       string
	ProfileType string
	EID         string
	ClientID    int64
}

// SGP.22 v2.5 section 5.3.1
func (d *DB) DownloadOrder(ctx context.Context, o ES2PlusOrder, now time.Time) (_ string, err error) {
	defer d.observe(ctx, "DownloadOrder", poolWrite, &err)()

	return write(ctx, d, "download order", func(tx querier) (string, error) {
		var typeID int64

		if o.ProfileType != "" {
			err := tx.QueryRowContext(ctx, `SELECT id FROM profile_types WHERE name = ?`, o.ProfileType).Scan(&typeID)
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrProfileTypeUnknown
			}

			if err != nil {
				return "", err
			}
		}

		var (
			id          int64
			iccid       string
			state       string
			profileType int64
			eid         sql.NullString
		)

		if o.ICCID == "" {
			err := tx.QueryRowContext(ctx, `SELECT id, iccid FROM profiles WHERE profile_type_id = ? AND state = ?
				ORDER BY created_at, id LIMIT 1`, typeID, string(StateAvailable)).Scan(&id, &iccid)
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrNoProfileAvailable
			}

			if err != nil {
				return "", err
			}

			state = string(StateAvailable)
		} else {
			err := tx.QueryRowContext(ctx, `SELECT p.id, p.iccid, p.state, p.profile_type_id, o.eid FROM profiles p
				LEFT JOIN download_orders o ON o.profile_id = p.id WHERE p.iccid = ?`, o.ICCID).Scan(&id, &iccid, &state,
				&profileType, &eid)
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrNotFound
			}

			if err != nil {
				return "", err
			}

			if typeID != 0 && typeID != profileType {
				return "", ErrProfileTypeMismatch
			}
		}

		to := StateAllocated
		if o.EID != "" {
			to = StateLinked
		}

		switch ProfileState(state) {
		case StateAvailable:
		case to:
			if eid.String == o.EID {
				return iccid, nil
			}

			return "", ErrProfileState
		default:
			return "", ErrProfileState
		}

		if _, err := tx.ExecContext(ctx, `INSERT INTO download_orders (profile_id, eid, es2plus_client_id, created_at)
			VALUES (?, ?, ?, ?)`, id, nullableString(o.EID), nullableID(o.ClientID), now.UnixNano()); err != nil {
			return "", err
		}

		_, err := tx.ExecContext(ctx, `UPDATE profiles SET state = ?, download_attempts = 0, updated_at = ? WHERE id = ?`,
			string(to), now.UnixNano(), id)

		return iccid, err
	})
}

type ES2PlusConfirmation struct {
	OrderID        int64
	ICCID          string
	From           ProfileState
	To             ProfileState
	EID            string
	MatchingID     string
	CCHash         []byte
	SMDSAddress    string
	SMDSRegistered bool
	ClientID       int64
}

// SGP.22 v2.5 section 5.3.2
func (d *DB) ConfirmOrder(ctx context.Context, c ES2PlusConfirmation, now time.Time) (err error) {
	defer d.observe(ctx, "ConfirmOrder", poolWrite, &err)()

	var mid, hash, cc []byte

	if c.MatchingID != "" {
		if mid, err = d.sealSecret([]byte(c.MatchingID), matchingIDSecret.at(c.ICCID)); err != nil {
			return err
		}

		hash = MatchingIDHash(c.MatchingID)
	}

	if c.CCHash != nil {
		if cc, err = d.sealSecret(c.CCHash, ccHashSecret.at(c.ICCID)); err != nil {
			return err
		}
	}

	return d.exec(ctx, "confirm download order", func(tx querier) error {
		var profileID int64

		err := tx.QueryRowContext(ctx, `SELECT p.id FROM profiles p JOIN download_orders o ON o.profile_id = p.id
			WHERE o.id = ? AND p.state = ?`, c.OrderID, string(c.From)).Scan(&profileID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProfileState
		}

		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `UPDATE download_orders SET matching_id_hash = ?, matching_id = ?, eid = ?, cc_hash = ?,
			cc_attempts = 0, smds_address = ?, smds_registered = ?, es2plus_client_id = ? WHERE id = ?`, hash, mid,
			nullableString(c.EID), cc, nullableString(c.SMDSAddress), c.SMDSRegistered, nullableID(c.ClientID), c.OrderID); err != nil {
			if isConstraint(err, sqlite3.ErrConstraintUnique) {
				return ErrDuplicate
			}

			return err
		}

		_, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, updated_at = ? WHERE id = ?`, string(c.To), now.UnixNano(),
			profileID)

		return err
	})
}

// SGP.22 v2.5 section 5.3.4
func (d *DB) ReleaseOrder(ctx context.Context, orderID int64, registered bool, now time.Time) (err error) {
	defer d.observe(ctx, "ReleaseOrder", poolWrite, &err)()

	return d.exec(ctx, "release download order", func(tx querier) error {
		var profileID int64

		err := tx.QueryRowContext(ctx, `SELECT p.id FROM profiles p JOIN download_orders o ON o.profile_id = p.id
			WHERE o.id = ? AND p.state = ?`, orderID, string(StateConfirmed)).Scan(&profileID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProfileState
		}

		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `UPDATE download_orders SET smds_registered = ? WHERE id = ?`, registered,
			orderID); err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, download_attempts = 0, updated_at = ? WHERE id = ?`,
			string(StateReleased), now.UnixNano(), profileID)

		return err
	})
}

func (d *DB) SetSMDSRegistered(ctx context.Context, orderID int64, registered bool) (err error) {
	defer d.observe(ctx, "SetSMDSRegistered", poolWrite, &err)()

	return d.exec(ctx, "set SM-DS registration", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE download_orders SET smds_registered = ? WHERE id = ?`, registered, orderID)
		return err
	})
}

func nullableID(id int64) sql.NullInt64 {
	return sql.NullInt64{Int64: id, Valid: id != 0}
}

type NotificationState string

const (
	NotificationPending   NotificationState = "pending"
	NotificationDelivered NotificationState = "delivered"
	NotificationFailed    NotificationState = "failed"
)

type Progress struct {
	Point int
	Body  []byte
}

// SGP.22 v2.5 section 5.3.5
func queueProgress(ctx context.Context, tx querier, profileID int64, p *Progress, now time.Time) error {
	if p == nil {
		return nil
	}

	_, err := tx.ExecContext(ctx, `INSERT INTO es2plus_notifications (profile_id, client_id, point, body, state, next_attempt_at,
		created_at) SELECT o.profile_id, c.id, ?, ?, ?, ?, ? FROM download_orders o JOIN es2plus_clients c
		ON c.id = o.es2plus_client_id WHERE o.profile_id = ? AND c.notification_url != ''`, p.Point, string(p.Body),
		string(NotificationPending), now.UnixNano(), now.UnixNano(), profileID)

	return err
}

type ES2PlusNotification struct {
	ID              int64
	ProfileID       int64
	ICCID           string
	ClientID        int64
	ClientName      string
	NotificationURL string
	TrustAnchor     string
	Point           int
	Status          string
	Body            []byte
	State           NotificationState
	Attempts        int
	NextAttemptAt   time.Time
	CreatedAt       time.Time
	DeliveredAt     time.Time
}

const notificationColumns = `n.id, n.profile_id, p.iccid, n.client_id, c.name, c.notification_url, c.trust_anchor, n.point,
	coalesce(json_extract(n.body, '$.notificationPointStatus.status'), ''), n.body, n.state, n.attempts, n.next_attempt_at,
	n.created_at, n.delivered_at`

const notificationFrom = ` FROM es2plus_notifications n JOIN profiles p ON p.id = n.profile_id
	JOIN es2plus_clients c ON c.id = n.client_id`

func scanNotification(s scanner) (ES2PlusNotification, error) {
	var (
		n             ES2PlusNotification
		body, state   string
		next, created int64
		delivered     sql.NullInt64
	)

	if err := s.Scan(&n.ID, &n.ProfileID, &n.ICCID, &n.ClientID, &n.ClientName, &n.NotificationURL, &n.TrustAnchor, &n.Point,
		&n.Status, &body, &state, &n.Attempts, &next, &created, &delivered); err != nil {
		return ES2PlusNotification{}, err
	}

	n.Body, n.State = []byte(body), NotificationState(state)
	n.NextAttemptAt, n.CreatedAt = time.Unix(0, next).UTC(), time.Unix(0, created).UTC()

	if delivered.Valid {
		n.DeliveredAt = time.Unix(0, delivered.Int64).UTC()
	}

	return n, nil
}

func (d *DB) listNotifications(ctx context.Context, where string, args ...any) ([]ES2PlusNotification, error) {
	out := []ES2PlusNotification{}

	err := each(ctx, d.reader(), `SELECT `+notificationColumns+notificationFrom+` WHERE `+where, func(s scanner) error {
		n, err := scanNotification(s)
		if err != nil {
			return err
		}

		out = append(out, n)

		return nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("list ES2+ notifications: %w", err)
	}

	return out, nil
}

func (d *DB) PendingNotifications(ctx context.Context, limit int) (_ []ES2PlusNotification, err error) {
	defer d.observe(ctx, "PendingNotifications", poolRead, &err)()

	return d.listNotifications(ctx, `n.state = ? ORDER BY n.id LIMIT ?`, string(NotificationPending), limit)
}

func (d *DB) ProfileNotifications(ctx context.Context, iccid string) (_ []ES2PlusNotification, err error) {
	defer d.observe(ctx, "ProfileNotifications", poolRead, &err)()

	var exists bool
	if err := d.reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM profiles WHERE iccid = ?)`, iccid).
		Scan(&exists); err != nil {
		return nil, fmt.Errorf("list ES2+ notifications: %w", err)
	}

	if !exists {
		return nil, ErrNotFound
	}

	return d.listNotifications(ctx, `p.iccid = ? ORDER BY n.id`, iccid)
}

func (d *DB) NotificationDelivered(ctx context.Context, id int64, now time.Time) (err error) {
	defer d.observe(ctx, "NotificationDelivered", poolWrite, &err)()

	return d.exec(ctx, "mark ES2+ notification delivered", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE es2plus_notifications SET state = ?, attempts = attempts + 1, delivered_at = ?
			WHERE id = ? AND state = ?`, string(NotificationDelivered), now.UnixNano(), id, string(NotificationPending))

		return err
	})
}

func (d *DB) NotificationRetry(ctx context.Context, id int64, next time.Time) (err error) {
	defer d.observe(ctx, "NotificationRetry", poolWrite, &err)()

	return d.exec(ctx, "retry ES2+ notification", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE es2plus_notifications SET attempts = attempts + 1, next_attempt_at = ?
			WHERE id = ? AND state = ?`, next.UnixNano(), id, string(NotificationPending))

		return err
	})
}

func (d *DB) NotificationFailed(ctx context.Context, id int64) (err error) {
	defer d.observe(ctx, "NotificationFailed", poolWrite, &err)()

	return d.exec(ctx, "fail ES2+ notification", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE es2plus_notifications SET state = ?, attempts = attempts + 1 WHERE id = ? AND state = ?`,
			string(NotificationFailed), id, string(NotificationPending))

		return err
	})
}
