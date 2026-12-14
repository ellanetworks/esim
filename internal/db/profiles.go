package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/upp"
	"github.com/mattn/go-sqlite3"
)

// SGP.22 v2.5 section 3.1.6
type ProfileState string

// SGP.22 v2.5 section 3.1.6
const (
	StateAvailable   ProfileState = "available"
	StateAllocated   ProfileState = "allocated"
	StateLinked      ProfileState = "linked"
	StateConfirmed   ProfileState = "confirmed"
	StateReleased    ProfileState = "released"
	StateDownloaded  ProfileState = "downloaded"
	StateInstalled   ProfileState = "installed"
	StateError       ProfileState = "error"
	StateUnavailable ProfileState = "unavailable"
)

var (
	ErrProfileState    = errors.New("the profile state does not allow this operation")
	ErrProfileTypeUsed = errors.New("the profile type is used by profiles")
	ErrDuplicateKi     = errors.New("duplicate Ki")
)

func KiHash(key, ki []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(ki)

	return mac.Sum(nil)
}

func (d *DB) kiHashKey(ctx context.Context) ([]byte, error) {
	var raw []byte
	if err := d.reader().QueryRowContext(ctx, `SELECT key FROM ki_hash_key WHERE id = 1`).Scan(&raw); err != nil {
		return nil, fmt.Errorf("read the Ki hash key: %w", err)
	}

	return d.openSecret(raw, kiHashKeyAt)
}

type Profile struct {
	ID               int64
	ProfileType      string
	ICCID            string
	IMSI             string
	MNCLength        int
	MSISDN           string
	IMSDomain        string
	SUCI             *upp.SUCIParameters
	LastUsedSQN      uint64
	ISIM             bool
	UPPSize          int
	AllowFieldTest   bool
	State            ProfileState
	DownloadAttempts int
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

type ProfileCodes struct {
	PIN1 string `json:"pin1"`
	PUK1 string `json:"puk1"`
	PIN2 string `json:"pin2"`
	PUK2 string `json:"puk2"`
	ADM1 string `json:"adm1"`
}

type NewProfile struct {
	Profile
	Ki    []byte
	OPc   []byte
	Codes ProfileCodes
	UPP   []byte
}

const tableProfiles = "profiles"

func (d *DB) CreateProfile(ctx context.Context, p NewProfile, now time.Time) (_ int64, err error) {
	defer d.observe(ctx, "CreateProfile", poolWrite, &err)()

	codes, err := json.Marshal(p.Codes)
	if err != nil {
		return 0, err
	}

	defer clear(codes)

	hashKey, err := d.kiHashKey(ctx)
	if err != nil {
		return 0, err
	}

	kiHash := KiHash(hashKey, p.Ki)
	clear(hashKey)

	ppk, err := bpp.NewPPK(nil)
	if err != nil {
		return 0, err
	}
	defer ppk.Zeroize()

	ppp, err := bpp.Protect(p.UPP, ppk)
	if err != nil {
		return 0, err
	}

	keys := ppk.Bytes()
	defer clear(keys)

	sealed := map[string][]byte{}

	for _, v := range []struct {
		secret rowSecret
		plain  []byte
	}{{kiSecret, p.Ki}, {opcSecret, p.OPc}, {codesSecret, codes}, {pppSecret, ppp}, {ppkSecret, keys}} {
		if sealed[v.secret.column], err = d.sealSecret(v.plain, v.secret.at(p.ICCID)); err != nil {
			return 0, err
		}
	}

	var keyID sql.NullInt64

	var (
		publicKey []byte
		ri        sql.NullString
	)

	if s := p.SUCI; s != nil {
		keyID = sql.NullInt64{Int64: int64(s.KeyID), Valid: true}
		publicKey = s.PublicKey
		ri = sql.NullString{String: s.RoutingIndicator, Valid: true}
	}

	return write(ctx, d, "create profile", func(tx querier) (int64, error) {
		var typeID int64

		err := tx.QueryRowContext(ctx, `SELECT id FROM profile_types WHERE name = ?`, p.ProfileType).Scan(&typeID)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}

		if err != nil {
			return 0, err
		}

		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM profiles WHERE iccid = ? OR imsi = ?)`, p.ICCID,
			p.IMSI).Scan(&used); err != nil {
			return 0, err
		}

		if used {
			return 0, ErrDuplicate
		}

		res, err := tx.ExecContext(ctx, `INSERT INTO profiles (profile_type_id, iccid, imsi, mnc_length, msisdn, ims_domain,
			suci_key_id, suci_public_key, suci_routing_indicator, last_used_sqn, isim, ki, ki_hash, opc, codes,
			ppp, ppk, upp_size, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			typeID, p.ICCID, p.IMSI, p.MNCLength, nullableString(p.MSISDN), nullableString(p.IMSDomain), keyID, publicKey, ri,
			int64(p.LastUsedSQN), p.ISIM, sealed["ki"], kiHash, sealed["opc"], sealed["codes"], sealed["ppp"], sealed["ppk"], // #nosec G115
			len(p.UPP), string(StateAvailable), now.UnixNano(), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintUnique) && strings.Contains(err.Error(), "profiles.ki_hash") {
			return 0, ErrDuplicateKi
		}

		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return 0, ErrDuplicate
		}

		if err != nil {
			return 0, err
		}

		return res.LastInsertId()
	})
}

const profileColumns = `p.id, t.name, p.iccid, p.imsi, p.mnc_length, p.msisdn, p.ims_domain, p.suci_key_id, p.suci_public_key,
	p.suci_routing_indicator, p.last_used_sqn, p.isim, p.upp_size, t.allow_field_test_euiccs, p.state,
	p.download_attempts, p.created_at, p.updated_at`

const profileFrom = ` FROM profiles p JOIN profile_types t ON t.id = p.profile_type_id`

func scanProfile(s scanner) (Profile, error) {
	var (
		p                    Profile
		msisdn, domain, ri   sql.NullString
		keyID                sql.NullInt64
		publicKey            []byte
		sqn                  int64
		state                string
		createdAt, updatedAt int64
	)

	if err := s.Scan(&p.ID, &p.ProfileType, &p.ICCID, &p.IMSI, &p.MNCLength, &msisdn, &domain, &keyID, &publicKey, &ri, &sqn,
		&p.ISIM, &p.UPPSize, &p.AllowFieldTest, &state, &p.DownloadAttempts, &createdAt,
		&updatedAt); err != nil {
		return Profile{}, err
	}

	p.MSISDN, p.IMSDomain, p.State = msisdn.String, domain.String, ProfileState(state)
	p.LastUsedSQN = uint64(sqn) // #nosec G115

	if keyID.Valid {
		p.SUCI = &upp.SUCIParameters{KeyID: byte(keyID.Int64), PublicKey: publicKey, RoutingIndicator: ri.String} // #nosec G115
	}

	p.CreatedAt = time.Unix(0, createdAt).UTC()
	p.UpdatedAt = time.Unix(0, updatedAt).UTC()

	return p, nil
}

func (d *DB) GetProfile(ctx context.Context, iccid string) (_ Profile, err error) {
	defer d.observe(ctx, "GetProfile", poolRead, &err)()

	p, err := scanProfile(d.reader().QueryRowContext(ctx, `SELECT `+profileColumns+profileFrom+` WHERE p.iccid = ?`, iccid))
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrNotFound
	}

	if err != nil {
		return Profile{}, fmt.Errorf("get profile: %w", err)
	}

	return p, nil
}

type ProfileFilter struct {
	ProfileType string
	State       ProfileState
}

var ProfileStates = []ProfileState{
	StateAvailable, StateAllocated, StateLinked, StateConfirmed, StateReleased, StateDownloaded, StateInstalled, StateError,
	StateUnavailable,
}

func (d *DB) ListProfiles(ctx context.Context, f ProfileFilter, page, perPage int) (_ []Profile, _ int, err error) {
	defer d.observe(ctx, "ListProfiles", poolRead, &err)()

	var (
		conds []string
		args  []any
	)

	if f.ProfileType != "" {
		conds, args = append(conds, `t.name = ?`), append(args, f.ProfileType)
	}

	if f.State != "" {
		conds, args = append(conds, `p.state = ?`), append(args, string(f.State))
	}

	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}

	var total int
	if err := d.reader().QueryRowContext(ctx, `SELECT COUNT(*)`+profileFrom+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list profiles: %w", err)
	}

	profiles := []Profile{}

	if err := each(ctx, d.reader(), `SELECT `+profileColumns+profileFrom+where+` ORDER BY p.iccid LIMIT ? OFFSET ?`,
		func(s scanner) error {
			p, err := scanProfile(s)
			if err != nil {
				return err
			}

			profiles = append(profiles, p)

			return nil
		}, append(args, perPage, (page-1)*perPage)...); err != nil {
		return nil, 0, fmt.Errorf("list profiles: %w", err)
	}

	return profiles, total, nil
}

func (d *DB) CountProfilesByState(ctx context.Context) (_ map[ProfileState]int, err error) {
	defer d.observe(ctx, "CountProfilesByState", poolRead, &err)()

	counts := map[ProfileState]int{}

	if err := each(ctx, d.reader(), `SELECT state, COUNT(*) FROM profiles GROUP BY state`, func(s scanner) error {
		var (
			state string
			n     int
		)

		if err := s.Scan(&state, &n); err != nil {
			return err
		}

		counts[ProfileState(state)] = n

		return nil
	}); err != nil {
		return nil, fmt.Errorf("count profiles: %w", err)
	}

	return counts, nil
}

func (d *DB) DeleteProfile(ctx context.Context, iccid string) (err error) {
	defer d.observe(ctx, "DeleteProfile", poolWrite, &err)()

	return d.exec(ctx, "delete profile", func(tx querier) error {
		var state string

		err := tx.QueryRowContext(ctx, `SELECT state FROM profiles WHERE iccid = ?`, iccid).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		switch ProfileState(state) {
		case StateAllocated, StateLinked, StateConfirmed, StateReleased, StateDownloaded:
			return ErrProfileState
		}

		_, err = tx.ExecContext(ctx, `DELETE FROM profiles WHERE iccid = ?`, iccid)

		return err
	})
}

func (d *DB) ProfilePackage(ctx context.Context, id int64) (_ []byte, _ *bpp.PPK, err error) {
	defer d.observe(ctx, "ProfilePackage", poolRead, &err)()

	var (
		iccid                string
		sealedPPP, sealedPPK []byte
	)

	if err := d.reader().QueryRowContext(ctx, `SELECT iccid, ppp, ppk FROM profiles WHERE id = ?`, id).
		Scan(&iccid, &sealedPPP, &sealedPPK); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}

		return nil, nil, fmt.Errorf("read profile package: %w", err)
	}

	return d.openPackage(iccid, sealedPPP, sealedPPK)
}

func (d *DB) openPackage(iccid string, sealedPPP, sealedPPK []byte) ([]byte, *bpp.PPK, error) {
	ppp, err := d.openSecretOf(sealedPPP, pppSecret.at(iccid))
	if err != nil {
		return nil, nil, err
	}

	keys, err := d.openSecretOf(sealedPPK, ppkSecret.at(iccid))
	if err != nil {
		return nil, nil, err
	}
	defer clear(keys)

	ppk, err := bpp.ParsePPK(keys)
	if err != nil {
		return nil, nil, err
	}

	return ppp, ppk, nil
}

func (d *DB) ProfileSecrets(ctx context.Context, iccid string) (_ NewProfile, err error) {
	defer d.observe(ctx, "ProfileSecrets", poolRead, &err)()

	var ki, opc, codes, ppp, ppk []byte

	if err := d.reader().QueryRowContext(ctx, `SELECT ki, opc, codes, ppp, ppk FROM profiles WHERE iccid = ?`, iccid).
		Scan(&ki, &opc, &codes, &ppp, &ppk); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NewProfile{}, ErrNotFound
		}

		return NewProfile{}, fmt.Errorf("read profile secrets: %w", err)
	}

	var p NewProfile

	plain := map[string][]byte{}

	for _, v := range []struct {
		secret rowSecret
		raw    []byte
	}{{kiSecret, ki}, {opcSecret, opc}, {codesSecret, codes}} {
		if plain[v.secret.column], err = d.openSecretOf(v.raw, v.secret.at(iccid)); err != nil {
			return NewProfile{}, err
		}
	}

	pkg, keys, err := d.openPackage(iccid, ppp, ppk)
	if err != nil {
		return NewProfile{}, err
	}
	defer keys.Zeroize()

	p.Ki, p.OPc = plain["ki"], plain["opc"]

	if p.UPP, err = bpp.Unprotect(pkg, keys); err != nil {
		return NewProfile{}, err
	}

	if err := json.Unmarshal(plain["codes"], &p.Codes); err != nil {
		return NewProfile{}, err
	}

	clear(plain["codes"])

	return p, nil
}

type Order struct {
	ID               int64
	ProfileID        int64
	ICCID            string
	ProfileType      string
	MatchingID       string
	EID              string
	ClientID         int64
	ClientName       string
	SMDSAddress      string
	SMDSRegistered   bool
	CCRequired       bool
	CCAttempts       int
	TransactionID    []byte
	BPPEUICCOtpk     []byte
	State            ProfileState
	DownloadAttempts int
	CreatedAt        time.Time
	ExpiresAt        time.Time
	SecretsErr       error
}

type NewOrder struct {
	ICCID      string
	MatchingID string
	EID        string
	CCHash     []byte
	ExpiresAt  time.Time
}

const tableOrders = "download_orders"

func MatchingIDHash(matchingID string) []byte {
	sum := sha256.Sum256([]byte(matchingID))
	return sum[:]
}

// SGP.22 v2.5 section 3.1.6
func (d *DB) CreateOrder(ctx context.Context, o NewOrder, now time.Time) (err error) {
	defer d.observe(ctx, "CreateOrder", poolWrite, &err)()

	mid, err := d.sealSecret([]byte(o.MatchingID), matchingIDSecret.at(o.ICCID))
	if err != nil {
		return err
	}

	var cc []byte

	if o.CCHash != nil {
		if cc, err = d.sealSecret(o.CCHash, ccHashSecret.at(o.ICCID)); err != nil {
			return err
		}
	}

	return d.exec(ctx, "create download order", func(tx querier) error {
		var (
			id    int64
			state string
		)

		err := tx.QueryRowContext(ctx, `SELECT id, state FROM profiles WHERE iccid = ?`, o.ICCID).Scan(&id, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		if ProfileState(state) != StateAvailable {
			return ErrProfileState
		}

		var expiresAt sql.NullInt64
		if !o.ExpiresAt.IsZero() {
			expiresAt = sql.NullInt64{Int64: o.ExpiresAt.UnixNano(), Valid: true}
		}

		if _, err := tx.ExecContext(ctx, `INSERT INTO download_orders (profile_id, matching_id_hash, matching_id, eid, cc_hash,
			created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, id, MatchingIDHash(o.MatchingID), mid, nullableString(o.EID), cc,
			now.UnixNano(), expiresAt); err != nil {
			if isConstraint(err, sqlite3.ErrConstraintUnique) {
				return ErrDuplicate
			}

			return err
		}

		_, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, download_attempts = 0, updated_at = ? WHERE id = ?`,
			string(StateReleased), now.UnixNano(), id)

		return err
	})
}

const orderColumns = `o.id, o.profile_id, p.iccid, t.name, o.matching_id, o.eid, o.es2plus_client_id, c.name, o.smds_address,
	o.smds_registered, o.cc_hash IS NOT NULL, o.cc_attempts, o.transaction_id, o.bpp_euicc_otpk, p.state, p.download_attempts,
	o.created_at, o.expires_at`

const orderFrom = ` FROM download_orders o JOIN profiles p ON p.id = o.profile_id JOIN profile_types t ON t.id = p.profile_type_id
	LEFT JOIN es2plus_clients c ON c.id = o.es2plus_client_id`

func (d *DB) scanOrder(s scanner) (Order, error) {
	var (
		o         Order
		mid       []byte
		eid       sql.NullString
		clientID  sql.NullInt64
		client    sql.NullString
		smds      sql.NullString
		state     string
		createdAt int64
		expiresAt sql.NullInt64
	)

	if err := s.Scan(&o.ID, &o.ProfileID, &o.ICCID, &o.ProfileType, &mid, &eid, &clientID, &client, &smds, &o.SMDSRegistered,
		&o.CCRequired, &o.CCAttempts, &o.TransactionID, &o.BPPEUICCOtpk, &state, &o.DownloadAttempts, &createdAt,
		&expiresAt); err != nil {
		return Order{}, err
	}

	plain, err := d.openRowSecret(&o, mid, matchingIDSecret.at(o.ICCID))
	if err != nil {
		return Order{}, err
	}

	o.MatchingID, o.EID, o.State = string(plain), eid.String, ProfileState(state)
	o.ClientID, o.ClientName, o.SMDSAddress = clientID.Int64, client.String, smds.String
	o.CreatedAt = time.Unix(0, createdAt).UTC()

	if expiresAt.Valid {
		o.ExpiresAt = time.Unix(0, expiresAt.Int64).UTC()
	}

	return o, nil
}

func (d *DB) getOrder(ctx context.Context, q querier, where string, args ...any) (Order, error) {
	o, err := d.scanOrder(q.QueryRowContext(ctx, `SELECT `+orderColumns+orderFrom+` WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Order{}, ErrNotFound
	}

	return o, err
}

func (d *DB) GetOrder(ctx context.Context, iccid string) (_ Order, err error) {
	defer d.observe(ctx, "GetOrder", poolRead, &err)()

	return d.getOrder(ctx, d.reader(), `p.iccid = ?`, iccid)
}

func (d *DB) OrderByMatchingID(ctx context.Context, matchingID string) (_ Order, err error) {
	defer d.observe(ctx, "OrderByMatchingID", poolRead, &err)()

	return d.getOrder(ctx, d.reader(), `o.matching_id_hash = ?`, MatchingIDHash(matchingID))
}

func (d *DB) OrderByTransactionID(ctx context.Context, txid []byte) (_ Order, err error) {
	defer d.observe(ctx, "OrderByTransactionID", poolRead, &err)()

	return d.getOrder(ctx, d.reader(), `o.transaction_id = ?`, txid)
}

func (d *DB) OrderByID(ctx context.Context, id int64) (_ Order, err error) {
	defer d.observe(ctx, "OrderByID", poolRead, &err)()

	return d.getOrder(ctx, d.reader(), `o.id = ?`, id)
}

func (d *DB) OrdersForEID(ctx context.Context, eid string) (_ []Order, err error) {
	defer d.observe(ctx, "OrdersForEID", poolRead, &err)()

	orders := []Order{}

	err = each(ctx, d.reader(), `SELECT `+orderColumns+orderFrom+` WHERE o.eid = ? AND p.state IN (?, ?) ORDER BY o.id`,
		func(s scanner) error {
			o, err := d.scanOrder(s)
			if err != nil {
				return err
			}

			orders = append(orders, o)

			return nil
		}, eid, string(StateReleased), string(StateDownloaded))

	return orders, err
}

// SGP.22 v2.5 section 3.1.6
func (d *DB) EIDHasUnreleasedOrder(ctx context.Context, eid string) (_ bool, err error) {
	defer d.observe(ctx, "EIDHasUnreleasedOrder", poolRead, &err)()

	var found bool

	err = d.reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+orderFrom+` WHERE o.eid = ? AND p.state IN (?, ?, ?))`, eid,
		string(StateAllocated), string(StateLinked), string(StateConfirmed)).Scan(&found)

	return found, err
}

type Actor struct {
	Name string
	IP   string
}

// SGP.22 v2.5 section 3.1.6
func (d *DB) CancelOrder(ctx context.Context, iccid string, final ProfileState, by Actor, now time.Time) (err error) {
	defer d.observe(ctx, "CancelOrder", poolWrite, &err)()

	if final != StateAvailable && final != StateUnavailable {
		return ErrProfileState
	}

	return d.exec(ctx, "cancel download order", func(tx querier) error {
		var (
			profileID  int64
			state      string
			registered bool
			address    sql.NullString
			eid        sql.NullString
			mid        []byte
		)

		err := tx.QueryRowContext(ctx, `SELECT p.id, p.state, o.smds_registered, o.smds_address, o.eid, o.matching_id`+orderFrom+
			` WHERE p.iccid = ?`, iccid).Scan(&profileID, &state, &registered, &address, &eid, &mid)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		switch ProfileState(state) {
		case StateAllocated, StateLinked, StateConfirmed, StateReleased, StateError:
		default:
			return ErrProfileState
		}

		if registered {
			plain, err := d.openSecret(mid, matchingIDSecret.at(iccid))
			if err != nil {
				return err
			}

			e := EventDeletion{
				ICCID: iccid, SMDSAddress: address.String, EID: eid.String, EventID: string(plain), Actor: by.Name,
				IP: by.IP,
			}

			key, sealed, err := d.sealEventDeletion(e)
			if err != nil {
				return err
			}

			if err := insertEventDeletion(ctx, tx, e, key, sealed, now); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM download_orders WHERE profile_id = ?`, profileID); err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx, `UPDATE profiles SET state = ?, download_attempts = 0, updated_at = ? WHERE id = ?`,
			string(final), now.UnixNano(), profileID)

		return err
	})
}

func (d *DB) OrderCCHash(ctx context.Context, o Order) (_ []byte, err error) {
	defer d.observe(ctx, "OrderCCHash", poolRead, &err)()

	var sealed []byte
	if err := d.reader().QueryRowContext(ctx, `SELECT cc_hash FROM download_orders WHERE id = ?`, o.ID).Scan(&sealed); err != nil {
		return nil, fmt.Errorf("read confirmation code: %w", err)
	}

	if sealed == nil {
		return nil, nil
	}

	return d.openSecretOf(sealed, ccHashSecret.at(o.ICCID))
}

func (d *DB) OrderBPP(ctx context.Context, o Order) (_ []byte, err error) {
	defer d.observe(ctx, "OrderBPP", poolRead, &err)()

	var sealed []byte
	if err := d.reader().QueryRowContext(ctx, `SELECT bpp FROM download_orders WHERE id = ?`, o.ID).Scan(&sealed); err != nil {
		return nil, fmt.Errorf("read bound profile package: %w", err)
	}

	if sealed == nil {
		return nil, nil
	}

	return d.openSecretOf(sealed, bppSecret.at(o.ICCID))
}

func (d *DB) openRowSecret(o *Order, raw []byte, at encryption.Location) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	plaintext, err := d.openSecret(raw, at)

	switch {
	case err == nil:
		return plaintext, nil
	case errors.Is(err, encryption.ErrLocked), d.leaveOut(err):
		if o != nil && o.SecretsErr == nil {
			o.SecretsErr = fmt.Errorf("the %s of profile %s: %w", at.Column, at.Row, err)
		}

		return nil, nil
	}

	return nil, fmt.Errorf("decrypt the %s.%s of profile %s: %w", at.Table, at.Column, at.Row, err)
}

func (d *DB) openSecretOf(raw []byte, at encryption.Location) ([]byte, error) {
	plaintext, err := d.openSecret(raw, at)
	if err != nil {
		d.leaveOut(err)

		return nil, fmt.Errorf("decrypt the %s.%s of profile %s: %w", at.Table, at.Column, at.Row, err)
	}

	return plaintext, nil
}
