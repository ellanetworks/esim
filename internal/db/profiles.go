package db

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/canonical/sqlair"
)

const ProfilesTableName = "profiles"

const QueryCreateProfilesTable = `
	CREATE TABLE IF NOT EXISTS %s (
 		id INTEGER PRIMARY KEY AUTOINCREMENT,

		imsi TEXT NOT NULL,
		ki TEXT NOT NULL,
		opc TEXT NOT NULL
)`

const (
	listProfilesStmt  = "SELECT &Profile.* from %s"
	getProfileStmt    = "SELECT &Profile.* from %s WHERE imsi==$Profile.imsi"
	createProfileStmt = "INSERT INTO %s (imsi, ki, opc) VALUES ($Profile.imsi, $Profile.ki, $Profile.opc)"
	deleteProfileStmt = "DELETE FROM %s WHERE imsi==$Profile.imsi"
)

type NumProfiles struct {
	Count int `db:"count"`
}

type Profile struct {
	ID   int    `db:"id"`
	IMSI string `db:"imsi"`
	Ki   string `db:"ki"`
	OPC  string `db:"opc"`
}

func (db *Database) ListProfiles(ctx context.Context) ([]Profile, error) {
	stmt := fmt.Sprintf(listProfilesStmt, db.profilesTable)

	q, err := sqlair.Prepare(stmt, Profile{})
	if err != nil {
		return nil, err
	}

	var profiles []Profile
	if err := db.conn.Query(ctx, q).GetAll(&profiles); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}

		return nil, err
	}

	return profiles, nil
}

// GetProfile fetches a single profile by imsi.
func (db *Database) GetProfile(ctx context.Context, imsi string) (*Profile, error) {
	stmt := fmt.Sprintf(getProfileStmt, db.profilesTable)

	row := Profile{IMSI: imsi}

	q, err := sqlair.Prepare(stmt, Profile{})
	if err != nil {
		return nil, err
	}

	if err := db.conn.Query(ctx, q, row).Get(&row); err != nil {
		return nil, err
	}

	return &row, nil
}

// CreateProfile inserts a new profile.
func (db *Database) CreateProfile(ctx context.Context, profile *Profile) error {
	stmt := fmt.Sprintf(createProfileStmt, db.profilesTable)

	if _, err := db.GetProfile(ctx, profile.IMSI); err == nil {
		dup := fmt.Errorf("profile with imsi %s already exists", profile.IMSI)
		return dup
	}

	q, err := sqlair.Prepare(stmt, Profile{})
	if err != nil {
		return err
	}

	if err := db.conn.Query(ctx, q, profile).Run(); err != nil {
		return err
	}

	return nil
}

// DeleteProfile removes a profile by imsi.
func (db *Database) DeleteProfile(ctx context.Context, imsi string) error {
	if _, err := db.GetProfile(ctx, imsi); err != nil {
		return err
	}

	stmt := fmt.Sprintf(deleteProfileStmt, db.profilesTable)

	q, err := sqlair.Prepare(stmt, Profile{})
	if err != nil {
		return err
	}

	if err := db.conn.Query(ctx, q, Profile{IMSI: imsi}).Run(); err != nil {
		return err
	}

	return nil
}
