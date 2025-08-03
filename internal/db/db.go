package db

import (
	"database/sql"
	"fmt"

	"github.com/canonical/sqlair"
	"github.com/ellanetworks/esim/internal/logger"
	_ "github.com/mattn/go-sqlite3"
	"go.uber.org/zap"
)

// Database is the object used to communicate with the established repository.
type Database struct {
	filepath      string
	profilesTable string
	conn          *sqlair.DB
}

// Close closes the connection to the repository cleanly.
func (db *Database) Close() error {
	if db.conn == nil {
		return nil
	}

	return db.conn.PlainDB().Close()
}

// NewDatabase connects to a given table in a given database,
// stores the connection information and returns an object containing the information.
// The database path must be a valid file path or ":memory:".
// The table will be created if it doesn't exist in the format expected by the package.
func NewDatabase(databasePath string) (*Database, error) {
	sqlConnection, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		return nil, err
	}

	// turn on WAL journaling
	if _, err := sqlConnection.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		err := sqlConnection.Close()
		if err != nil {
			logger.DBLog.Error("Failed to close database connection after error", zap.Error(err))
		}

		return nil, fmt.Errorf("failed to enable WAL journaling: %w", err)
	}

	// Initialize tables
	if _, err := sqlConnection.Exec(fmt.Sprintf(QueryCreateProfilesTable, ProfilesTableName)); err != nil {
		return nil, err
	}

	db := new(Database)
	db.conn = sqlair.NewDB(sqlConnection)
	db.filepath = databasePath
	db.profilesTable = ProfilesTableName

	logger.DBLog.Info("Database Initialized")

	return db, nil
}
