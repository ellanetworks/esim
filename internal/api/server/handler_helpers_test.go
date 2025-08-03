package server_test

import (
	"net/http/httptest"

	"github.com/ellanetworks/esim/internal/api/server"
	"github.com/ellanetworks/esim/internal/db"
)

func setupServer(filepath string) (*httptest.Server, []byte, error) {
	testdb, err := db.NewDatabase(filepath)
	if err != nil {
		return nil, nil, err
	}

	jwtSecret := []byte("testsecret")
	ts := httptest.NewTLSServer(server.NewHandler(testdb))

	return ts, jwtSecret, nil
}
