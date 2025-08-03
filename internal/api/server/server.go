package server

import (
	"net/http"

	"github.com/ellanetworks/esim/internal/db"
)

func NewHandler(database *db.Database) http.Handler {
	mux := http.NewServeMux()

	// Status
	mux.HandleFunc("GET /api/v1/status", GetStatus(database).ServeHTTP)

	return mux
}
