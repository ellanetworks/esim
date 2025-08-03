package server

import (
	"net/http"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/logger"
	"go.uber.org/zap"
)

const (
	Version = "0.0.1"
)

type StatusResponse struct {
	Version string `json:"version"`
}

const GetStatusAction = "get_status"

func GetStatus(dbInstance *db.Database) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		statusResponse := StatusResponse{
			Version: Version,
		}
		writeResponse(w, statusResponse, http.StatusOK, logger.APILog)

		logger.APILog.Info(GetStatusAction, zap.String("version", statusResponse.Version)) // Replace with audit logs
	})
}
