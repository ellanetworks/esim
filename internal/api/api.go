package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/ellanetworks/esim/internal/api/server"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/logger"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const (
	DefaultPort = 443
)

func Start(dbInstance *db.Database, certFile string, keyFile string) error {
	router := server.NewHandler(dbInstance)

	// Start the HTTP server in a goroutine.
	go func() {
		httpAddr := ":" + strconv.Itoa(DefaultPort)
		h2Server := &http2.Server{
			IdleTimeout: 1 * time.Millisecond,
		}
		srv := &http.Server{
			Addr:              httpAddr,
			ReadHeaderTimeout: 5 * time.Second,
			Handler:           h2c.NewHandler(router, h2Server),
		}

		if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil {
			logger.APILog.Error("couldn't start API server", zap.Error(err))
		}
	}()
	logger.APILog.Info("API server started", zap.String("address", fmt.Sprintf("https://127.0.0.1:%d", DefaultPort)))

	return nil
}
