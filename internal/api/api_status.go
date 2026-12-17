package api

import (
	"net/http"

	"github.com/ellanetworks/esim/version"
)

type Status struct {
	Version       string `json:"version"`
	Revision      string `json:"revision"`
	Initialized   bool   `json:"initialized"`
	EncryptionKey string `json:"encryption_key"`
	Locked        bool   `json:"encryption_locked"`
	SMDPAddress   string `json:"smdp_address"`
}

func GetStatus(cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := cfg.Auth.CountUsers(r.Context())
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to get status", err, cfg.Logger)
			return
		}

		v := version.Get()

		writeResponse(r.Context(), w, cfg.Product.status(Status{
			Version: v.Version, Revision: v.Revision, Initialized: n > 0, EncryptionKey: cfg.EncryptionKey,
			Locked: cfg.Encryption != nil && cfg.Encryption.Locked(), SMDPAddress: cfg.SMDPAddress,
		}), http.StatusOK,
			cfg.Logger)
	})
}

type EIMStatus struct {
	Version       string `json:"version"`
	Revision      string `json:"revision"`
	Initialized   bool   `json:"initialized"`
	EncryptionKey string `json:"encryption_key"`
	Locked        bool   `json:"encryption_locked"`
}

func eimStatus(s Status) any {
	return EIMStatus{
		Version: s.Version, Revision: s.Revision, Initialized: s.Initialized, EncryptionKey: s.EncryptionKey, Locked: s.Locked,
	}
}
