package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
)

var (
	ErrInvalidBackup      = errors.New("invalid backup")
	ErrUnrestorableBackup = errors.New("this node cannot restore the backup")
)

type Encryption interface {
	Locked() bool
	RotateKeys(ctx context.Context) error
	Backup(ctx context.Context, w io.Writer) error
	Restore(ctx context.Context, r io.Reader) error
}

func noEncryption(w http.ResponseWriter, r *http.Request, cfg Config) bool {
	if cfg.Encryption != nil {
		return false
	}

	writeError(r.Context(), w, http.StatusServiceUnavailable, "Encryption at rest is not available", nil, cfg.Logger)

	return true
}

func RotateEncryptionKeys(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if noEncryption(w, r, cfg) {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "rotate_encryption_keys", p.Email, "Encryption keys rotated")

		err := cfg.Encryption.RotateKeys(actx)

		switch {
		case errors.Is(err, db.ErrKeyChange):
			writeError(r.Context(), w, http.StatusConflict, "An encryption key change is in progress: rotate the keys after it",
				err, cfg.Logger)

			return
		case errors.Is(err, db.ErrKeysChanged):
			writeError(r.Context(), w, http.StatusConflict, "The encryption keys changed meanwhile, retry", err, cfg.Logger)
			return
		case err != nil:
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to rotate the encryption keys", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Encryption keys rotated"}, http.StatusOK, cfg.Logger)
	})
}

func Backup(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if noEncryption(w, r, cfg) {
			return
		}

		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

		p, _ := PrincipalFrom(r.Context())
		if !a.record(r.Context(), w, r, "backup", p.Email, "Database backed up") {
			return
		}

		name := fmt.Sprintf("%s-backup-%s.tar.gz", cmp.Or(cfg.BackupPrefix, "esim"), cfg.Now().UTC().Format("20060102T150405Z"))

		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)

		if err := cfg.Encryption.Backup(r.Context(), w); err != nil {
			cfg.Logger.ErrorContext(r.Context(), "failed to back up the database", slog.Any("error", err))
			panic(http.ErrAbortHandler)
		}
	})
}

const maxBackupSize = 1 << 30

func Restore(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if noEncryption(w, r, cfg) {
			return
		}

		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "restore", p.Email, "Database restored from a backup")

		err := cfg.Encryption.Restore(actx, http.MaxBytesReader(w, r.Body, maxBackupSize))
		if err != nil {
			a.audit(r, "restore", p.Email, "Failed to restore the database from a backup: "+restoreFailure(err))
		}

		switch {
		case errors.Is(err, ErrInvalidBackup):
			writeError(r.Context(), w, http.StatusBadRequest, err.Error(), err, cfg.Logger)
			return
		case errors.Is(err, ErrUnrestorableBackup):
			writeError(r.Context(), w, http.StatusConflict, err.Error(), err, cfg.Logger)
			return
		case err != nil:
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to restore the backup", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Backup restored successfully"}, http.StatusOK, cfg.Logger)
	})
}

func restoreFailure(err error) string {
	switch {
	case errors.Is(err, ErrInvalidBackup), errors.Is(err, ErrUnrestorableBackup):
		return err.Error()
	case errors.Is(err, encryption.ErrLocked):
		return "the encryption keys are locked"
	default:
		return "internal error"
	}
}
