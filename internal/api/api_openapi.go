package api

import (
	"net/http"
)

func OpenAPISpec(spec []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if spec == nil {
			http.NotFound(w, nil)
			return
		}

		w.Header().Set("Content-Type", "application/openapi+yaml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(spec)
	})
}
