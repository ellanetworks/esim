package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ellanetworks/esim/version"
)

func TestGetStatusPerProduct(t *testing.T) {
	for _, tc := range []struct {
		name    string
		product *Product
		want    map[string]any
	}{
		{"smdp", SMDP(), map[string]any{
			"version": version.Get().Version, "revision": version.Get().Revision, "initialized": true, "encryption_key": "file",
			"encryption_locked": false, "smdp_address": "smdp.example.com",
		}},
		{"eim", EIM(EIMConfig{}), map[string]any{
			"version": version.Get().Version, "revision": version.Get().Revision, "initialized": true, "encryption_key": "file",
			"encryption_locked": false,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHandler(t, Config{
				Logger: slog.New(slog.DiscardHandler), Product: tc.product, SMDPAddress: "smdp.example.com", EncryptionKey: "file",
			})

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/status", nil))

			var resp struct {
				Result map[string]any `json:"result"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/status = %d %s", rec.Code, rec.Body)
			}

			if len(resp.Result) != len(tc.want) {
				t.Fatalf("status = %v, want %v", resp.Result, tc.want)
			}

			for k, v := range tc.want {
				if resp.Result[k] != v {
					t.Fatalf("status = %v, want %v", resp.Result, tc.want)
				}
			}
		})
	}
}
