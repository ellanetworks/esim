package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/logging/logtest"
	"github.com/ellanetworks/esim/internal/server"
	"golang.org/x/crypto/bcrypt"
)

func rootKey(t *testing.T) *encryption.FileKey {
	t.Helper()

	k, err := encryption.GenerateFileKey(filepath.Join(t.TempDir(), "encryption.key"))
	if err != nil {
		t.Fatal(err)
	}

	return k
}

type running struct {
	base string
	rec  *logtest.Recorder
	stop func() error
}

func start(t *testing.T, frontend fstest.MapFS) *running {
	t.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	rec := &logtest.Recorder{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() {
		done <- server.Run(ctx, server.Config{
			Listener:   ln,
			DBPath:     filepath.Join(t.TempDir(), "esim.db"),
			RootKey:    rootKey(t),
			Frontend:   frontend,
			BcryptCost: bcrypt.MinCost,
			Logger:     rec.Logger(),
		})
	}()

	stopped := false
	r := &running{base: "http://" + ln.Addr().String(), rec: rec}
	r.stop = func() error {
		if stopped {
			return nil
		}

		stopped = true

		cancel()

		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("Run did not return after cancel")
			return nil
		}
	}

	t.Cleanup(func() { _ = r.stop() })

	return r
}

func (r *running) call(t *testing.T, client *http.Client, method, path, token string, body any) (int, json.RawMessage) {
	t.Helper()

	var reader io.Reader

	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}

		reader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(t.Context(), method, r.base+path, reader)
	if err != nil {
		t.Fatal(err)
	}

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}

	if len(raw) == 0 {
		return res.StatusCode, nil
	}

	var resp struct {
		Result json.RawMessage `json:"result"`
	}

	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("%s %s: invalid JSON %q", method, path, raw)
	}

	return res.StatusCode, resp.Result
}

func decode[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()

	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}

	return v
}

func TestUsersOverHTTP(t *testing.T) {
	r := start(t, fstest.MapFS{"index.html": {Data: []byte("<html></html>")}})

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Jar: jar}

	if code, result := r.call(t, client, http.MethodGet, "/api/v1/status", "", nil); code != http.StatusOK ||
		decode[api.Status](t, result).Initialized {
		t.Fatalf("status before init = %d %s", code, result)
	}

	admin := api.InitializeParams{Email: "admin@example.com", Password: "correct horse"}

	code, result := r.call(t, client, http.MethodPost, "/api/v1/init", "", admin)
	if code != http.StatusCreated || decode[api.LoginResponse](t, result).Token == "" {
		t.Fatalf("init = %d %s", code, result)
	}

	code, result = r.call(t, client, http.MethodPost, "/api/v1/auth/login", "", api.LoginParams(admin))
	if code != http.StatusOK {
		t.Fatalf("login = %d %s", code, result)
	}

	token := decode[api.LoginResponse](t, result).Token

	if code, result := r.call(t, client, http.MethodPost, "/api/v1/users", token, api.CreateUserParams{
		Email: "ro@example.com", Password: "correct horse", RoleID: 2,
	}); code != http.StatusCreated {
		t.Fatalf("create user = %d %s", code, result)
	}

	code, result = r.call(t, client, http.MethodGet, "/api/v1/users", token, nil)
	if code != http.StatusOK {
		t.Fatalf("list users = %d %s", code, result)
	}

	want := []api.User{
		{Email: "admin@example.com", RoleID: 1, PasswordSet: true},
		{Email: "ro@example.com", RoleID: 2, PasswordSet: true},
	}

	users := decode[api.ListUsersResponse](t, result)
	if users.TotalCount != 2 || len(users.Items) != 2 || users.Items[0] != want[0] || users.Items[1] != want[1] {
		t.Fatalf("users = %+v, want %+v", users, want)
	}

	if code, _ := r.call(t, client, http.MethodPost, "/api/v1/auth/refresh", "", nil); code != http.StatusOK {
		t.Fatalf("refresh before logout = %d", code)
	}

	if code, _ := r.call(t, client, http.MethodPost, "/api/v1/auth/logout", "", nil); code != http.StatusNoContent {
		t.Fatalf("logout = %d", code)
	}

	if code, _ := r.call(t, client, http.MethodGet, "/api/v1/users", token, nil); code != http.StatusUnauthorized {
		t.Fatalf("list users after logout = %d, want %d", code, http.StatusUnauthorized)
	}

	if code, _ := r.call(t, client, http.MethodPost, "/api/v1/auth/refresh", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("refresh after logout = %d, want %d", code, http.StatusUnauthorized)
	}

	if code, result := r.call(t, client, http.MethodGet, "/api/v1/readyz", "", nil); code != http.StatusOK ||
		!decode[api.Readiness](t, result).Ready {
		t.Fatalf("readyz = %d %s", code, result)
	}

	if err := r.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := r.rec.Messages(t, "esim stopped"); len(got) != 1 {
		t.Errorf("stopped logs = %d, want 1", len(got))
	}
}

func TestRunServesFrontendAndStops(t *testing.T) {
	r := start(t, fstest.MapFS{"index.html": {Data: []byte("<html></html>")}})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode != http.StatusOK || string(body) != "<html></html>" {
		t.Fatalf("GET / = %d %q, want 200 <html></html>", resp.StatusCode, body)
	}

	if err := r.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := r.rec.Messages(t, "esim started"); len(got) != 1 {
		t.Errorf("started logs = %d, want 1", len(got))
	}

	if got := r.rec.Messages(t, "esim stopped"); len(got) != 1 {
		t.Errorf("stopped logs = %d, want 1", len(got))
	}
}

func TestRunFailsWhenListenerCloses(t *testing.T) {
	var rec logtest.Recorder

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	if err := server.Run(t.Context(), server.Config{
		Listener: ln, DBPath: filepath.Join(t.TempDir(), "esim.db"), RootKey: rootKey(t), Frontend: fstest.MapFS{},
		Logger: rec.Logger(),
	}); err == nil {
		t.Fatal("Run returned nil, want a serve error")
	}
}

func TestRunFailsWithoutDatabase(t *testing.T) {
	var rec logtest.Recorder

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	if err := server.Run(t.Context(), server.Config{
		Listener: ln, DBPath: filepath.Join(t.TempDir(), "missing", "esim.db"), Frontend: fstest.MapFS{},
		Logger: rec.Logger(),
	}); err == nil {
		t.Fatal("Run returned nil, want a database error")
	}
}

func TestMetrics(t *testing.T) {
	r := start(t, nil)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.base+"/api/v1/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	for _, series := range []string{
		`ellaesim_profiles{state="available"} 0`,
		`ellaesim_profiles{state="installed"} 0`,
		`ellaesim_es9plus_requests_total{function="initiateAuthentication",result="success"} 0`,
		`ellaesim_profile_installations_total{result="installed"} 0`,
	} {
		if !strings.Contains(string(body), "\n"+series+"\n") {
			t.Errorf("metrics do not have %q", series)
		}
	}

	if !strings.Contains(string(body), "\n"+`ellaesim_ready_check{check="database"} `) {
		t.Error("metrics do not have the database readiness check")
	}

	if strings.Contains(string(body), "ellaesim_certificate_expiry_timestamp_seconds") {
		t.Error("metrics have certificate expiries without ES9+")
	}
}

func TestMetricsOpenMetrics(t *testing.T) {
	r := start(t, nil)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.base+"/api/v1/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Accept", "application/openmetrics-text; version=1.0.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/openmetrics-text") {
		t.Fatalf("Content-Type = %q", ct)
	}
}
