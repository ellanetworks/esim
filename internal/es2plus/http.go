package es2plus

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/tracing"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	headerAdminProtocol = "X-Admin-Protocol"
	adminProtocol       = "gsma/rsp/v2.7.0"
	contentTypeJSON     = "application/json"
	statusSuccess       = "Executed-Success"
	statusFailed        = "Failed"
	pathPrefix          = "/gsma/rsp2/es2plus/"

	functionDownloadOrder  = "downloadOrder"
	functionConfirmOrder   = "confirmOrder"
	functionCancelOrder    = "cancelOrder"
	functionReleaseProfile = "releaseProfile"
)

// SGP.22 v2.5 section 6.5.2
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	for name, f := range map[string]function{
		functionDownloadOrder:  s.downloadOrder,
		functionConfirmOrder:   s.confirmOrder,
		functionCancelOrder:    s.cancelOrder,
		functionReleaseProfile: s.releaseProfile,
	} {
		mux.HandleFunc("POST "+pathPrefix+name, s.jsonHandler(name, f))
	}

	return es9plus.ProtocolHeadersWith(s.traced(mux), func(*http.Request) string { return adminProtocol })
}

func (s *Server) traced(next http.Handler) http.Handler {
	if s.cfg.TracerProvider == nil {
		return next
	}

	route := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)

		if i := strings.IndexByte(r.Pattern, '/'); i >= 0 {
			trace.SpanFromContext(r.Context()).SetAttributes(semconv.HTTPRoute(r.Pattern[i:]))
		}
	})

	return otelhttp.NewHandler(route, "",
		otelhttp.WithTracerProvider(s.cfg.TracerProvider),
		otelhttp.WithPropagators(tracing.Propagator),
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
	)
}

// SGP.22 v2.5 section 6.5.1.3
type requestHeader struct {
	FunctionRequesterIdentifier string `json:"functionRequesterIdentifier"`
	FunctionCallIdentifier      string `json:"functionCallIdentifier"`
}

// SGP.22 v2.5 section 6.5.1.4
type executionStatus struct {
	Status         string          `json:"status"`
	StatusCodeData *statusCodeData `json:"statusCodeData,omitempty"`
}

type statusCodeData struct {
	SubjectCode string `json:"subjectCode"`
	ReasonCode  string `json:"reasonCode"`
	Message     string `json:"message,omitempty"`
}

type call struct {
	client db.ES2PlusClient
	id     string
	actor  string
	ip     string
}

type function func(ctx context.Context, c call, body []byte) (any, *Status, error)

// SGP.22 v2.5 section 6.2
func checkAdminProtocol(r *http.Request) *Status {
	v := r.Header.Get(headerAdminProtocol)
	if v == "" {
		return status(subjectProtocolVersion, reasonMissing, "the %s header is missing", headerAdminProtocol)
	}

	if !es9plus.ValidAdminProtocol(v) {
		return status(subjectProtocolVersion, reasonUnsupported, "protocol %q is not supported", v)
	}

	return nil
}

func jsonContentType(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))

	return err == nil && mt == contentTypeJSON
}

func decodeJSON(body []byte, v any) *Status {
	if err := json.Unmarshal(body, v); err != nil {
		return status(subjectProtocolFormat, reasonInvalid, "invalid JSON: %v", err)
	}

	return nil
}

// SGP.22 v2.5 section 6.1.1
// SGP.22 v2.5 section 6.5.1.3
// SGP.02 v4.2 section 5.1.6.4
func (s *Server) caller(ctx context.Context, r *http.Request, body []byte) (call, *Status, error) {
	var in struct {
		Header *requestHeader `json:"header"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return call{}, st, nil
	}

	if in.Header == nil {
		return call{}, status(subjectFunction, reasonMissing, "header is missing"), nil
	}

	h := in.Header

	switch {
	case h.FunctionRequesterIdentifier == "":
		return call{}, status(subjectFunction, reasonMissing, "functionRequesterIdentifier is missing"), nil
	case h.FunctionCallIdentifier == "":
		return call{}, status(subjectFunction, reasonMissing, "functionCallIdentifier is missing"), nil
	}

	unknown := status(subjectRequester, reasonUnknownRequester, "unknown function requester")

	if r.TLS == nil {
		return call{}, unknown, nil
	}

	clients, err := s.cfg.DB.AllES2PlusClients(ctx)
	if err != nil {
		return call{}, nil, err
	}

	var trusted []db.ES2PlusClient

	for _, c := range clients {
		if verifyChain(r.TLS.PeerCertificates, c.TrustAnchor, s.cfg.Now()) == nil {
			trusted = append(trusted, c)
		}
	}

	if len(trusted) != 1 || trusted[0].FunctionRequesterIdentifier != h.FunctionRequesterIdentifier {
		s.cfg.Logger.WarnContext(ctx, "ES2+ requester refused", "requester", h.FunctionRequesterIdentifier, "trusted_by", len(trusted))
		return call{}, unknown, nil
	}

	c := trusted[0]

	return call{client: c, id: h.FunctionCallIdentifier, actor: "es2plus:" + c.Name, ip: remoteIP(r)}, nil, nil
}

// SGP.02 v4.2 section 5.1.6.4
func internalStatus(err error) *Status {
	if errors.Is(err, encryption.ErrLocked) {
		return status(subjectProvider, reasonBusy, "the encryption keys are locked")
	}

	return status(subjectProvider, reasonExecution, "internal error")
}

// SGP.22 v2.5 section 6.3
// SGP.22 v2.5 section 6.5.1
func (s *Server) jsonHandler(name string, f function) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var (
			resp any
			st   *Status
			err  error
		)

		ctx, done := s.observe(r.Context(), name)
		defer func() { done(st, err) }()

		body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if rerr != nil {
			st = status(subjectProtocolFormat, reasonInvalid, "unreadable body")

			http.Error(w, "request body too large or unreadable", http.StatusBadRequest)

			return
		}

		if !jsonContentType(r) {
			st = status(subjectProtocolFormat, reasonInvalid, "unsupported content type")

			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)

			return
		}

		if st = checkAdminProtocol(r); st == nil {
			var c call

			if c, st, err = s.caller(ctx, r, body); st == nil && err == nil {
				resp, st, err = f(ctx, c, body)
			}
		}

		if err != nil {
			s.cfg.Logger.ErrorContext(ctx, "ES2+ function internal error", "function", name, "error", err)
			st = internalStatus(err)
		}

		header := executionStatus{Status: statusSuccess}

		if st != nil {
			header = executionStatus{
				Status: statusFailed, StatusCodeData: &statusCodeData{SubjectCode: st.Subject, ReasonCode: st.Reason, Message: st.Message},
			}
			resp = nil

			if err == nil {
				s.cfg.Logger.InfoContext(ctx, "ES2+ function failed", "function", name, "status", st.Error())
			}
		}

		out := map[string]any{}

		if resp != nil {
			raw, merr := json.Marshal(resp)
			if merr == nil {
				merr = json.Unmarshal(raw, &out)
			}

			if merr != nil {
				err = merr

				s.cfg.Logger.ErrorContext(ctx, "ES2+ response not encoded", "function", name, "error", merr)

				http.Error(w, "internal error", http.StatusInternalServerError)

				return
			}
		}

		out["header"] = struct {
			FunctionExecutionStatus executionStatus `json:"functionExecutionStatus"`
		}{header}

		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusOK)

		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(out)
	}
}
