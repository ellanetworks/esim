package es9plus

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/tracing"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	headerAdminProtocol = "X-Admin-Protocol"
	adminProtocolV25    = "gsma/rsp/v2.5.0"
	adminProtocolV27    = "gsma/rsp/v2.7.0"
	contentTypeJSON     = "application/json"
	contentTypeASN1     = "application/x-gsma-rsp-asn1"
	statusSuccess       = "Executed-Success"
	statusFailed        = "Failed"
	pathPrefix          = "/gsma/rsp2/es9plus/"
	pathASN1            = "/gsma/rsp2/asn1"
)

var (
	adminProtocolRE = regexp.MustCompile(`^gsma/rsp/v([23])\.(\d+)(\.\d+)?$`)
	transactionIDRE = regexp.MustCompile(`^(?i)([0-9a-f]{2}){1,16}$`)
)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pathPrefix+functionInitiateAuthentication, s.jsonHandler(functionInitiateAuthentication, s.jsonInitiateAuthentication))
	mux.HandleFunc("POST "+pathPrefix+functionAuthenticateClient, s.jsonHandler(functionAuthenticateClient, s.jsonAuthenticateClient))
	mux.HandleFunc("POST "+pathPrefix+functionGetBoundProfilePackage, s.jsonHandler(functionGetBoundProfilePackage, s.jsonGetBoundProfilePackage))
	mux.HandleFunc("POST "+pathPrefix+functionCancelSession, s.jsonHandler(functionCancelSession, s.jsonCancelSession))
	mux.HandleFunc("POST "+pathPrefix+functionHandleNotification, s.jsonHandleNotification)
	mux.HandleFunc("POST "+pathASN1, s.asn1Handler)

	return ProtocolHeaders(s.traced(s.limit(mux)))
}

// SGP.22 v2.5 section 6.2
func ProtocolHeaders(next http.Handler) http.Handler {
	return ProtocolHeadersWith(next, ResponseProtocol)
}

// SGP.22 v2.5 section 6.2
func ProtocolHeadersWith(next http.Handler, protocol func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&protocolWriter{ResponseWriter: w, protocol: protocol(r)}, r)
	})
}

// SGP.22 v2.5 section 6.2
func ValidAdminProtocol(v string) bool {
	return adminProtocolRE.MatchString(v)
}

// SGP.22 v2.7 section 6.2
func clientV26(r *http.Request) bool {
	m := adminProtocolRE.FindStringSubmatch(r.Header.Get(headerAdminProtocol))
	if m == nil || m[1] != "2" {
		return false
	}

	minor, err := strconv.Atoi(m[2])

	return err == nil && minor >= 6
}

// SGP.22 v2.7 section 6.2
func ResponseProtocol(r *http.Request) string {
	if clientV26(r) {
		return adminProtocolV27
	}

	return adminProtocolV25
}

type protocolWriter struct {
	http.ResponseWriter
	protocol    string
	wroteHeader bool
	emptyBody   bool
}

func (w *protocolWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}

	w.wroteHeader = true

	h := w.Header()
	h.Set(headerAdminProtocol, w.protocol)

	if code >= http.StatusBadRequest {
		w.emptyBody = true

		h.Del("Content-Type")
		h.Del("Content-Length")
		h.Del("X-Content-Type-Options")
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *protocolWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}

	if w.emptyBody {
		return len(b), nil
	}

	return w.ResponseWriter.Write(b)
}

func (w *protocolWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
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

func (s *Server) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(clientKey(r.RemoteAddr)) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)

			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errSource) {
		s.cfg.Logger.WarnContext(r.Context(), "ES9+ refused a new RSP session", "path", r.URL.Path, "error", err)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	if errors.Is(err, errBusy) {
		s.cfg.Logger.WarnContext(r.Context(), "ES9+ refused a new RSP session", "path", r.URL.Path, "error", err)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service busy", http.StatusServiceUnavailable)

		return
	}

	s.cfg.Logger.ErrorContext(r.Context(), "ES9+ function failed", "path", r.URL.Path, "error", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// SGP.22 v2.5 section 6.2
func checkAdminProtocol(r *http.Request) *Status {
	v := r.Header.Get(headerAdminProtocol)
	if v == "" {
		return status(subjectProtocolVersion, reasonMissing, "the %s header is missing", headerAdminProtocol)
	}

	if !adminProtocolRE.MatchString(v) {
		return status(subjectProtocolVersion, reasonUnsupported, "protocol %q is not supported", v)
	}

	return nil
}

// SGP.22 v2.5 section 6.5.1.4
type functionExecutionStatus struct {
	Status         string          `json:"status"`
	StatusCodeData *statusCodeData `json:"statusCodeData,omitempty"`
}

type statusCodeData struct {
	SubjectCode string `json:"subjectCode"`
	ReasonCode  string `json:"reasonCode"`
	Message     string `json:"message,omitempty"`
}

type responseHeader struct {
	FunctionExecutionStatus functionExecutionStatus `json:"functionExecutionStatus"`
}

type jsonFunction func(ctx context.Context, r *http.Request, body []byte) (any, *Status, error)

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
}

func (s *Server) jsonHandler(function string, f jsonFunction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var (
			resp any
			st   *Status
			err  error
		)

		ctx, done := s.observe(r.Context(), function)
		defer func() { done(st, err) }()

		r = r.WithContext(ctx)

		body, err := s.readBody(w, r)
		if err != nil {
			st, err = status(subjectProtocolFormat, reasonInvalid, "unreadable body"), nil

			http.Error(w, "request body too large or unreadable", http.StatusBadRequest)

			return
		}

		if st = checkAdminProtocol(r); st == nil {
			resp, st, err = f(ctx, r, body)
		}

		if err != nil {
			s.internalError(w, r, err)
			return
		}

		header := responseHeader{FunctionExecutionStatus: functionExecutionStatus{Status: statusSuccess}}

		if st != nil {
			header.FunctionExecutionStatus = functionExecutionStatus{
				Status:         statusFailed,
				StatusCodeData: &statusCodeData{SubjectCode: st.Subject, ReasonCode: st.Reason, Message: st.Message},
			}
			resp = nil

			s.cfg.Logger.InfoContext(ctx, "ES9+ function failed", "path", r.URL.Path, "status", st.Error())
		}

		out := map[string]any{}

		if resp != nil {
			raw, err := json.Marshal(resp)
			if err == nil {
				err = json.Unmarshal(raw, &out)
			}

			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}

		out["header"] = header

		w.Header().Set(headerAdminProtocol, ResponseProtocol(r))
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusOK)

		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(out)
	}
}

func decodeJSON(body []byte, v any) *Status {
	if err := json.Unmarshal(body, v); err != nil {
		return status(subjectProtocolFormat, reasonInvalid, "invalid JSON: %v", err)
	}

	return nil
}

func decodeB64(name, v string) ([]byte, *Status) {
	if v == "" {
		return nil, status(subjectProtocolFormat, reasonMissing, "%s is missing", name)
	}

	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(v)
	}

	if err != nil {
		return nil, status(subjectProtocolFormat, reasonInvalid, "%s is not base64", name)
	}

	return b, nil
}

func decodeTxID(v string) ([]byte, *Status) {
	if !transactionIDRE.MatchString(v) {
		return nil, status(subjectTransactionID, reasonUnknown, "invalid transactionId %q", v)
	}

	b, _ := hex.DecodeString(v)

	return b, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func malformed(name string, err error) *Status {
	return status(subjectProtocolFormat, reasonInvalid, "%s: %v", name, err)
}

// SGP.22 v2.5 section 6.5.2.6
// SGP.22 v3.1 section 6.5.2.6
func (s *Server) jsonInitiateAuthentication(ctx context.Context, r *http.Request, body []byte) (any, *Status, error) {
	var in struct {
		EUICCChallenge   string `json:"euiccChallenge"`
		EUICCInfo1       string `json:"euiccInfo1"`
		SMDPAddress      string `json:"smdpAddress"`
		LPARSPCapability string `json:"lpaRspCapability"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	challenge, st := decodeB64("euiccChallenge", in.EUICCChallenge)
	if st != nil {
		return nil, st, nil
	}

	if len(challenge) != challengeLength {
		return nil, status(subjectProtocolFormat, reasonInvalid, "euiccChallenge has %d bytes", len(challenge)), nil
	}

	infoDER, st := decodeB64("euiccInfo1", in.EUICCInfo1)
	if st != nil {
		return nil, st, nil
	}

	info, err := rspasn1.DecodeEUICCInfo1(infoDER)
	if err != nil {
		return nil, malformed("euiccInfo1", err), nil
	}

	req := &rspasn1.InitiateAuthenticationRequest{SMDPAddress: in.SMDPAddress, EUICCInfo1: *info}
	copy(req.EUICCChallenge[:], challenge)

	if in.LPARSPCapability != "" {
		capDER, st := decodeB64("lpaRspCapability", in.LPARSPCapability)
		if st != nil {
			return nil, st, nil
		}

		bits, err := rspasn1.DecodeLPARSPCapability(capDER)
		if err != nil {
			return nil, malformed("lpaRspCapability", err), nil
		}

		req.LPARSPCapability = &bits
	}

	ok, st, err := s.initiateAuthentication(ctx, r, req)
	if st != nil || err != nil {
		return nil, st, err
	}

	sig, err := rspasn1.SignatureTLV(ok.ServerSignature1)
	if err != nil {
		return nil, nil, err
	}

	out := struct {
		TransactionID       string `json:"transactionId"`
		ServerSigned1       string `json:"serverSigned1"`
		ServerSignature1    string `json:"serverSignature1"`
		EUICCCIPKIDToBeUsed string `json:"euiccCiPKIdToBeUsed,omitempty"`
		ServerCertificate   string `json:"serverCertificate"`
	}{
		TransactionID:     fmt.Sprintf("%X", ok.TransactionID),
		ServerSigned1:     b64(ok.ServerSigned1.Raw),
		ServerSignature1:  b64(sig),
		ServerCertificate: b64(ok.ServerCertificate),
	}

	if ok.EUICCCIPKIDToBeUsed != nil {
		tlv, err := rspasn1.OctetStringTLV(ok.EUICCCIPKIDToBeUsed)
		if err != nil {
			return nil, nil, err
		}

		out.EUICCCIPKIDToBeUsed = b64(tlv)
	}

	return out, nil, nil
}

// SGP.22 v2.5 section 6.5.2.8
func (s *Server) jsonAuthenticateClient(ctx context.Context, r *http.Request, body []byte) (any, *Status, error) {
	var in struct {
		TransactionID              string `json:"transactionId"`
		AuthenticateServerResponse string `json:"authenticateServerResponse"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	txid, st := decodeTxID(in.TransactionID)
	if st != nil {
		return nil, st, nil
	}

	resp, st := decodeB64("authenticateServerResponse", in.AuthenticateServerResponse)
	if st != nil {
		return nil, st, nil
	}

	ok, st, err := s.authenticateClient(ctx, r, &rspasn1.AuthenticateClientRequest{TransactionID: txid, AuthenticateServerResponse: resp})
	if st != nil || err != nil {
		return nil, st, err
	}

	sig, err := rspasn1.SignatureTLV(ok.SmdpSignature2)
	if err != nil {
		return nil, nil, err
	}

	return struct {
		TransactionID   string `json:"transactionId"`
		ProfileMetadata string `json:"profileMetadata"`
		SmdpSigned2     string `json:"smdpSigned2"`
		SmdpSignature2  string `json:"smdpSignature2"`
		SmdpCertificate string `json:"smdpCertificate"`
	}{
		TransactionID:   fmt.Sprintf("%X", ok.TransactionID),
		ProfileMetadata: b64(ok.ProfileMetadata),
		SmdpSigned2:     b64(ok.SmdpSigned2),
		SmdpSignature2:  b64(sig),
		SmdpCertificate: b64(ok.SmdpCertificate),
	}, nil, nil
}

// SGP.22 v2.5 section 6.5.2.7
func (s *Server) jsonGetBoundProfilePackage(ctx context.Context, r *http.Request, body []byte) (any, *Status, error) {
	var in struct {
		TransactionID           string `json:"transactionId"`
		PrepareDownloadResponse string `json:"prepareDownloadResponse"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	txid, st := decodeTxID(in.TransactionID)
	if st != nil {
		return nil, st, nil
	}

	resp, st := decodeB64("prepareDownloadResponse", in.PrepareDownloadResponse)
	if st != nil {
		return nil, st, nil
	}

	ok, st, err := s.getBoundProfilePackage(ctx, r, &rspasn1.GetBoundProfilePackageRequest{TransactionID: txid, PrepareDownloadResponse: resp})
	if st != nil || err != nil {
		return nil, st, err
	}

	return struct {
		TransactionID       string `json:"transactionId"`
		BoundProfilePackage string `json:"boundProfilePackage"`
	}{fmt.Sprintf("%X", ok.TransactionID), b64(ok.BoundProfilePackage)}, nil, nil
}

// SGP.22 v2.5 section 6.5.2.10
func (s *Server) jsonCancelSession(ctx context.Context, r *http.Request, body []byte) (any, *Status, error) {
	var in struct {
		TransactionID         string `json:"transactionId"`
		CancelSessionResponse string `json:"cancelSessionResponse"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	txid, st := decodeTxID(in.TransactionID)
	if st != nil {
		return nil, st, nil
	}

	resp, st := decodeB64("cancelSessionResponse", in.CancelSessionResponse)
	if st != nil {
		return nil, st, nil
	}

	st, err := s.cancelSession(ctx, r, &rspasn1.CancelSessionRequestEs9{TransactionID: txid, CancelSessionResponse: resp})

	return nil, st, err
}

// SGP.22 v2.5 section 6.5.2.9
func (s *Server) jsonHandleNotification(w http.ResponseWriter, r *http.Request) {
	var (
		st  *Status
		err error
	)

	ctx, done := s.observe(r.Context(), functionHandleNotification)
	defer func() { done(st, err) }()

	r = r.WithContext(ctx)

	body, err := s.readBody(w, r)
	if err != nil {
		st, err = status(subjectProtocolFormat, reasonInvalid, "unreadable body"), nil

		http.Error(w, "request body too large or unreadable", http.StatusBadRequest)

		return
	}

	if st = checkAdminProtocol(r); st != nil {
		http.Error(w, st.Message, http.StatusBadRequest)
		return
	}

	var in struct {
		PendingNotification string `json:"pendingNotification"`
	}

	if st = decodeJSON(body, &in); st != nil {
		http.Error(w, st.Message, http.StatusBadRequest)
		return
	}

	der, st := decodeB64("pendingNotification", in.PendingNotification)
	if st != nil {
		http.Error(w, st.Message, http.StatusBadRequest)
		return
	}

	err = s.handleNotification(ctx, r, der)
	s.finishNotification(w, r, err)
}

func (s *Server) finishNotification(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, rspasn1.ErrMalformed) {
		http.Error(w, "malformed pendingNotification", http.StatusBadRequest)
		return
	}

	if err != nil {
		s.cfg.Logger.ErrorContext(r.Context(), "ES9+ notification failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)

		return
	}

	w.Header().Set(headerAdminProtocol, ResponseProtocol(r))
	w.WriteHeader(http.StatusNoContent)
}

// SGP.22 v2.5 section 6.6
func (s *Server) asn1Handler(w http.ResponseWriter, r *http.Request) {
	start := s.cfg.Now()

	reject := func(st *Status, message string, code int) {
		s.cfg.Metrics.observe(functionUnknown, st.Subject+"/"+st.Reason, s.cfg.Now().Sub(start))
		http.Error(w, message, code)
	}

	body, err := s.readBody(w, r)
	if err != nil {
		reject(status(subjectProtocolFormat, reasonInvalid, "unreadable body"), "request body too large or unreadable",
			http.StatusBadRequest)

		return
	}

	if st := checkAdminProtocol(r); st != nil {
		reject(st, st.Message, http.StatusBadRequest)
		return
	}

	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, contentTypeASN1) {
		reject(status(subjectProtocolFormat, reasonInvalid, "unsupported content type"), "unsupported content type",
			http.StatusUnsupportedMediaType)

		return
	}

	req, err := rspasn1.DecodeRemoteProfileProvisioningRequest(body)
	if err != nil {
		reject(status(subjectProtocolFormat, reasonInvalid, "malformed request"), "malformed request", http.StatusBadRequest)
		return
	}

	var st *Status

	ctx, done := s.observe(r.Context(), asn1Function(req))
	defer func() { done(st, err) }()

	r = r.WithContext(ctx)

	if req.HandleNotification != nil {
		err = s.handleNotification(ctx, r, req.HandleNotification.PendingNotification)
		s.finishNotification(w, r, err)

		return
	}

	inner, st, err := s.asn1Dispatch(ctx, r, req)
	if err != nil {
		s.internalError(w, r, err)
		return
	}

	out, err := rspasn1.EncodeRemoteProfileProvisioningResponse(inner)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set(headerAdminProtocol, ResponseProtocol(r))
	w.Header().Set("Content-Type", contentTypeASN1)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) // #nosec G705
}

func asn1Function(req *rspasn1.RemoteProfileProvisioningRequest) string {
	switch {
	case req.InitiateAuthentication != nil:
		return functionInitiateAuthentication
	case req.AuthenticateClient != nil:
		return functionAuthenticateClient
	case req.GetBoundProfilePackage != nil:
		return functionGetBoundProfilePackage
	case req.HandleNotification != nil:
		return functionHandleNotification
	default:
		return functionCancelSession
	}
}

func (s *Server) asn1Dispatch(ctx context.Context, r *http.Request, req *rspasn1.RemoteProfileProvisioningRequest) ([]byte, *Status, error) {
	var (
		inner []byte
		st    *Status
		err   error
	)

	v26 := clientV26(r)

	switch {
	case req.InitiateAuthentication != nil:
		var ok *rspasn1.InitiateAuthenticationOk
		if ok, st, err = s.initiateAuthentication(ctx, r, req.InitiateAuthentication); err == nil {
			inner, err = (&rspasn1.InitiateAuthenticationResponse{Ok: ok, Error: initiateAuthenticationCode(st)}).Encode()
		}
	case req.AuthenticateClient != nil:
		var ok *rspasn1.AuthenticateClientOk
		if ok, st, err = s.authenticateClient(ctx, r, req.AuthenticateClient); err == nil {
			inner, err = (&rspasn1.AuthenticateClientResponseEs9{Ok: ok, Error: authenticateClientCode(st, v26)}).Encode()
		}
	case req.GetBoundProfilePackage != nil:
		var ok *rspasn1.GetBoundProfilePackageOk
		if ok, st, err = s.getBoundProfilePackage(ctx, r, req.GetBoundProfilePackage); err == nil {
			inner, err = (&rspasn1.GetBoundProfilePackageResponse{Ok: ok, Error: getBoundProfilePackageCode(st, v26)}).Encode()
		}
	default:
		if st, err = s.cancelSession(ctx, r, req.CancelSession); err == nil {
			inner, err = (&rspasn1.CancelSessionResponseEs9{Ok: st == nil, Error: cancelSessionCode(st)}).Encode()
		}
	}

	return inner, st, err
}

func code(st *Status, codes map[string]int64, fallback int64) int64 {
	if st == nil {
		return 0
	}

	if c, ok := codes[st.Subject+"/"+st.Reason]; ok {
		return c
	}

	return fallback
}

// SGP.22 v2.5 section 6.6.2.1
func initiateAuthenticationCode(st *Status) int64 {
	return code(st, map[string]int64{
		subjectSMDPAddress + "/" + reasonRefused:        rspasn1.InitiateAuthenticationErrorInvalidDPAddress,
		subjectSVN + "/" + reasonUnsupported:            rspasn1.InitiateAuthenticationErrorEUICCVersionNotSupp,
		subjectSecurityConfig + "/" + reasonUnsupported: rspasn1.InitiateAuthenticationErrorCIPKNotSupported,
	}, rspasn1.InitiateAuthenticationErrorCIPKNotSupported)
}

// SGP.22 v2.5 section 6.6.2.2
// SGP.22 v2.7 section 6.6.2.2
func authenticateClientCode(st *Status, v26 bool) int64 {
	codes := map[string]int64{
		subjectEUMCertificate + "/" + reasonVerification:  rspasn1.AuthenticateClientErrorEUMCertificateInvalid,
		subjectEUMCertificate + "/" + reasonExpired:       rspasn1.AuthenticateClientErrorEUMCertificateExpired,
		subjectEUICCCert + "/" + reasonVerification:       rspasn1.AuthenticateClientErrorEUICCCertificateInvalid,
		subjectEUICCCert + "/" + reasonExpired:            rspasn1.AuthenticateClientErrorEUICCCertificateExpired,
		subjectEUICC + "/" + reasonVerification:           rspasn1.AuthenticateClientErrorEUICCSignatureInvalid,
		subjectMatchingID + "/" + reasonRefused:           rspasn1.AuthenticateClientErrorMatchingIDRefused,
		subjectEID + "/" + reasonRefused:                  rspasn1.AuthenticateClientErrorEIDMismatch,
		subjectProfileType + "/" + reasonStoppedOnWarning: rspasn1.AuthenticateClientErrorNoEligibleProfile,
		subjectCIPublicKey + "/" + reasonUnknown:          rspasn1.AuthenticateClientErrorCIPKUnknown,
		subjectTransactionID + "/" + reasonUnknown:        rspasn1.AuthenticateClientErrorInvalidTransactionID,
		subjectEUICC + "/" + reasonInsufficientMem:        rspasn1.AuthenticateClientErrorInsufficientMemory,
	}

	if v26 {
		codes[subjectDownloadOrder+"/"+reasonTimeToLiveExpired] = rspasn1.AuthenticateClientErrorDownloadOrderExpired
	}

	return code(st, codes, rspasn1.AuthenticateClientErrorUndefined)
}

// SGP.22 v2.5 section 6.6.2.3
// SGP.22 v2.7 section 6.6.2.3
func getBoundProfilePackageCode(st *Status, v26 bool) int64 {
	codes := map[string]int64{
		subjectEUICC + "/" + reasonVerification:    rspasn1.GetBoundProfilePackageErrorEUICCSignatureInvalid,
		subjectCC + "/" + reasonMissing:            rspasn1.GetBoundProfilePackageErrorConfirmationCodeMissing,
		subjectCC + "/" + reasonRefused:            rspasn1.GetBoundProfilePackageErrorConfirmationCodeRefused,
		subjectCC + "/" + reasonRetriesExceeded:    rspasn1.GetBoundProfilePackageErrorConfirmationCodeRetries,
		subjectProfile + "/" + reasonUnavailable:   rspasn1.GetBoundProfilePackageErrorBPPRebindingRefused,
		subjectTransactionID + "/" + reasonUnknown: rspasn1.GetBoundProfilePackageErrorInvalidTransactionID,
	}

	if !v26 {
		codes[subjectDownloadOrder+"/"+reasonTimeToLiveExpired] = rspasn1.GetBoundProfilePackageErrorDownloadOrderExpired
	}

	return code(st, codes, rspasn1.GetBoundProfilePackageErrorUndefined)
}

// SGP.22 v2.5 section 6.6.2.5
func cancelSessionCode(st *Status) int64 {
	return code(st, map[string]int64{
		subjectTransactionID + "/" + reasonUnknown: rspasn1.CancelSessionErrorInvalidTransactionID,
		subjectEUICC + "/" + reasonVerification:    rspasn1.CancelSessionErrorEUICCSignatureInvalid,
	}, rspasn1.CancelSessionErrorUndefined)
}
