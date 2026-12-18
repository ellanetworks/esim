package esipa

import (
	"net/http"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

// SGP.32 v1.3 section 6.1.1
// SGP.32 v1.3 section 6.3.1
func (s *Server) asn1(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	msg, err := rspasn1.DecodeEsipaMessageFromIpaToEim(body)
	if err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return "unknown", "malformed"
	}

	ctx := r.Context()

	var out rspasn1.EsipaMessageFromEimToIpa

	switch {
	case msg.GetEimPackage != nil:
		resp, err := s.cfg.Core.GetEimPackage(ctx, msg.GetEimPackage)
		if err != nil {
			return s.internalError(w, r, FunctionGetEimPackage, err)
		}

		out.GetEimPackage = resp

		return s.writeASN1(w, r, FunctionGetEimPackage, eimPackageResult(resp), &out)
	case msg.ProvideEimPackageResult != nil:
		resp, err := s.cfg.Core.ProvideEimPackageResult(ctx, msg.ProvideEimPackageResult)
		if err != nil {
			return s.internalError(w, r, FunctionProvideEimPackageResult, err)
		}

		out.ProvideEimPackageResult = resp

		return s.writeASN1(w, r, FunctionProvideEimPackageResult, provideResult(resp), &out)
	case msg.HandleNotification != nil:
		return s.handleNotification(w, r, msg.HandleNotification)
	case msg.InitiateAuthentication != nil:
		resp, _, err := s.cfg.Core.InitiateAuthentication(ctx, msg.InitiateAuthentication)
		if err != nil {
			return s.internalError(w, r, FunctionInitiateAuthentication, err)
		}

		out.InitiateAuthentication = resp

		return s.writeASN1(w, r, FunctionInitiateAuthentication, outcome(resp.Ok != nil), &out)
	case msg.AuthenticateClient != nil:
		resp, _, err := s.cfg.Core.AuthenticateClient(ctx, msg.AuthenticateClient)
		if err != nil {
			return s.internalError(w, r, FunctionAuthenticateClient, err)
		}

		out.AuthenticateClient = resp

		return s.writeASN1(w, r, FunctionAuthenticateClient, outcome(resp.Error == nil), &out)
	case msg.GetBoundProfilePackage != nil:
		resp, _, err := s.cfg.Core.GetBoundProfilePackage(ctx, msg.GetBoundProfilePackage)
		if err != nil {
			return s.internalError(w, r, FunctionGetBoundProfilePackage, err)
		}

		out.GetBoundProfilePackage = resp

		return s.writeASN1(w, r, FunctionGetBoundProfilePackage, outcome(resp.Ok != nil), &out)
	case msg.CancelSession != nil:
		resp, _, err := s.cfg.Core.CancelSession(ctx, msg.CancelSession)
		if err != nil {
			return s.internalError(w, r, FunctionCancelSession, err)
		}

		out.CancelSession = resp

		return s.writeASN1(w, r, FunctionCancelSession, outcome(resp.Ok), &out)
	default:
		return s.notSupported(w, FunctionTransferEimPackage)
	}
}

// SGP.32 v1.3 section 5.14.7
// SGP.32 v1.3 section 6.1.1
func (s *Server) handleNotification(w http.ResponseWriter, r *http.Request, req *rspasn1.HandleNotificationEsipa) (string, string) {
	if err := s.cfg.Core.HandleNotification(r.Context(), req); err != nil {
		return s.internalError(w, r, FunctionHandleNotification, err)
	}

	w.WriteHeader(http.StatusNoContent)

	return FunctionHandleNotification, "ok"
}

func (s *Server) writeASN1(w http.ResponseWriter, r *http.Request, function, result string, msg *rspasn1.EsipaMessageFromEimToIpa) (string, string) {
	der, err := msg.Encode()
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	w.Header().Set("Content-Type", ContentTypeASN1)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)

	return function, result
}

func outcome(ok bool) string {
	if ok {
		return "ok"
	}

	return "error"
}
