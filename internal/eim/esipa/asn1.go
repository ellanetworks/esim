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
	undefined := int64(127)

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
		return s.handleNotification(w, r, msg.HandleNotification.ProvideEimPackageResult)
	case msg.InitiateAuthentication != nil:
		out.InitiateAuthentication = &rspasn1.InitiateAuthenticationResponseEsipa{Error: undefined}
		return s.writeASN1(w, r, FunctionInitiateAuthentication, "not_supported", &out)
	case msg.AuthenticateClient != nil:
		out.AuthenticateClient = &rspasn1.AuthenticateClientResponseEsipa{Error: &undefined}
		return s.writeASN1(w, r, FunctionAuthenticateClient, "not_supported", &out)
	case msg.GetBoundProfilePackage != nil:
		out.GetBoundProfilePackage = &rspasn1.GetBoundProfilePackageResponseEsipa{Error: undefined}
		return s.writeASN1(w, r, FunctionGetBoundProfilePackage, "not_supported", &out)
	case msg.CancelSession != nil:
		out.CancelSession = &rspasn1.CancelSessionResponseEsipa{Error: undefined}
		return s.writeASN1(w, r, FunctionCancelSession, "not_supported", &out)
	default:
		return s.notSupported(w, FunctionTransferEimPackage)
	}
}

// SGP.32 v1.3 section 5.14.7
// SGP.32 v1.3 section 6.1.1
func (s *Server) handleNotification(w http.ResponseWriter, r *http.Request, result *rspasn1.ProvideEimPackageResult) (string, string) {
	if result == nil {
		return s.notSupported(w, FunctionHandleNotification)
	}

	if _, err := s.cfg.Core.ProvideEimPackageResult(r.Context(), result); err != nil {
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
