package es9plus

import (
	"context"
	"crypto"
	"errors"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/tracing"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	rpcSystem  = "es9plus"
	roleDPAuth = "dpauth"
	roleDPPb   = "dppb"
)

var roleKey = attribute.Key("ella.esim.certificate.role")

func (s *Server) observe(ctx context.Context, function string) (context.Context, func(*Status, error)) {
	start := s.cfg.Now()

	ctx, span := tracing.Start(ctx, "ES9+/"+function, trace.WithAttributes(
		semconv.RPCSystemNameKey.String(rpcSystem),
		semconv.RPCMethod(function),
	))

	return ctx, func(st *Status, err error) {
		defer span.End()

		if errors.Is(err, rspasn1.ErrMalformed) {
			st, err = status(subjectProtocolFormat, reasonInvalid, "malformed"), nil
		}

		result := resultSuccess

		switch {
		case err != nil:
			result = resultError

			span.SetAttributes(semconv.ErrorTypeOther)
			span.SetStatus(codes.Error, err.Error())
		case st != nil:
			result = st.Subject + "/" + st.Reason
			span.SetAttributes(semconv.ErrorTypeKey.String(result))
			span.SetStatus(codes.Error, "")
		}

		span.SetAttributes(semconv.RPCResponseStatusCode(result))
		s.cfg.Metrics.observe(function, result, s.cfg.Now().Sub(start))
	}
}

func signPlain(ctx context.Context, role string, key crypto.Signer, data []byte) ([]byte, error) {
	_, span := tracing.Start(ctx, "sign", trace.WithAttributes(roleKey.String(role)))

	sig, err := signer.SignPlain(key, data)
	tracing.End(span, err)

	return sig, err
}

func (s *Server) verifyEUICCChain(ctx context.Context, euicc, eum, ciSKI []byte, variants []pki.Variant) (*pki.EUICCChain, error) {
	_, span := tracing.Start(ctx, "verify eUICC chain")

	chain, err := s.cfg.Credentials.CIs.VerifyEUICCChain(euicc, eum, ciSKI, variants, s.cfg.Now())
	tracing.End(span, err)

	return chain, err
}
