package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
)

var ErrUnsupportedCurve = errors.New("signer: unsupported curve")

// SGP.22 v2.5 section 2.6.7.1
// SGP.22 v3.1 section 2.6.5
var (
	OIDNamedCurveP256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	OIDBrainpoolP256r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
	OIDFRP256V1        = asn1.ObjectIdentifier{1, 2, 250, 1, 223, 101, 256, 1}
)

var curveNames = map[string]string{
	OIDNamedCurveP256.String():                                    "P-256",
	OIDBrainpoolP256r1.String():                                   "brainpoolP256r1",
	OIDFRP256V1.String():                                          "FRP256V1",
	asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}.String():     "P-192",
	asn1.ObjectIdentifier{1, 3, 132, 0, 33}.String():              "P-224",
	asn1.ObjectIdentifier{1, 3, 132, 0, 34}.String():              "P-384",
	asn1.ObjectIdentifier{1, 3, 132, 0, 35}.String():              "P-521",
	asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 3}.String(): "brainpoolP192r1",
}

type UnsupportedCurveError struct {
	Curve string
	OID   asn1.ObjectIdentifier
}

func (e *UnsupportedCurveError) Error() string {
	if e.OID != nil {
		return fmt.Sprintf("signer: unsupported curve %s (%s)", e.Curve, e.OID)
	}

	return "signer: unsupported curve " + e.Curve
}

func (e *UnsupportedCurveError) Is(target error) bool { return target == ErrUnsupportedCurve }

func UnsupportedCurve(oid asn1.ObjectIdentifier) *UnsupportedCurveError {
	name, ok := curveNames[oid.String()]
	if !ok {
		name = "unknown"
	}

	return &UnsupportedCurveError{Curve: name, OID: oid}
}

func P256PublicKey(pub crypto.PublicKey) (*ecdsa.PublicKey, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, &UnsupportedCurveError{Curve: fmt.Sprintf("non-ECDSA key %T", pub)}
	}

	if k.Curve != elliptic.P256() {
		return nil, &UnsupportedCurveError{Curve: k.Curve.Params().Name}
	}

	return k, nil
}
