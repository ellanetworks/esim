package pki

import "encoding/asn1"

type Role int

const (
	RoleCI Role = iota + 1
	RoleEUM
	RoleEUICC
	RoleDPAuth
	RoleDPPb
	RoleDPTLS
	RoleDSTLS
)

func (r Role) String() string {
	switch r {
	case RoleCI:
		return "CI"
	case RoleEUM:
		return "EUM"
	case RoleEUICC:
		return "eUICC"
	case RoleDPAuth:
		return "SM-DP+ auth"
	case RoleDPPb:
		return "SM-DP+ pb"
	case RoleDPTLS:
		return "SM-DP+ TLS"
	case RoleDSTLS:
		return "SM-DS TLS"
	default:
		return "unknown"
	}
}

// SGP.22 v3.1 section 4.5.2.0a
type Variant int

const (
	VariantO Variant = iota + 1
	VariantOv3
)

func (v Variant) String() string {
	switch v {
	case VariantO:
		return "O"
	case VariantOv3:
		return "Ov3"
	default:
		return "unknown"
	}
}

// SGP.22 v3.1 section 2.4a.1.0
var (
	OIDRoleCI        = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 0}
	OIDRoleEUM       = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 0, 0, 0}
	OIDRoleEUICC     = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 0, 0, 0, 0, 0}
	OIDRoleEUICCV2   = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 1}
	OIDRoleEUMV2     = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 2}
	OIDRoleDPTLSV2   = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 3}
	OIDRoleDPAuthV2  = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 4}
	OIDRoleDPPbV2    = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 5}
	OIDRoleDSTLSV2   = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 1, 6}
	OIDPermittedEINs = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 2, 0}
)

var (
	oidExtSubjectKeyID   = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidExtSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtNameConstr     = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidExtKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtBasicConstr    = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtPolicies       = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidExtExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidAttrCommonName    = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidAttrOrg           = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidAttrSerial        = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidECPublicKey       = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)
