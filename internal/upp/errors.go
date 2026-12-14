package upp

import (
	"errors"
	"fmt"
)

var (
	ErrICCIDFormat          = errors.New("ICCID must be 19 or 20 decimal digits starting with 89")
	ErrICCIDChecksum        = errors.New("ICCID fails the Luhn check")
	ErrIMSIFormat           = errors.New("IMSI must be 6 to 15 decimal digits")
	ErrMNCLength            = errors.New("MNC length must be 2 or 3")
	ErrKeyLength            = errors.New("key must be 16 bytes")
	ErrOPcLength            = errors.New("OPc must be 16 bytes")
	ErrLastUsedSQNRange     = errors.New("last-used SQN must be below 2^48 - 64")
	ErrPLMNFormat           = errors.New("PLMN must have a 3-digit MCC and a 2 or 3-digit MNC")
	ErrAccessTechnology     = errors.New("unknown access technology")
	ErrPLMNListTooLong      = errors.New("PLMN list is too long")
	ErrServiceNumber        = errors.New("service number out of range")
	ErrServiceConflict      = errors.New("service conflicts with the profile type")
	ErrPINFormat            = errors.New("PIN must be 4 to 8 decimal digits")
	ErrPUKFormat            = errors.New("PUK must be 8 decimal digits")
	ErrADMFormat            = errors.New("ADM must be 8 decimal digits or 16 hexadecimal characters")
	ErrAttempts             = errors.New("attempt count must be 1 to 15")
	ErrSUCIScheme           = errors.New("unknown SUCI protection scheme")
	ErrSUCIMissing          = errors.New("profile type requires SUCI parameters")
	ErrPublicKey            = errors.New("home network public key does not match the protection scheme")
	ErrRoutingIndicator     = errors.New("routing indicator must be 1 to 4 decimal digits")
	ErrSPNTooLong           = errors.New("service provider name must be at most 16 characters among letters, digits, space and !\"#%&'()*+,-./:;<=>?")
	ErrServiceNotAllowed    = errors.New("service is not supported")
	ErrServicePNN           = errors.New("services 46 and 129 need service 45")
	ErrFPLMNHome            = errors.New("forbidden PLMN list contains the home PLMN")
	ErrMSISDNRequired       = errors.New("MSISDN is required when the profile type has an ISIM")
	ErrIMSDomainTooLong     = errors.New("IMS domain is too long for the ISIM identities derived from it")
	ErrRecordTooLong        = errors.New("record is longer than 255 bytes")
	ErrISIMDisabled         = errors.New("ISIM identities given but the profile type has no ISIM")
	ErrISIMIdentity         = errors.New("ISIM identity is invalid")
	ErrIMSDomain            = errors.New("IMS domain must be a domain name of at most 253 characters")
	ErrMSISDNFormat         = errors.New("MSISDN must be 1 to 15 decimal digits")
	ErrSMSCAddressFormat    = errors.New("SMSC address is required: an E.164 number of 1 to 15 decimal digits, without '+'")
	ErrProfileTypeName      = errors.New("profile type name must be 1 to 64 characters of letters, digits, '.', '_' or '-'")
	ErrMetadataSPN          = errors.New("service provider name must be at most 32 characters, without control characters")
	ErrMetadataProfileName  = errors.New("profile name must be 1 to 64 characters, without control characters")
	ErrIcon                 = errors.New("icon must be a PNG or JPEG image of at most 1024 bytes")
	ErrPPR                  = errors.New("profile policy rule must be ppr1 or ppr2")
	ErrPPROwner             = errors.New("profile policy rules need the profile owner")
	ErrNotificationsTooMany = errors.New("at most 8 notification configurations")
	ErrNotificationAddress  = errors.New("notification address must be a fully qualified domain name with an optional port")
	ErrNotificationEvents   = errors.New("notification events must be one or more of install, enable, disable and delete, each once")
)

type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("%s: %v", e.Field, e.Err)
}

func (e *FieldError) Unwrap() error {
	return e.Err
}

func fieldError(field string, err error) error {
	return &FieldError{Field: field, Err: err}
}
