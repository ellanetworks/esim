package es9plus

import (
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

// TCA eUICC Profile Package v3.4.1 section 8.2.2
const (
	capabilityUSIM     = 1
	capabilityISIM     = 2
	capabilityMilenage = 4
	tagFreeNVMemory    = 0x82
	maxResourceValue   = 8
)

var (
	minimumProfileVersion = rspasn1.VersionType{2, 3, 0}
	fieldTestPPVersion    = rspasn1.VersionType{255, 255, 255}
)

// SGP.22 v2.5 Annex F
// SGP.22 v2.5 section 5.6.3
func eligible(info *rspasn1.EUICCInfo2, p db.Profile) *Status {
	if p.RefuseFieldTest && info.PPVersion == fieldTestPPVersion {
		return status(subjectProfileType, reasonStoppedOnWarning, "the profile type refuses Field-Test eUICCs")
	}

	if compareVersion(info.ProfileVersion, minimumProfileVersion) < 0 {
		return status(subjectProfileType, reasonStoppedOnWarning, "eUICC profile package version %s is older than %s",
			info.ProfileVersion, minimumProfileVersion)
	}

	required := []int{capabilityUSIM, capabilityMilenage}
	if p.ISIM {
		required = append(required, capabilityISIM)
	}

	for _, bit := range required {
		if info.UICCCapability.At(bit) != 1 {
			return status(subjectProfileType, reasonStoppedOnWarning, "the eUICC lacks UICC capability %d", bit)
		}
	}

	if free, ok := freeNVMemory(info.ExtCardResource); ok && free < uint64(p.UPPSize) { // #nosec G115
		return status(subjectEUICC, reasonInsufficientMem, "the eUICC has %d bytes free, the profile needs at least %d", free, p.UPPSize)
	}

	return nil
}

func compareVersion(a, b rspasn1.VersionType) int {
	for i := range a {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}

	return 0
}

// SGP.22 v2.5 section 5.7.8
func freeNVMemory(resource []byte) (uint64, bool) {
	for len(resource) >= 2 {
		tag, n := resource[0], int(resource[1])
		if len(resource) < 2+n {
			return 0, false
		}

		value := resource[2 : 2+n]
		resource = resource[2+n:]

		if tag != tagFreeNVMemory || n == 0 || n > maxResourceValue {
			continue
		}

		var v uint64
		for _, b := range value {
			v = v<<8 | uint64(b)
		}

		return v, true
	}

	return 0, false
}
