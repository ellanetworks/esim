package eim

import (
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

var profileTags = map[uint16]db.EimProfileFields{
	0x4F:   db.EimProfileISDPAID,
	0x9F70: db.EimProfileStateField,
	0x90:   db.EimProfileNickname,
	0x91:   db.EimProfileServiceProviderName,
	0x92:   db.EimProfileName,
	0x95:   db.EimProfileClass,
	0x9F7B: db.EimProfileEcallIndication,
	0x9F26: db.EimProfileFallbackAttribute,
	0x9F67: db.EimProfileFallbackAllowed,
}

// SGP.32 v1.3 section 2.11.1.1.3
var defaultProfileFields = db.EimProfileISDPAID | db.EimProfileStateField | db.EimProfileServiceProviderName | db.EimProfileName |
	db.EimProfileClass | db.EimProfileEcallIndication | db.EimProfileFallbackAttribute | db.EimProfileFallbackAllowed

var profileStates = map[int64]db.EimProfileState{0: db.EimProfileDisabled, 1: db.EimProfileEnabled}

func iccidString(iccid rspasn1.ICCID) string {
	return upp.DecodeICCID(iccid[:])
}

// SGP.32 v1.3 section 2.11.2.1
// SGP.32 v1.3 section 3.4
func profileUpdate(p db.EimPackage, data *rspasn1.EuiccPackageResultDataSigned) *db.EimProfileUpdate {
	req, err := rspasn1.DecodeEuiccPackageRequest(p.DER)
	if err != nil || len(req.Signed.Psmos) == 0 {
		return nil
	}

	psmos := req.Signed.Psmos
	u := &db.EimProfileUpdate{Source: db.EimProfileFromResult, PackageID: p.ID, Seq: data.SeqNumber}

	var enabled *rspasn1.ICCID

	for i, res := range data.Results {
		if res.Rollback != nil {
			if *res.Rollback == rspasn1.ResultOK && enabled != nil {
				u.Changes = append(u.Changes, db.EimProfileChange{Op: db.EimProfileRollback, ICCID: iccidString(*enabled)})
			}

			continue
		}

		if i >= len(psmos) {
			break
		}

		c, ok := profileChange(psmos[i], res)
		if !ok {
			break
		}

		if c.Op == "" {
			continue
		}

		if c.Op == db.EimProfileEnable {
			enabled = &psmos[i].Enable.ICCID
		}

		u.Changes = append(u.Changes, c)
	}

	if len(u.Changes) == 0 {
		return nil
	}

	return u
}

func succeeded(v *int64) bool {
	return v != nil && *v == rspasn1.ResultOK
}

// SGP.32 v1.3 section 3.4.1
// SGP.32 v1.3 section 3.4.2
// SGP.32 v1.3 section 3.4.3
// SGP.32 v1.3 section 3.4.6
// SGP.32 v1.3 section 3.4.7
func profileChange(psmo rspasn1.Psmo, res rspasn1.EuiccResultData) (db.EimProfileChange, bool) {
	switch {
	case psmo.Enable != nil && res.Enable != nil:
		if !succeeded(res.Enable) {
			return db.EimProfileChange{}, true
		}

		return db.EimProfileChange{Op: db.EimProfileEnable, ICCID: iccidString(psmo.Enable.ICCID), Rollback: psmo.Enable.RollbackFlag}, true
	case psmo.Disable != nil && res.Disable != nil:
		if !succeeded(res.Disable) {
			return db.EimProfileChange{}, true
		}

		return db.EimProfileChange{Op: db.EimProfileDisable, ICCID: iccidString(*psmo.Disable)}, true
	case psmo.Delete != nil && res.Delete != nil:
		if !succeeded(res.Delete) {
			return db.EimProfileChange{}, true
		}

		return db.EimProfileChange{Op: db.EimProfileDelete, ICCID: iccidString(*psmo.Delete)}, true
	case psmo.SetFallbackAttribute != nil && res.SetFallbackAttribute != nil:
		if !succeeded(res.SetFallbackAttribute) {
			return db.EimProfileChange{}, true
		}

		return db.EimProfileChange{Op: db.EimProfileSetFallback, ICCID: iccidString(*psmo.SetFallbackAttribute)}, true
	case psmo.UnsetFallbackAttribute && res.UnsetFallbackAttribute != nil:
		if !succeeded(res.UnsetFallbackAttribute) {
			return db.EimProfileChange{}, true
		}

		return db.EimProfileChange{Op: db.EimProfileUnsetFallback}, true
	case psmo.ListProfileInfo != nil && res.ListProfileInfo != nil:
		if res.ListProfileInfo.Ok == nil {
			return db.EimProfileChange{}, true
		}

		return listChange(psmo.ListProfileInfo, res.ListProfileInfo.Ok), true
	case res.ProcessingTerminated != nil || res.Unknown != nil:
		return db.EimProfileChange{}, false
	}

	return db.EimProfileChange{}, res.Enable == nil && res.Disable == nil && res.Delete == nil && res.SetFallbackAttribute == nil &&
		res.UnsetFallbackAttribute == nil && res.ListProfileInfo == nil
}

// SGP.32 v1.3 section 2.11.1.1.3
func listChange(req *rspasn1.ProfileInfoListRequest, list []rspasn1.ProfileInfo) db.EimProfileChange {
	fields, custom := defaultProfileFields, req.TagList != nil
	if custom {
		fields = requestedFields(req.TagList)
	}

	c := db.EimProfileChange{
		Op: db.EimProfileList, Fields: fields, Profiles: make([]db.EimProfile, 0, len(list)),
		Full: !custom && req.SearchICCID == nil && req.SearchISDPAID == nil && req.SearchProfileClass == nil,
	}

	for _, info := range list {
		if info.ICCID == nil {
			continue
		}

		c.Profiles = append(c.Profiles, listedProfile(info))
	}

	return c
}

func requestedFields(tags []byte) db.EimProfileFields {
	var fields db.EimProfileFields

	for i := 0; i < len(tags); i++ {
		tag := uint16(tags[i])

		if tags[i]&0x1F == 0x1F && i+1 < len(tags) {
			i++
			tag = tag<<8 | uint16(tags[i])
		}

		fields |= profileTags[tag]
	}

	return fields
}

// SGP.32 v1.3 section 4.4
func listedProfile(info rspasn1.ProfileInfo) db.EimProfile {
	flag := func(v *bool) *bool {
		b := v != nil && *v
		return &b
	}

	p := db.EimProfile{
		ICCID: iccidString(*info.ICCID), ISDPAID: info.ISDPAID, Name: info.ProfileName, ServiceProviderName: info.ServiceProviderName,
		Nickname: info.ProfileNickname, Class: info.ProfileClass, FallbackAttribute: flag(&info.FallbackAttribute),
		FallbackAllowed: flag(info.FallbackAllowed), EcallIndication: flag(info.EcallIndication),
	}

	if info.ProfileState != nil {
		p.State = profileStates[*info.ProfileState]
	}

	return p
}

// SGP.22 v3.1 section 5.5.3
func installedProfile(pir *rspasn1.ProfileInstallationResult, packageID int64, metadata []byte) *db.EimProfileUpdate {
	md := pir.Data.NotificationMetadata
	if pir.Data.Success == nil || md.ICCID == nil {
		return nil
	}

	no := false
	p := db.EimProfile{ICCID: iccidString(*md.ICCID), ISDPAID: pir.Data.Success.AID, State: db.EimProfileDisabled, FallbackAttribute: &no}
	fields := db.EimProfileISDPAID | db.EimProfileStateField | db.EimProfileFallbackAttribute

	if metadata != nil {
		if m, err := rspasn1.DecodeStoreMetadataRequest(metadata); err == nil && m.ICCID == *md.ICCID {
			class := rspasn1.ProfileClassOperational
			if m.ProfileClass != nil {
				class = *m.ProfileClass
			}

			p.Name, p.ServiceProviderName, p.Class = &m.ProfileName, &m.ServiceProviderName, &class
			fields |= db.EimProfileName | db.EimProfileServiceProviderName | db.EimProfileClass
		}
	}

	return &db.EimProfileUpdate{
		Source: db.EimProfileFromDownload, PackageID: packageID, Seq: md.SeqNumber,
		Changes: []db.EimProfileChange{{Op: db.EimProfileUpsert, Fields: fields, Profiles: []db.EimProfile{p}}},
	}
}
