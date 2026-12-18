package api

import (
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

const maxCommands = 32

var eimICCIDRE = regexp.MustCompile(`^89[0-9]{16,18}$`)

var eimIDTypeValues = map[string]int64{
	"oid": rspasn1.EimIDTypeOID, "fqdn": rspasn1.EimIDTypeFQDN, "proprietary": rspasn1.EimIDTypeProprietary,
}

var eimProtocols = map[string]int{
	"retrieve_https": rspasn1.EimRetrieveHTTPS, "retrieve_coaps": rspasn1.EimRetrieveCoAPS, "inject_https": rspasn1.EimInjectHTTPS,
	"inject_coaps": rspasn1.EimInjectCoAPS, "proprietary": rspasn1.EimProprietary,
}

var profileClassValues = map[string]int64{
	"test": rspasn1.ProfileClassTest, "provisioning": rspasn1.ProfileClassProvisioning, "operational": rspasn1.ProfileClassOperational,
}

type ICCIDParams struct {
	ICCID string `json:"iccid"`
}

type EnableParams struct {
	ICCID    string `json:"iccid"`
	Rollback bool   `json:"rollback"`
}

type ListProfileInfoParams struct {
	ICCID        string `json:"iccid"`
	ISDPAID      string `json:"isdp_aid"`
	ProfileClass string `json:"profile_class"`
	Tags         string `json:"tags"`
}

type ConfigureImmediateEnableParams struct {
	ImmediateEnable    bool    `json:"immediate_enable"`
	DefaultSMDPOID     string  `json:"default_smdp_oid"`
	DefaultSMDPAddress *string `json:"default_smdp_address"`
}

type SetDefaultDpAddressParams struct {
	Address string `json:"address"`
}

type PSMOParams struct {
	Enable                   *EnableParams                   `json:"enable,omitempty"`
	Disable                  *ICCIDParams                    `json:"disable,omitempty"`
	Delete                   *ICCIDParams                    `json:"delete,omitempty"`
	ListProfileInfo          *ListProfileInfoParams          `json:"list_profile_info,omitempty"`
	GetRAT                   *struct{}                       `json:"get_rat,omitempty"`
	ConfigureImmediateEnable *ConfigureImmediateEnableParams `json:"configure_immediate_enable,omitempty"`
	SetFallbackAttribute     *ICCIDParams                    `json:"set_fallback_attribute,omitempty"`
	UnsetFallbackAttribute   *struct{}                       `json:"unset_fallback_attribute,omitempty"`
	SetDefaultDpAddress      *SetDefaultDpAddressParams      `json:"set_default_dp_address,omitempty"`
}

type QueuePSMOsParams struct {
	PSMOs []PSMOParams `json:"psmos"`
}

type EimConfigParams struct {
	EimID                   string   `json:"eim_id"`
	EimIDType               string   `json:"eim_id_type"`
	EimFQDN                 *string  `json:"eim_fqdn"`
	CounterValue            *int64   `json:"counter_value"`
	AssociationToken        bool     `json:"association_token"`
	EimPublicKey            string   `json:"eim_public_key"`
	EimCertificate          string   `json:"eim_certificate"`
	TrustedEimPublicKeyTLS  string   `json:"trusted_eim_public_key_tls"`
	TrustedCertificateTLS   string   `json:"trusted_certificate_tls"`
	EimSupportedProtocols   []string `json:"eim_supported_protocols"`
	EUICCCIPKID             string   `json:"euicc_ci_pkid"`
	IndirectProfileDownload bool     `json:"indirect_profile_download"`
}

type DeleteEimParams struct {
	EimID string `json:"eim_id"`
}

type ECOParams struct {
	AddEim    *EimConfigParams `json:"add_eim,omitempty"`
	UpdateEim *EimConfigParams `json:"update_eim,omitempty"`
	DeleteEim *DeleteEimParams `json:"delete_eim,omitempty"`
	ListEim   *struct{}        `json:"list_eim,omitempty"`
}

type QueueECOsParams struct {
	ECOs []ECOParams `json:"ecos"`
}

func iccid(v string) (rspasn1.ICCID, error) {
	if !eimICCIDRE.MatchString(v) {
		return rspasn1.ICCID{}, errors.New("iccid must be 18 to 20 digits starting with 89")
	}

	return rspasn1.ICCID(upp.EncodeICCID(v)), nil
}

func countSet(set ...bool) int {
	n := 0

	for _, s := range set {
		if s {
			n++
		}
	}

	return n
}

func (p QueuePSMOsParams) psmos() ([]rspasn1.Psmo, []string, error) {
	if len(p.PSMOs) == 0 || len(p.PSMOs) > maxCommands {
		return nil, nil, fmt.Errorf("psmos must have 1 to %d entries", maxCommands)
	}

	out := make([]rspasn1.Psmo, 0, len(p.PSMOs))
	names := make([]string, 0, len(p.PSMOs))

	for i, v := range p.PSMOs {
		psmo, name, err := v.psmo()
		if err != nil {
			return nil, nil, fmt.Errorf("psmos[%d]: %w", i, err)
		}

		out = append(out, psmo)
		names = append(names, name)
	}

	return out, names, nil
}

func (v PSMOParams) psmo() (rspasn1.Psmo, string, error) {
	if countSet(v.Enable != nil, v.Disable != nil, v.Delete != nil, v.ListProfileInfo != nil, v.GetRAT != nil,
		v.ConfigureImmediateEnable != nil, v.SetFallbackAttribute != nil, v.UnsetFallbackAttribute != nil,
		v.SetDefaultDpAddress != nil) != 1 {
		return rspasn1.Psmo{}, "", errors.New("must have exactly one command")
	}

	withICCID := func(name, value string, set func(rspasn1.ICCID)) (string, error) {
		id, err := iccid(value)
		if err != nil {
			return "", err
		}

		set(id)

		return name + " " + value, nil
	}

	var (
		out  rspasn1.Psmo
		name string
		err  error
	)

	switch {
	case v.Enable != nil:
		name, err = withICCID("enable", v.Enable.ICCID, func(id rspasn1.ICCID) {
			out.Enable = &rspasn1.PsmoEnable{ICCID: id, RollbackFlag: v.Enable.Rollback}
		})
	case v.Disable != nil:
		name, err = withICCID("disable", v.Disable.ICCID, func(id rspasn1.ICCID) { out.Disable = &id })
	case v.Delete != nil:
		name, err = withICCID("delete", v.Delete.ICCID, func(id rspasn1.ICCID) { out.Delete = &id })
	case v.SetFallbackAttribute != nil:
		name, err = withICCID("setFallbackAttribute", v.SetFallbackAttribute.ICCID, func(id rspasn1.ICCID) {
			out.SetFallbackAttribute = &id
		})
	case v.ListProfileInfo != nil:
		out.ListProfileInfo, err = v.ListProfileInfo.request()
		name = "listProfileInfo"
	case v.GetRAT != nil:
		out.GetRAT, name = true, "getRAT"
	case v.ConfigureImmediateEnable != nil:
		out.ConfigureImmediateEnable, err = v.ConfigureImmediateEnable.request()
		name = "configureImmediateEnable"
	case v.UnsetFallbackAttribute != nil:
		out.UnsetFallbackAttribute, name = true, "unsetFallbackAttribute"
	default:
		if v.SetDefaultDpAddress.Address == "" {
			return out, "", errors.New("set_default_dp_address needs an address")
		}

		out.SetDefaultDpAddress, name = &v.SetDefaultDpAddress.Address, "setDefaultDpAddress "+v.SetDefaultDpAddress.Address
	}

	return out, name, err
}

func (p ListProfileInfoParams) request() (*rspasn1.ProfileInfoListRequest, error) {
	if countSet(p.ICCID != "", p.ISDPAID != "", p.ProfileClass != "") > 1 {
		return nil, errors.New("list_profile_info takes at most one of iccid, isdp_aid and profile_class")
	}

	out := &rspasn1.ProfileInfoListRequest{}

	if p.ICCID != "" {
		id, err := iccid(p.ICCID)
		if err != nil {
			return nil, err
		}

		out.SearchICCID = &id
	}

	if p.ISDPAID != "" {
		aid, err := hex.DecodeString(p.ISDPAID)
		if err != nil || len(aid) < 5 || len(aid) > 16 {
			return nil, errors.New("isdp_aid must be 5 to 16 bytes in hex")
		}

		out.SearchISDPAID = aid
	}

	if p.ProfileClass != "" {
		c, ok := profileClassValues[p.ProfileClass]
		if !ok {
			return nil, errors.New("profile_class must be test, provisioning or operational")
		}

		out.SearchProfileClass = &c
	}

	if p.Tags != "" {
		tags, err := hex.DecodeString(p.Tags)
		if err != nil {
			return nil, errors.New("tags must be hex")
		}

		out.TagList = tags
	}

	return out, nil
}

func parseOID(v string) (asn1.ObjectIdentifier, error) {
	if !oidRE.MatchString(v) {
		return nil, errors.New("not a dotted OID")
	}

	parts := strings.Split(v, ".")
	out := make(asn1.ObjectIdentifier, 0, len(parts))

	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, err
		}

		out = append(out, n)
	}

	return out, nil
}

func (p ConfigureImmediateEnableParams) request() (*rspasn1.ConfigureImmediateEnable, error) {
	out := &rspasn1.ConfigureImmediateEnable{ImmediateEnableFlag: p.ImmediateEnable, DefaultSmdpAddress: p.DefaultSMDPAddress}

	if p.DefaultSMDPOID != "" {
		oid, err := parseOID(p.DefaultSMDPOID)
		if err != nil {
			return nil, errors.New("default_smdp_oid must be a dotted OID")
		}

		out.DefaultSmdpOID = oid
	}

	return out, nil
}

func (p QueueECOsParams) ecos() ([]rspasn1.Eco, []string, error) {
	if len(p.ECOs) == 0 || len(p.ECOs) > maxCommands {
		return nil, nil, fmt.Errorf("ecos must have 1 to %d entries", maxCommands)
	}

	out := make([]rspasn1.Eco, 0, len(p.ECOs))
	names := make([]string, 0, len(p.ECOs))

	for i, v := range p.ECOs {
		eco, name, err := v.eco()
		if err != nil {
			return nil, nil, fmt.Errorf("ecos[%d]: %w", i, err)
		}

		out = append(out, eco)
		names = append(names, name)
	}

	return out, names, nil
}

func (v ECOParams) eco() (rspasn1.Eco, string, error) {
	if countSet(v.AddEim != nil, v.UpdateEim != nil, v.DeleteEim != nil, v.ListEim != nil) != 1 {
		return rspasn1.Eco{}, "", errors.New("must have exactly one command")
	}

	var (
		out rspasn1.Eco
		err error
	)

	switch {
	case v.AddEim != nil:
		out.AddEim, err = v.AddEim.configuration()
		return out, "addEim " + v.AddEim.EimID, err
	case v.UpdateEim != nil:
		out.UpdateEim, err = v.UpdateEim.configuration()
		return out, "updateEim " + v.UpdateEim.EimID, err
	case v.DeleteEim != nil:
		out.DeleteEim = &v.DeleteEim.EimID
		return out, "deleteEim " + v.DeleteEim.EimID, nil
	default:
		out.ListEim = true
		return out, "listEim", nil
	}
}

func (p EimConfigParams) configuration() (*rspasn1.EimConfigurationData, error) {
	out := &rspasn1.EimConfigurationData{
		EimID: p.EimID, EimFQDN: p.EimFQDN, CounterValue: p.CounterValue, IndirectProfileDownload: p.IndirectProfileDownload,
	}

	if p.EimIDType != "" {
		t, ok := eimIDTypeValues[p.EimIDType]
		if !ok {
			return nil, errors.New("eim_id_type must be oid, fqdn or proprietary")
		}

		out.EimIDType = &t
	}

	if p.AssociationToken {
		token := rspasn1.RequestAssociationToken
		out.AssociationToken = &token
	}

	if p.EimPublicKey != "" && p.EimCertificate != "" {
		return nil, errors.New("give eim_public_key or eim_certificate, not both")
	}

	var err error

	for _, f := range []struct {
		name, value, blockType string
		dst                    *[]byte
	}{
		{"eim_public_key", p.EimPublicKey, "PUBLIC KEY", &out.EimPublicKey},
		{"eim_certificate", p.EimCertificate, "CERTIFICATE", &out.EimCertificate},
		{"trusted_eim_public_key_tls", p.TrustedEimPublicKeyTLS, "PUBLIC KEY", &out.TrustedEimPublicKeyTLS},
		{"trusted_certificate_tls", p.TrustedCertificateTLS, "CERTIFICATE", &out.TrustedCertificateTLS},
	} {
		if *f.dst, err = parsePEM(f.name, f.value, f.blockType); err != nil {
			return nil, err
		}
	}

	if p.EimSupportedProtocols != nil {
		bits := make([]int, 0, len(p.EimSupportedProtocols))

		for _, name := range p.EimSupportedProtocols {
			bit, ok := eimProtocols[name]
			if !ok {
				return nil, errors.New("eim_supported_protocols takes retrieve_https, retrieve_coaps, inject_https, inject_coaps and proprietary")
			}

			bits = append(bits, bit)
		}

		protocols := rspasn1.NamedBits(bits...)
		out.EimSupportedProtocol = &protocols
	}

	if p.EUICCCIPKID != "" {
		if out.EUICCCIPKID, err = hex.DecodeString(p.EUICCCIPKID); err != nil || len(out.EUICCCIPKID) == 0 {
			return nil, errors.New("euicc_ci_pkid must be hex")
		}
	}

	return out, nil
}
