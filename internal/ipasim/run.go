package ipasim

import (
	"slices"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

type mark int

const (
	markNone mark = iota
	markToBeEnabled
	markToBeDisabled
	markToBeDeleted
	markToBeDisabledAndDeleted
)

var defaultProfileInfoTags = []uint32{0x5A, 0x4F, 0x9F70, 0x91, 0x92, 0x95, 0x9F7B, 0x9F26, 0x9F67}

type run struct {
	u                 *EUICC
	requester         string
	marks             map[rspasn1.ICCID]mark
	enableDone        bool
	disableDone       bool
	stateChanging     bool
	deleteRequester   bool
	ownCounterUpdated bool
	results           []rspasn1.EuiccResultData
}

func code(v int64) *int64 { return &v }

func (r *run) terminate(reason int64) bool {
	r.results = append(r.results, rspasn1.EuiccResultData{ProcessingTerminated: code(reason)})
	return false
}

// SGP.32 v1.3 section 5.9.1
func (r *run) exec(c command) bool {
	if c.damaged {
		return r.terminate(rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
	}

	if c.eco != nil {
		return r.execEco(c.eco)
	}

	p := c.psmo

	switch {
	case p.Enable != nil:
		return r.add(rspasn1.EuiccResultData{Enable: code(r.enable(p.Enable))})
	case p.Disable != nil:
		return r.add(rspasn1.EuiccResultData{Disable: code(r.disable(*p.Disable))})
	case p.Delete != nil:
		return r.add(rspasn1.EuiccResultData{Delete: code(r.delete(*p.Delete))})
	case p.ListProfileInfo != nil:
		return r.listProfileInfo(p.ListProfileInfo)
	case p.GetRAT:
		rat := r.u.RAT
		if rat == nil {
			rat = [][]byte{}
		}

		return r.add(rspasn1.EuiccResultData{GetRAT: rat})
	case p.ConfigureImmediateEnable != nil:
		return r.add(rspasn1.EuiccResultData{ConfigureImmediateEnable: code(r.configureImmediateEnable(p.ConfigureImmediateEnable))})
	case p.SetFallbackAttribute != nil:
		if r.u.FallbackUnsupported {
			return r.terminate(rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
		}

		return r.add(rspasn1.EuiccResultData{SetFallbackAttribute: code(r.setFallback(*p.SetFallbackAttribute))})
	case p.UnsetFallbackAttribute:
		if r.u.FallbackUnsupported {
			return r.terminate(rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
		}

		return r.add(rspasn1.EuiccResultData{UnsetFallbackAttribute: code(r.unsetFallback())})
	case p.SetDefaultDpAddress != nil:
		return r.add(rspasn1.EuiccResultData{SetDefaultDpAddress: code(r.setDefaultDpAddress(*p.SetDefaultDpAddress))})
	default:
		return r.terminate(rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
	}
}

func (r *run) add(res rspasn1.EuiccResultData) bool {
	r.results = append(r.results, res)

	return resultOK(res)
}

func resultOK(res rspasn1.EuiccResultData) bool {
	for _, v := range []*int64{
		res.Enable, res.Disable, res.Delete, res.ConfigureImmediateEnable, res.UpdateEim,
		res.SetFallbackAttribute, res.UnsetFallbackAttribute, res.SetDefaultDpAddress,
	} {
		if v != nil {
			return *v == rspasn1.ResultOK
		}
	}

	switch {
	case res.DeleteEim != nil:
		return *res.DeleteEim == rspasn1.ResultOK || *res.DeleteEim == rspasn1.ResultLastEimDeleted
	case res.AddEim != nil:
		return res.AddEim.AssociationToken != nil || res.AddEim.ResultCode == rspasn1.ResultOK
	case res.ListProfileInfo != nil:
		return res.ListProfileInfo.Ok != nil
	case res.ListEim != nil:
		return res.ListEim.EimIDs != nil
	}

	return true
}

func (r *run) mark(iccid rspasn1.ICCID) mark { return r.marks[iccid] }

// SGP.32 v1.3 section 3.4.1
func (r *run) enable(req *rspasn1.PsmoEnable) int64 {
	if r.enableDone {
		return rspasn1.ResultUndefinedError
	}

	r.enableDone, r.stateChanging = true, true

	p := r.u.profile(req.ICCID)

	switch {
	case p == nil:
		return rspasn1.ResultICCIDOrAIDNotFound
	case p.EcallIndication:
		return rspasn1.ResultUndefinedError
	case p.Enabled || r.mark(p.ICCID) != markNone:
		return rspasn1.ResultProfileNotInDisabledState
	}

	current := r.u.enabledProfile()
	if req.RollbackFlag && current == nil {
		return rspasn1.ResultRollbackNotAvailable
	}

	r.marks[p.ICCID] = markToBeEnabled

	var previous *rspasn1.ICCID

	if current != nil {
		if r.mark(current.ICCID) == markNone {
			r.marks[current.ICCID] = markToBeDisabled
		}

		iccid := current.ICCID
		previous = &iccid
	}

	if req.RollbackFlag {
		r.u.st.rollback = &rollbackGrant{previous: previous}
	}

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 3.4.2
func (r *run) disable(iccid rspasn1.ICCID) int64 {
	if r.disableDone || r.enableDone {
		return rspasn1.ResultUndefinedError
	}

	r.disableDone, r.stateChanging = true, true

	p := r.u.profile(iccid)

	switch {
	case p == nil:
		return rspasn1.ResultICCIDOrAIDNotFound
	case !p.Enabled || r.mark(iccid) != markNone:
		return rspasn1.ResultProfileNotInEnabledState
	}

	r.marks[iccid] = markToBeDisabled

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 3.4.3
func (r *run) delete(iccid rspasn1.ICCID) int64 {
	r.stateChanging = true

	p := r.u.profile(iccid)
	if p == nil {
		return rspasn1.ResultICCIDOrAIDNotFound
	}

	m := r.mark(iccid)
	g := r.u.st.rollback
	rollbackTarget := g != nil && g.previous != nil && *g.previous == iccid

	switch {
	case (p.Enabled && m != markToBeDisabled) || (!p.Enabled && m == markToBeEnabled):
		return rspasn1.ResultProfileNotInDisabledState
	case rollbackTarget:
		return rspasn1.ResultRollbackNotAvailable
	case !p.Enabled:
		r.marks[iccid] = markToBeDeleted
	default:
		r.marks[iccid] = markToBeDisabledAndDeleted
	}

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 2.11.1.1.3
// SGP.22 v3.1 section 5.7.15
func (r *run) listProfileInfo(req *rspasn1.ProfileInfoListRequest) bool {
	fail := func(code int64) bool {
		return r.add(rspasn1.EuiccResultData{ListProfileInfo: &rspasn1.ProfileInfoListResponse{Error: code}})
	}

	if r.stateChanging {
		return fail(rspasn1.ProfileInfoListErrorProfileChangeOngoing)
	}

	tags := defaultProfileInfoTags

	if req.TagList != nil {
		var err error
		if tags, err = tagList(req.TagList); err != nil {
			return fail(rspasn1.ProfileInfoListErrorIncorrectInputValues)
		}
	}

	out := []rspasn1.ProfileInfo{}

	for i := range r.u.st.profiles {
		p := &r.u.st.profiles[i]

		switch {
		case req.SearchICCID != nil && *req.SearchICCID != p.ICCID:
			continue
		case req.SearchISDPAID != nil && !slices.Equal(req.SearchISDPAID, p.ISDPAID):
			continue
		case req.SearchProfileClass != nil && *req.SearchProfileClass != p.Class:
			continue
		}

		out = append(out, profileInfo(p, tags))
	}

	res := &rspasn1.ProfileInfoListResponse{Ok: out}

	if r.u.MaxResultSize > 0 {
		der, err := res.Encode()
		if err != nil || len(der) > r.u.MaxResultSize {
			return r.terminate(rspasn1.ProcessingTerminatedResultSizeOverflow)
		}
	}

	return r.add(rspasn1.EuiccResultData{ListProfileInfo: res})
}

func profileInfo(p *Profile, tags []uint32) rspasn1.ProfileInfo {
	var info rspasn1.ProfileInfo

	for _, tag := range tags {
		switch tag {
		case 0x5A:
			iccid := p.ICCID
			info.ICCID = &iccid
		case 0x4F:
			info.ISDPAID = slices.Clone(p.ISDPAID)
		case 0x9F70:
			state := profileStateDisabled
			if p.Enabled {
				state = profileStateEnabled
			}

			info.ProfileState = &state
		case 0x90:
			info.ProfileNickname = optString(p.Nickname)
		case 0x91:
			name := p.ServiceProviderName
			info.ServiceProviderName = &name
		case 0x92:
			name := p.Name
			info.ProfileName = &name
		case 0x95:
			class := p.Class
			info.ProfileClass = &class
		case 0x99:
			info.ProfilePolicyRules = p.PolicyRules
		case 0x9F7B:
			ecall := p.EcallIndication
			info.EcallIndication = &ecall
		case 0x9F26:
			info.FallbackAttribute = p.FallbackAttribute
		case 0x9F67:
			allowed := p.FallbackAllowed
			info.FallbackAllowed = &allowed
		}
	}

	return info
}

func optString(s string) *string {
	if s == "" {
		return nil
	}

	return &s
}

// SGP.32 v1.3 section 3.4.4
func (r *run) configureImmediateEnable(c *rspasn1.ConfigureImmediateEnable) int64 {
	st := &r.u.st
	st.immediateEnable = c.ImmediateEnableFlag

	if c.DefaultSmdpOID != nil {
		st.defaultSmdpOID = slices.Clone(c.DefaultSmdpOID)
	}

	if c.DefaultSmdpAddress != nil {
		st.defaultSmdpAddress = *c.DefaultSmdpAddress
	}

	return rspasn1.ResultOK
}

func (r *run) fallbackProfile() *Profile {
	for i := range r.u.st.profiles {
		if r.u.st.profiles[i].FallbackAttribute {
			return &r.u.st.profiles[i]
		}
	}

	return nil
}

// SGP.32 v1.3 section 3.4.6
func (r *run) setFallback(iccid rspasn1.ICCID) int64 {
	p := r.u.profile(iccid)

	switch {
	case p == nil:
		return rspasn1.ResultICCIDOrAIDNotFound
	case p.FallbackAttribute:
		return rspasn1.ResultOK
	case !p.FallbackAllowed:
		return rspasn1.ResultFallbackNotAllowed
	case p.EcallIndication:
		return rspasn1.ResultUndefinedError
	}

	if current := r.fallbackProfile(); current != nil {
		if current.Enabled {
			return rspasn1.ResultFallbackProfileEnabled
		}

		current.FallbackAttribute = false
	}

	p.FallbackAttribute = true

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 3.4.7
func (r *run) unsetFallback() int64 {
	current := r.fallbackProfile()

	switch {
	case current == nil:
		return rspasn1.ResultNoFallbackAttribute
	case current.Enabled:
		return rspasn1.ResultFallbackProfileEnabled
	}

	current.FallbackAttribute = false

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 5.9.25
func (r *run) setDefaultDpAddress(address string) int64 {
	if r.u.st.immediateEnable {
		return rspasn1.ResultUndefinedError
	}

	r.u.st.defaultSmdpAddress = address

	return rspasn1.ResultOK
}

func (r *run) execEco(e *rspasn1.Eco) bool {
	switch {
	case e.AddEim != nil:
		return r.add(rspasn1.EuiccResultData{AddEim: r.addEim(*e.AddEim)})
	case e.DeleteEim != nil:
		return r.add(rspasn1.EuiccResultData{DeleteEim: code(r.deleteEim(*e.DeleteEim))})
	case e.UpdateEim != nil:
		return r.add(rspasn1.EuiccResultData{UpdateEim: code(r.updateEim(e.UpdateEim))})
	case e.ListEim:
		return r.add(rspasn1.EuiccResultData{ListEim: r.listEim()})
	default:
		return r.terminate(rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
	}
}

// SGP.32 v1.3 section 3.5.1.1
func (r *run) addEim(cfg rspasn1.EimConfigurationData) *rspasn1.AddEimResult {
	key, result := r.u.checkNewEim(&cfg, len(r.u.st.eims))
	if result != rspasn1.ResultOK {
		return &rspasn1.AddEimResult{ResultCode: result}
	}

	ok := r.u.storeEim(cfg, key)

	return &rspasn1.AddEimResult{AssociationToken: ok.AssociationToken}
}

// SGP.32 v1.3 section 3.5.1.2
func (r *run) deleteEim(id string) int64 {
	switch {
	case id == "":
		return rspasn1.ResultCommandError
	case r.u.eim(id) == nil || (r.deleteRequester && id == r.requester):
		return rspasn1.ResultEimNotFound
	}

	remaining := len(r.u.st.eims) - 1
	if r.deleteRequester {
		remaining--
	}

	if id == r.requester {
		r.deleteRequester = true
	} else {
		r.u.st.eims = slices.Clone(r.u.st.eims)
		r.u.removeEim(id)
	}

	if remaining == 0 {
		return rspasn1.ResultLastEimDeleted
	}

	return rspasn1.ResultOK
}

// SGP.32 v1.3 section 3.5.1.3
func (r *run) updateEim(cfg *rspasn1.EimConfigurationData) int64 {
	e := r.u.eim(cfg.EimID)
	keyData := cfg.EimPublicKey != nil || cfg.EimCertificate != nil

	switch {
	case e == nil:
		return rspasn1.ResultEimNotFound
	case cfg.AssociationToken != nil:
		return rspasn1.ResultCommandError
	case cfg.CounterValue == nil && !keyData && cfg.EimIDType == nil && cfg.EimFQDN == nil && cfg.EimSupportedProtocol == nil &&
		cfg.TrustedEimPublicKeyTLS == nil && cfg.TrustedCertificateTLS == nil && cfg.EUICCCIPKID == nil && !cfg.IndirectProfileDownload:
		return rspasn1.ResultCommandError
	case cfg.CounterValue != nil && (*cfg.CounterValue < e.counter() && !keyData || *cfg.CounterValue < 0):
		return rspasn1.ResultCommandError
	case cfg.CounterValue != nil && *cfg.CounterValue > r.u.maxCounterValue():
		return rspasn1.ResultCounterValueOutOfRange
	case cfg.EUICCCIPKID != nil && !r.u.knownSigningCI(cfg.EUICCCIPKID):
		return rspasn1.ResultCIPKUnknown
	}

	updated := e.config

	if keyData {
		key, err := parseEimKey(cfg)
		if err != nil {
			return rspasn1.ResultUndefinedError
		}

		e.key, updated.EimPublicKey, updated.EimCertificate = key, cfg.EimPublicKey, cfg.EimCertificate
	}

	if cfg.CounterValue != nil {
		updated.CounterValue = cfg.CounterValue
		r.ownCounterUpdated = r.ownCounterUpdated || cfg.EimID == r.requester
	}

	updated.EimFQDN = firstNonNil(cfg.EimFQDN, updated.EimFQDN)
	updated.EimIDType = firstNonNil(cfg.EimIDType, updated.EimIDType)
	updated.EimSupportedProtocol = firstNonNil(cfg.EimSupportedProtocol, updated.EimSupportedProtocol)

	if cfg.TrustedEimPublicKeyTLS != nil || cfg.TrustedCertificateTLS != nil {
		updated.TrustedEimPublicKeyTLS, updated.TrustedCertificateTLS = cfg.TrustedEimPublicKeyTLS, cfg.TrustedCertificateTLS
	}

	if cfg.EUICCCIPKID != nil {
		updated.EUICCCIPKID = cfg.EUICCCIPKID
	}

	updated.IndirectProfileDownload = updated.IndirectProfileDownload || cfg.IndirectProfileDownload
	e.config = updated

	return rspasn1.ResultOK
}

func firstNonNil[T any](a, b *T) *T {
	if a != nil {
		return a
	}

	return b
}

// SGP.32 v1.3 section 3.5.1.4
func (r *run) listEim() *rspasn1.ListEimResult {
	out := []rspasn1.EimIDInfo{}

	for _, e := range r.u.st.eims {
		info := rspasn1.EimIDInfo{EimID: e.config.EimID}
		if t := e.config.EimIDType; t != nil && (*t == rspasn1.EimIDTypeOID || *t == rspasn1.EimIDTypeFQDN) {
			info.EimIDType = t
		}

		out = append(out, info)
	}

	return &rspasn1.ListEimResult{EimIDs: out}
}

// SGP.32 v1.3 section 3.3.1
func (r *run) applyMarks() error {
	u := r.u

	for _, step := range []struct {
		mark mark
		ops  []int
	}{
		{markToBeDisabled, []int{rspasn1.NotificationDisable}},
		{markToBeDisabledAndDeleted, []int{rspasn1.NotificationDisable, rspasn1.NotificationDelete}},
		{markToBeEnabled, []int{rspasn1.NotificationEnable}},
		{markToBeDeleted, []int{rspasn1.NotificationDelete}},
	} {
		for iccid, m := range r.marks {
			if m != step.mark {
				continue
			}

			p := u.profile(iccid)
			if p == nil {
				continue
			}

			for _, op := range step.ops {
				p.Enabled = op == rspasn1.NotificationEnable

				if err := u.notify(p, op); err != nil {
					return err
				}
			}

			if m == markToBeDisabledAndDeleted || m == markToBeDeleted {
				u.st.profiles = slices.DeleteFunc(u.st.profiles, func(q Profile) bool { return q.ICCID == iccid })
			}
		}
	}

	return nil
}
