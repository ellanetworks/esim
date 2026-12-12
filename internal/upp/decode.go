package upp

import (
	"fmt"
	"math"
)

const (
	maxUInt8  = math.MaxUint8
	maxUInt15 = 32767
	maxUInt16 = math.MaxUint16
)

func Decode(b []byte) (Package, error) {
	r := newReader(b)

	var p Package

	for !r.empty() {
		at := r.pos

		t, body, err := r.next()
		if err != nil {
			return Package{}, err
		}

		if t.class != classContext || !t.constructed {
			return Package{}, &DecodeError{Offset: at, Err: fmt.Errorf("%w %v", errUnexpected, t)}
		}

		e, err := decodeElement(Kind(t.number), body)
		if err != nil {
			return Package{}, err
		}

		p.Elements = append(p.Elements, e)
	}

	return p, nil
}

func decodeElement(k Kind, r *reader) (Element, error) {
	switch {
	case k == KindHeader:
		return decodeHeader(r)
	case k == KindPUKCodes:
		return decodePUKCodes(r)
	case k == KindPINCodes:
		return decodePINCodes(r)
	case k == KindAKAParameter:
		return decodeAKAParameter(r)
	case k == KindSecurityDomain:
		return decodeSecurityDomain(r)
	case k == KindEnd:
		return decodeEnd(r)
	case k.fileSystem():
		return decodeFileSystem(k, r)
	default:
		return &Raw{Type: k, Body: r.bytes()}, nil
	}
}

func decodePEHeader(r *reader) (PEHeader, error) {
	h, err := r.expect(ctxCons(0))
	if err != nil {
		return PEHeader{}, err
	}

	var out PEHeader

	if n, ok, err := h.optional(ctx(0)); err != nil {
		return PEHeader{}, err
	} else if ok {
		if err := n.null(); err != nil {
			return PEHeader{}, err
		}

		out.Mandated = true
	}

	id, err := h.expect(ctx(1))
	if err != nil {
		return PEHeader{}, err
	}

	if out.ID, err = id.uint(maxUInt15); err != nil {
		return PEHeader{}, err
	}

	return out, h.done()
}

func decodeHeader(r *reader) (*Header, error) {
	h := &Header{}

	for i, dst := range []*int{&h.Major, &h.Minor} {
		v, err := r.expect(ctx(i))
		if err != nil {
			return nil, err
		}

		if *dst, err = v.uint(maxUInt8); err != nil {
			return nil, err
		}
	}

	if v, ok, err := r.optional(ctx(2)); err != nil {
		return nil, err
	} else if ok {
		b, err := v.octets(1, 400)
		if err != nil {
			return nil, err
		}

		h.ProfileType = string(b)
	}

	v, err := r.expect(ctx(3))
	if err != nil {
		return nil, err
	}

	if h.ICCID, err = v.octets(10, 10); err != nil {
		return nil, err
	}

	if v, ok, err := r.optional(ctx(4)); err != nil {
		return nil, err
	} else if ok {
		h.POL = v.bytes()
	}

	services, err := r.expect(ctxCons(5))
	if err != nil {
		return nil, err
	}

	last := -1

	for !services.empty() {
		at := services.pos

		t, n, err := services.next()
		if err != nil {
			return nil, err
		}

		if t.class != classContext || t.constructed || t.number <= last {
			return nil, &DecodeError{Offset: services.base + at, Err: fmt.Errorf("%w %v in the services list", errUnexpected, t)}
		}

		if err := n.null(); err != nil {
			return nil, err
		}

		last = t.number
		h.Services = append(h.Services, Service(t.number))
	}

	list, err := r.expect(ctxCons(6))
	if err != nil {
		return nil, err
	}

	h.GFSTE = []OID{}

	for !list.empty() {
		v, err := list.expect(tagOID)
		if err != nil {
			return nil, err
		}

		oid, err := v.oid()
		if err != nil {
			return nil, err
		}

		h.GFSTE = append(h.GFSTE, oid)
	}

	h.Extensions = r.bytes()

	return h, nil
}

func decodeFileSystem(k Kind, r *reader) (*FileSystem, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	v, err := r.expect(ctx(1))
	if err != nil {
		return nil, err
	}

	oid, err := v.oid()
	if err != nil {
		return nil, err
	}

	fs := &FileSystem{Type: k, Header: h, TemplateID: oid}
	last := 1

	for !r.empty() {
		at := r.pos

		t, body, err := r.next()
		if err != nil {
			return nil, err
		}

		if t.class != classContext || !t.constructed || t.number <= last {
			return nil, &DecodeError{Offset: r.base + at, Err: fmt.Errorf("%w %v in %v", errUnexpected, t, k)}
		}

		last = t.number

		f, err := decodeFile(body)
		if err != nil {
			return nil, err
		}

		fs.Files = append(fs.Files, NamedFile{Field: t.number, File: f})
	}

	return fs, nil
}

func decodeFile(r *reader) (File, error) {
	f := File{}

	for !r.empty() {
		at := r.pos

		t, v, err := r.next()
		if err != nil {
			return nil, err
		}

		switch t {
		case ctx(0):
			if err := v.null(); err != nil {
				return nil, err
			}

			f = append(f, DoNotCreate())
		case ctxCons(1):
			fcp, err := decodeFCP(v)
			if err != nil {
				return nil, err
			}

			f = append(f, Descriptor(fcp))
		case ctx(2):
			n, err := v.uint(maxUInt16)
			if err != nil {
				return nil, err
			}

			f = append(f, Offset(n))
		case ctx(3):
			f = append(f, Content(v.bytes()))
		default:
			return nil, &DecodeError{Offset: r.base + at, Err: fmt.Errorf("%w %v in a file", errUnexpected, t)}
		}
	}

	return f, nil
}

type octetField struct {
	t        tag
	dst      *[]byte
	min, max int
}

func decodeOctetFields(r *reader, fields []octetField) error {
	for _, f := range fields {
		v, ok, err := r.optional(f.t)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		if *f.dst, err = v.octets(f.min, f.max); err != nil {
			return err
		}
	}

	return nil
}

func decodeFCP(r *reader) (FCP, error) {
	var f FCP

	if err := decodeOctetFields(r, []octetField{
		{ctx(2), &f.FileDescriptor, 2, 4},
		{ctx(3), &f.FileID, 2, 2},
		{ctx(4), &f.DFName, 5, 16},
		{ctx(10), &f.LCSI, 1, 1},
		{ctx(11), &f.SecurityAttributes, 1, 3},
		{ctx(0), &f.EFFileSize, 1, 4},
		{private(6), &f.PINStatusTemplate, 0, 64},
		{ctx(8), &f.ShortEFID, 0, 1},
	}); err != nil {
		return FCP{}, err
	}

	if v, ok, err := r.optional(ctxCons(5)); err != nil {
		return FCP{}, err
	} else if ok {
		var p ProprietaryInfo

		if err := decodeOctetFields(v, []octetField{
			{private(0), &p.SpecialFileInformation, 1, 1},
			{private(1), &p.FillPattern, 1, 200},
			{private(2), &p.RepeatPattern, 1, 200},
			{ctx(6), &p.MaximumFileSize, 1, 4},
			{ctx(4), &p.FileDetails, 1, 1},
		}); err != nil {
			return FCP{}, err
		}

		if err := v.done(); err != nil {
			return FCP{}, err
		}

		p.SpecialFileInformation = unlessDefaultByte(p.SpecialFileInformation, defaultSpecialFileInformation)
		p.FileDetails = unlessDefaultByte(p.FileDetails, defaultFileDetails)
		f.Proprietary = &p
	}

	if err := decodeOctetFields(r, []octetField{{private(7), &f.LinkPath, 0, 8}}); err != nil {
		return FCP{}, err
	}

	f.LCSI = unlessDefaultByte(f.LCSI, defaultLCSI)

	return f, r.done()
}

func decodePUKCodes(r *reader) (*PUKCodes, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	list, err := r.expect(ctxCons(1))
	if err != nil {
		return nil, err
	}

	p := &PUKCodes{Header: h}

	for !list.empty() {
		e, err := list.expect(tagSequence)
		if err != nil {
			return nil, err
		}

		var c PUK

		if c.KeyReference, err = expectUint(e, ctx(0), maxUInt8); err != nil {
			return nil, err
		}

		v, err := e.expect(ctx(1))
		if err != nil {
			return nil, err
		}

		if c.Value, err = v.octets(8, 8); err != nil {
			return nil, err
		}

		if c.Attempts, err = optionalUint(e, ctx(2), maxUInt8); err != nil {
			return nil, err
		}

		c.Attempts = unlessDefaultInt(c.Attempts, defaultPUKAttempts)

		if err := e.done(); err != nil {
			return nil, err
		}

		p.Codes = append(p.Codes, c)
	}

	return p, r.done()
}

func decodePINCodes(r *reader) (*PINCodes, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	choice, err := r.expect(ctxCons(1))
	if err != nil {
		return nil, err
	}

	p := &PINCodes{Header: h}

	if v, ok, err := choice.optional(ctx(1)); err != nil {
		return nil, err
	} else if ok {
		if p.FilePath, err = v.octets(0, 8); err != nil {
			return nil, err
		}

		return p, errorsJoin(choice.done(), r.done())
	}

	list, err := choice.expect(ctxCons(0))
	if err != nil {
		return nil, err
	}

	for !list.empty() {
		e, err := list.expect(tagSequence)
		if err != nil {
			return nil, err
		}

		var c PIN

		if c.KeyReference, err = expectUint(e, ctx(0), maxUInt8); err != nil {
			return nil, err
		}

		v, err := e.expect(ctx(1))
		if err != nil {
			return nil, err
		}

		if c.Value, err = v.octets(8, 8); err != nil {
			return nil, err
		}

		for i, dst := range []**int{&c.PUKReference, &c.Attributes, &c.Attempts} {
			if *dst, err = optionalUint(e, ctx(2+i), maxUInt8); err != nil {
				return nil, err
			}
		}

		if err := e.done(); err != nil {
			return nil, err
		}

		c.Attributes = unlessDefaultInt(c.Attributes, defaultPINAttributes)
		c.Attempts = unlessDefaultInt(c.Attempts, defaultPINAttempts)
		p.Configs = append(p.Configs, c)
	}

	return p, errorsJoin(choice.done(), r.done())
}

func errorsJoin(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	return nil
}

func expectUint(r *reader, t tag, limit int) (int, error) {
	v, err := r.expect(t)
	if err != nil {
		return 0, err
	}

	return v.uint(limit)
}

func optionalUint(r *reader, t tag, limit int) (*int, error) {
	v, ok, err := r.optional(t)
	if err != nil || !ok {
		return nil, err
	}

	n, err := v.uint(limit)
	if err != nil {
		return nil, err
	}

	return &n, nil
}

func decodeAKAParameter(r *reader) (*AKAParameter, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	a := &AKAParameter{Header: h}

	choice, err := r.expect(ctxCons(1))
	if err != nil {
		return nil, err
	}

	if v, ok, err := choice.optional(ctxCons(0)); err != nil {
		return nil, err
	} else if ok {
		m := &MappingParameter{}

		if err := decodeRequiredOctets(v, []octetField{
			{ctx(0), &m.Options, 1, 1}, {ctx(1), &m.Source, 5, 16},
		}); err != nil {
			return nil, err
		}

		a.Mapping = m
	} else {
		v, err := choice.expect(ctxCons(1))
		if err != nil {
			return nil, err
		}

		p := &AlgoParameter{}

		if p.AlgorithmID, err = expectUint(v, ctx(0), maxUInt8); err != nil {
			return nil, err
		}

		if err := decodeRequiredOctets(v, []octetField{
			{ctx(1), &p.Options, 1, 1}, {ctx(2), &p.Key, 1, 64}, {ctx(3), &p.OPc, 1, 64},
		}); err != nil {
			return nil, err
		}

		if err := decodeOctetFields(v, []octetField{
			{ctx(4), &p.RotationConstants, 5, 5},
			{ctx(5), &p.XoringConstants, 80, 80},
			{ctx(6), &p.AuthCounterMax, 3, 3},
		}); err != nil {
			return nil, err
		}

		if p.NumberOfKeccak, err = optionalUint(v, ctx(7), maxUInt8); err != nil {
			return nil, err
		}

		if err := v.done(); err != nil {
			return nil, err
		}

		p.RotationConstants = unlessDefault(p.RotationConstants, defaultRotationConstants)
		p.XoringConstants = unlessDefault(p.XoringConstants, defaultXoringConstants)
		p.NumberOfKeccak = unlessDefaultInt(p.NumberOfKeccak, defaultNumberOfKeccak)
		a.Algorithm = p
	}

	if err := choice.done(); err != nil {
		return nil, err
	}

	if err := decodeOctetFields(r, []octetField{
		{ctx(2), &a.SQNOptions, 1, 1}, {ctx(3), &a.SQNDelta, 6, 6}, {ctx(4), &a.SQNAgeLimit, 6, 6},
	}); err != nil {
		return nil, err
	}

	if v, ok, err := r.optional(ctxCons(5)); err != nil {
		return nil, err
	} else if ok {
		a.SQNInit = [][]byte{}

		for !v.empty() {
			s, err := v.expect(tagOctetString)
			if err != nil {
				return nil, err
			}

			b, err := s.octets(6, 6)
			if err != nil {
				return nil, err
			}

			a.SQNInit = append(a.SQNInit, b)
		}

		if len(a.SQNInit) != 32 {
			return nil, v.fail(fmt.Errorf("%w: %d sequence numbers, want 32", errOutOfRange, len(a.SQNInit)))
		}

		if allZero(a.SQNInit) {
			a.SQNInit = nil
		}
	}

	a.SQNOptions = unlessDefault(a.SQNOptions, defaultSQNOptions)
	a.SQNDelta = unlessDefault(a.SQNDelta, defaultSQNDelta)
	a.SQNAgeLimit = unlessDefault(a.SQNAgeLimit, defaultSQNAgeLimit)

	a.Extensions = r.bytes()

	return a, nil
}

func decodeRequiredOctets(r *reader, fields []octetField) error {
	for _, f := range fields {
		v, err := r.expect(f.t)
		if err != nil {
			return err
		}

		if *f.dst, err = v.octets(f.min, f.max); err != nil {
			return err
		}
	}

	return nil
}

func decodeSecurityDomain(r *reader) (*SecurityDomain, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	v, err := r.expect(ctxCons(1))
	if err != nil {
		return nil, err
	}

	inst, err := decodeApplicationInstance(v)
	if err != nil {
		return nil, err
	}

	return &SecurityDomain{Header: h, Instance: inst, Extensions: r.bytes()}, nil
}

func decodeApplicationInstance(r *reader) (ApplicationInstance, error) {
	var a ApplicationInstance

	if err := decodeRequiredOctets(r, []octetField{
		{application(15), &a.LoadPackageAID, 5, 16},
		{application(15), &a.ClassAID, 5, 16},
		{application(15), &a.InstanceAID, 5, 16},
	}); err != nil {
		return a, err
	}

	if err := decodeOctetFields(r, []octetField{{application(15), &a.ExtraditeSDAID, 5, 16}}); err != nil {
		return a, err
	}

	if err := decodeRequiredOctets(r, []octetField{{ctx(2), &a.Privileges, 1, 3}}); err != nil {
		return a, err
	}

	if err := decodeOctetFields(r, []octetField{{ctx(3), &a.LifeCycleState, 1, 1}}); err != nil {
		return a, err
	}

	a.LifeCycleState = unlessDefaultByte(a.LifeCycleState, defaultLifeCycleState)

	if err := decodeRequiredOctets(r, []octetField{{private(9), &a.SpecificParametersC9, 0, 255}}); err != nil {
		return a, err
	}

	if v, ok, err := r.optional(tag{class: classPrivate, constructed: true, number: 15}); err != nil {
		return a, err
	} else if ok {
		a.SystemParameters = v.bytes()
	}

	if v, ok, err := r.optional(tag{class: classPrivate, constructed: true, number: 10}); err != nil {
		return a, err
	} else if ok {
		p := &UICCApplicationParameters{}

		if err := decodeOctetFields(v, []octetField{
			{ctx(0), &p.Toolkit, 0, 255}, {ctx(1), &p.Access, 0, 255}, {ctx(2), &p.AdminAccess, 0, 255},
		}); err != nil {
			return a, err
		}

		if err := v.done(); err != nil {
			return a, err
		}

		a.ApplicationParameters = p
	}

	a.Extensions = r.bytes()

	return a, nil
}

func decodeEnd(r *reader) (*End, error) {
	h, err := decodePEHeader(r)
	if err != nil {
		return nil, err
	}

	return &End{Header: h}, r.done()
}
