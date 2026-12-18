package rspasn1

import (
	"golang.org/x/crypto/cryptobyte"
)

const (
	tagGetEimConfigurationData Tag = 0xBF55
	tagAddInitialEim           Tag = 0xBF57
)

// SGP.32 v1.3 section 5.9.4
type AddInitialEimRequest struct {
	EimConfigurations []EimConfigurationData
}

// SGP.32 v1.3 section 5.9.4
type AddInitialEimResponse struct {
	Ok    []AddInitialEimOk
	Error *int64
}

// SGP.32 v1.3 section 5.9.4
type AddInitialEimOk struct {
	AssociationToken *int64
}

// SGP.32 v1.3 section 5.9.18
type GetEimConfigurationDataRequest struct {
	SearchEimID *string
}

// SGP.32 v1.3 section 5.9.18
type GetEimConfigurationDataResponse struct {
	EimConfigurations []EimConfigurationData
}

func DecodeAddInitialEimRequest(b []byte) (*AddInitialEimRequest, error) {
	el, err := readSingle(b, tagAddInitialEim, "AddInitialEimRequest")
	if err != nil {
		return nil, err
	}

	v := &AddInitialEimRequest{}

	err = decodeFields("AddInitialEimRequest", el.content, []field{
		{name: "eimConfigurationDataList", tag: ctxCons(0), decode: func(el element) (err error) {
			v.EimConfigurations, err = eimConfigurationDataList(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AddInitialEimRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAddInitialEim, func(b *cryptobyte.Builder) {
			addEimConfigurationDataList(b, v.EimConfigurations)
		})
	})
}

func DecodeAddInitialEimResponse(b []byte) (*AddInitialEimResponse, error) {
	outer, err := readSingle(b, tagAddInitialEim, "AddInitialEimResponse")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "AddInitialEimResponse")
	if err != nil {
		return nil, err
	}

	v := &AddInitialEimResponse{}

	switch el.tag {
	case ctxCons(0):
		v.Ok = []AddInitialEimOk{}
		content := el.content

		for !content.Empty() {
			item, err := readElement(&content)
			if err != nil {
				return nil, err
			}

			switch item.tag {
			case ctx(4):
				var token *int64
				if err := intPtr(&token)(item); err != nil {
					return nil, err
				}

				v.Ok = append(v.Ok, AddInitialEimOk{AssociationToken: token})
			case tagNull:
				if err := null(item); err != nil {
					return nil, err
				}

				v.Ok = append(v.Ok, AddInitialEimOk{})
			default:
				return nil, malformed("addInitialEimOk: unknown alternative %s", item.tag)
			}
		}
	case ctx(1):
		err = intPtr(&v.Error)(el)
	default:
		err = malformed("AddInitialEimResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AddInitialEimResponse) Encode() ([]byte, error) {
	if err := exactlyOne("AddInitialEimResponse", v.Ok != nil, v.Error != nil); err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAddInitialEim, func(b *cryptobyte.Builder) {
			if v.Error != nil {
				addInt(b, ctx(1), *v.Error)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				for _, ok := range v.Ok {
					if ok.AssociationToken != nil {
						addInt(b, ctx(4), *ok.AssociationToken)
						continue
					}

					addNull(b, tagNull)
				}
			})
		})
	})
}

func DecodeGetEimConfigurationDataRequest(b []byte) (*GetEimConfigurationDataRequest, error) {
	el, err := readSingle(b, tagGetEimConfigurationData, "GetEimConfigurationDataRequest")
	if err != nil {
		return nil, err
	}

	v := &GetEimConfigurationDataRequest{}

	err = decodeFields("GetEimConfigurationDataRequest", el.content, []field{
		{name: "searchCriteria", tag: ctxCons(0), optional: true, decode: func(outer element) error {
			el, err := onlyChild(outer, "searchCriteria")
			if err != nil {
				return err
			}

			if el.tag != ctx(0) {
				return malformed("searchCriteria: unknown alternative %s", el.tag)
			}

			id, err := eimID(el)
			v.SearchEimID = &id

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetEimConfigurationDataRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetEimConfigurationData, func(b *cryptobyte.Builder) {
			if v.SearchEimID != nil {
				addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) { addEimID(b, ctx(0), *v.SearchEimID) })
			}
		})
	})
}

func DecodeGetEimConfigurationDataResponse(b []byte) (*GetEimConfigurationDataResponse, error) {
	el, err := readSingle(b, tagGetEimConfigurationData, "GetEimConfigurationDataResponse")
	if err != nil {
		return nil, err
	}

	v := &GetEimConfigurationDataResponse{}

	err = decodeFields("GetEimConfigurationDataResponse", el.content, []field{
		{name: "eimConfigurationDataList", tag: ctxCons(0), decode: func(el element) (err error) {
			v.EimConfigurations, err = eimConfigurationDataList(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetEimConfigurationDataResponse) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetEimConfigurationData, func(b *cryptobyte.Builder) {
			addEimConfigurationDataList(b, v.EimConfigurations)
		})
	})
}

func eimConfigurationDataList(el element) ([]EimConfigurationData, error) {
	out := []EimConfigurationData{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagSequence {
			return nil, malformed("eimConfigurationDataList: item tag %s, want %s", item.tag, tagSequence)
		}

		c, err := decodeEimConfigurationData(item)
		if err != nil {
			return nil, err
		}

		out = append(out, *c)
	}

	return out, nil
}

func addEimConfigurationDataList(b *cryptobyte.Builder, list []EimConfigurationData) {
	addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
		for i := range list {
			list[i].add(b, tagSequence)
		}
	})
}
