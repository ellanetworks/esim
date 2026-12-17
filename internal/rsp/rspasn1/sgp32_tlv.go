package rspasn1

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

const (
	tagEuiccPackage              Tag = 0xBF51
	tagIpaEuiccData              Tag = 0xBF52
	tagEimAcknowledgements       Tag = 0xBF53
	tagProfileDownloadTrigger    Tag = 0xBF54
	tagTransferEimPackage        Tag = 0xBF4E
	tagGetEimPackage             Tag = 0xBF4F
	tagProvideEimPackageResult   Tag = 0xBF50
	tagEimPackageReceivedWithCID Tag = 0xBF60
	tagEimPackageErrorWithCID    Tag = 0xBF61
	tagProfileInfoList           Tag = 0xBF2D
	tagSetDefaultDpAddress       Tag = 0xBF65
	tagProfileInfo               Tag = 0xE3
	tagTagList                   Tag = 0x5C
	tagEIDValue                  Tag = 0x5A
	tagProfileState              Tag = 0x9F70
	tagProfileNickname           Tag = 0x90
	tagEcallIndication           Tag = 0x9F7B
	tagFallbackAttribute         Tag = 0x9F26
	tagFallbackAllowed           Tag = 0x9F67
	tagServiceSpecificData       Tag = 0xBF22
	tagIoTSpecificProfileInfo    Tag = 0xBF64
)

const (
	maxEimIDLen  = 128
	minOctetTo16 = 5
)

var pendingNotificationTags = []Tag{tagProfileInstallResult, tagSequence, ctxCons(0), ctxCons(1)}

func exactlyOne(name string, set ...bool) error {
	n := 0

	for _, s := range set {
		if s {
			n++
		}
	}

	if n != 1 {
		return fmt.Errorf("rspasn1: %s needs exactly one alternative, has %d", name, n)
	}

	return nil
}

func addEimID(b *cryptobyte.Builder, tag Tag, v string) {
	if v == "" {
		b.SetError(errors.New("rspasn1: eimId is empty"))
		return
	}

	if len(v) > maxEimIDLen {
		b.SetError(fmt.Errorf("rspasn1: eimId is %d bytes, more than %d", len(v), maxEimIDLen))
		return
	}

	addSizedUTF8(b, tag, "eimId", v, maxEimIDLen)
}

func eimID(el element) (string, error) {
	s, err := sizedUTF8String(el, maxEimIDLen)
	if err != nil {
		return "", err
	}

	if s == "" {
		return "", malformed("empty eimId")
	}

	if len(s) > maxEimIDLen {
		return "", malformed("eimId longer than 128 bytes")
	}

	return s, nil
}

func eimIDInto(dst *string) func(element) error {
	return func(el element) (err error) { *dst, err = eimID(el); return }
}

func intInto(dst *int64) func(element) error {
	return func(el element) (err error) { *dst, err = integer(el); return }
}

func intPtr(dst **int64) func(element) error {
	return func(el element) error {
		v, err := integer(el)
		*dst = &v

		return err
	}
}

func utf8Ptr(dst **string) func(element) error {
	return func(el element) error {
		v, err := utf8String(el)
		*dst = &v

		return err
	}
}

func transactionIDInto(dst *TransactionID) func(element) error {
	return func(el element) (err error) { *dst, err = transactionID(el); return }
}

func octet16Ptr(dst **Octet16) func(element) error {
	return func(el element) error {
		v, err := octet16(el)
		*dst = &v

		return err
	}
}

func addOptInt(b *cryptobyte.Builder, tag Tag, v *int64) {
	if v != nil {
		addInt(b, tag, *v)
	}
}

func addOptUTF8(b *cryptobyte.Builder, tag Tag, name string, v *string) {
	if v != nil {
		addUTF8(b, tag, name, *v)
	}
}

func addOptTransactionID(b *cryptobyte.Builder, tag Tag, v TransactionID) {
	if v != nil {
		addTransactionID(b, tag, v)
	}
}

func decodeICCIDValue(el element) (ICCID, error) {
	b, err := octets(el, iccidLen, iccidLen)
	if err != nil {
		return ICCID{}, err
	}

	return ICCID(b), nil
}

func iccidSequence(el element, name string) (*ICCID, error) {
	v := &ICCID{}

	err := decodeFields(name, el.content, []field{
		{name: "iccid", tag: tagICCID, decode: func(el element) (err error) { *v, err = decodeICCIDValue(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func addICCIDSequence(b *cryptobyte.Builder, tag Tag, v ICCID) {
	addTLV(b, tag, func(b *cryptobyte.Builder) { addOctets(b, tagICCID, v[:]) })
}

func addRetagged(b *cryptobyte.Builder, from, to Tag, name string, raw []byte) {
	el, err := readSingle(raw, from, name)
	if err != nil {
		b.SetError(err)
		return
	}

	addOctets(b, to, el.content)
}

func retagged(el element, tag Tag) []byte {
	out, err := encode(func(b *cryptobyte.Builder) { addOctets(b, tag, el.content) })
	if err != nil {
		return nil
	}

	return out
}

func anyInteger(el element) (int64, error) {
	if el.tag.lowForm() {
		return integer(el)
	}

	if err := primitive(el); err != nil {
		return 0, err
	}

	der, err := encode(func(b *cryptobyte.Builder) { addOctets(b, tagInteger, el.content) })
	if err != nil {
		return 0, malformed("INTEGER: %v", err)
	}

	inner, err := readSingle(der, tagInteger, "INTEGER")
	if err != nil {
		return 0, err
	}

	return integer(inner)
}

func addAnyInt(b *cryptobyte.Builder, tag Tag, v int64) {
	if tag.lowForm() {
		addInt(b, tag, v)
		return
	}

	der, err := encode(func(b *cryptobyte.Builder) { addInt(b, tagInteger, v) })
	if err != nil {
		b.SetError(err)
		return
	}

	addRetagged(b, tagInteger, tag, "INTEGER", der)
}

func sequenceOfTLVs(el element, allowed []Tag) ([][]byte, error) {
	out := [][]byte{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if !tagIn(item.tag, allowed) {
			continue
		}

		out = append(out, append([]byte{}, item.raw...))
	}

	return out, nil
}

func addTLVs(b *cryptobyte.Builder, tag Tag, name string, items [][]byte, allowed []Tag) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		for _, raw := range items {
			s := cryptobyte.String(raw)

			el, err := readElement(&s)
			if err != nil || !s.Empty() || !tagIn(el.tag, allowed) {
				b.SetError(fmt.Errorf("rspasn1: %s has an invalid item", name))
				return
			}

			b.AddBytes(raw)
		}
	})
}

func tagIn(tag Tag, allowed []Tag) bool {
	for _, t := range allowed {
		if t == tag {
			return true
		}
	}

	return false
}

func decodeOne(b []byte, name string) (element, error) {
	s := cryptobyte.String(b)

	el, err := readElement(&s)
	if err != nil {
		return element{}, err
	}

	if !s.Empty() {
		return element{}, malformed("%s: trailing data", name)
	}

	return el, nil
}

// SGP.32 v1.3 section 2.11.1.1
// SGP.32 v1.3 section 2.11.2.1
func withAssociationToken(signed []byte, associationToken *int64) ([]byte, error) {
	token := int64(0)
	if associationToken != nil {
		token = *associationToken
	}

	return encode(func(b *cryptobyte.Builder) {
		b.AddBytes(signed)
		addInt(b, ctx(4), token)
	})
}

var (
	authenticateServerResponseAlternatives = []Tag{ctxCons(0), ctxCons(1), ctxCons(2)}
	prepareDownloadResponseAlternatives    = []Tag{ctxCons(0), ctxCons(1), ctxCons(2)}
	cancelSessionResponseAlternatives      = []Tag{ctxCons(0), ctx(1), ctxCons(2)}
)

func unwrapChoice(outer element, name string) (element, error) {
	el, err := onlyChild(outer, name)
	if err != nil {
		return element{}, err
	}

	if el.tag == outer.tag {
		return onlyChild(el, name)
	}

	return el, nil
}

func taggedChoice(el element, name string, alternatives []Tag) ([]byte, error) {
	inner, err := onlyChild(el, name)
	if err != nil {
		return nil, err
	}

	if inner.tag == el.tag {
		el = inner

		if inner, err = onlyChild(el, name); err != nil {
			return nil, err
		}
	}

	if !tagIn(inner.tag, alternatives) {
		return nil, malformed("%s: unknown alternative %s", name, inner.tag)
	}

	return append([]byte{}, el.raw...), nil
}

func rawTLVInto(dst *[]byte) func(element) error {
	return func(el element) error {
		*dst = append([]byte{}, el.raw...)
		return nil
	}
}

func addRawTLV(b *cryptobyte.Builder, tag Tag, name string, raw []byte) {
	if raw == nil {
		return
	}

	el, err := decodeOne(raw, name)
	if err != nil {
		b.SetError(err)
		return
	}

	if el.tag != tag {
		b.SetError(fmt.Errorf("rspasn1: %s has the tag %s, want %s", name, el.tag, tag))
		return
	}

	b.AddBytes(raw)
}

func addUnrecognised(b *cryptobyte.Builder, name string, raw []byte) {
	if _, err := decodeOne(raw, name); err != nil {
		b.SetError(err)
		return
	}

	b.AddBytes(raw)
}
