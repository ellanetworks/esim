package rspasn1

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var ErrMalformed = errors.New("rspasn1: malformed DER")

type Tag uint32

const (
	tagInteger     Tag = 0x02
	tagBitString   Tag = 0x03
	tagOctetString Tag = 0x04
	tagNull        Tag = 0x05
	tagUTF8String  Tag = 0x0C
	tagSequence    Tag = 0x30

	tagICCID     Tag = 0x5A
	tagSignature Tag = 0x5F37

	tagEUICCInfo1                Tag = 0xBF20
	tagEUICCInfo2                Tag = 0xBF22
	tagAuthenticateServer        Tag = 0xBF38
	tagCtxParamsForCommonAuth    Tag = 0xA0
	tagAuthenticateResponseOk    Tag = 0xA0
	tagAuthenticateResponseError Tag = 0xA1
)

const maxTagBytes = 3

func ctx(n uint8) Tag { return Tag(0x80 | uint32(n)) }

func ctxCons(n uint8) Tag { return Tag(0xA0 | uint32(n)) }

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

func (t Tag) bytes() []byte {
	switch {
	case t > 0xFFFF:
		return []byte{byte(t >> 16), byte(t >> 8), byte(t)}
	case t > 0xFF:
		return []byte{byte(t >> 8), byte(t)}
	default:
		return []byte{byte(t)}
	}
}

func (t Tag) lowForm() bool { return t <= 0xFF && t&0x1F != 0x1F }

func (t Tag) String() string { return fmt.Sprintf("%X", t.bytes()) }

type element struct {
	tag     Tag
	content cryptobyte.String
	raw     []byte
}

func readTag(s *cryptobyte.String) (Tag, bool) {
	var first uint8
	if !s.ReadUint8(&first) {
		return 0, false
	}

	if first&0x1F != 0x1F {
		return Tag(first), true
	}

	tag := uint32(first)
	number := uint32(0)

	for i := 1; ; i++ {
		if i >= maxTagBytes {
			return 0, false
		}

		var b uint8
		if !s.ReadUint8(&b) {
			return 0, false
		}

		if i == 1 && b == 0x80 {
			return 0, false
		}

		tag = tag<<8 | uint32(b)
		number = number<<7 | uint32(b&0x7F)

		if b&0x80 == 0 {
			break
		}
	}

	if number < 0x1F {
		return 0, false
	}

	return Tag(tag), true
}

func readLength(s *cryptobyte.String) (int, bool) {
	var first uint8
	if !s.ReadUint8(&first) {
		return 0, false
	}

	if first&0x80 == 0 {
		return int(first), true
	}

	n := int(first & 0x7F)
	if n == 0 || n > 3 {
		return 0, false
	}

	var length int

	for i := range n {
		var b uint8
		if !s.ReadUint8(&b) {
			return 0, false
		}

		if i == 0 && b == 0 {
			return 0, false
		}

		length = length<<8 | int(b)
	}

	if length < 0x80 {
		return 0, false
	}

	return length, true
}

func readElement(s *cryptobyte.String) (element, error) {
	start := *s

	tag, ok := readTag(s)
	if !ok {
		return element{}, malformed("invalid tag")
	}

	length, ok := readLength(s)
	if !ok {
		return element{}, malformed("invalid length for tag %s", tag)
	}

	var content []byte
	if !s.ReadBytes(&content, length) {
		return element{}, malformed("truncated value for tag %s", tag)
	}

	return element{tag: tag, content: content, raw: start[:len(start)-len(*s)]}, nil
}

func readSingle(b []byte, tag Tag, name string) (element, error) {
	s := cryptobyte.String(b)

	el, err := readElement(&s)
	if err != nil {
		return element{}, err
	}

	if el.tag != tag {
		return element{}, malformed("%s: tag %s, want %s", name, el.tag, tag)
	}

	if !s.Empty() {
		return element{}, malformed("%s: trailing data", name)
	}

	return el, nil
}

type field struct {
	name         string
	tag          Tag
	alternatives []Tag
	optional     bool
	decode       func(el element) error
}

func (f field) matches(tag Tag) bool {
	return f.tag == tag || slices.Contains(f.alternatives, tag)
}

// SGP.22 v2.5 section 2.8
func decodeFields(name string, content cryptobyte.String, fields []field) error {
	next := 0

	for !content.Empty() {
		el, err := readElement(&content)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}

		var (
			match   *field
			skipped []field
		)

		for i, f := range fields[next:] {
			if f.matches(el.tag) {
				match, skipped = &fields[next+i], fields[next:next+i]
				break
			}
		}

		if match == nil {
			for _, f := range fields {
				if f.matches(el.tag) {
					return malformed("%s: field %s duplicated or out of order", name, f.name)
				}
			}

			continue
		}

		for _, f := range skipped {
			if !f.optional {
				return malformed("%s: missing field %s", name, f.name)
			}
		}

		next += len(skipped) + 1

		if err := match.decode(el); err != nil {
			return fmt.Errorf("%s.%s: %w", name, match.name, err)
		}
	}

	for i := next; i < len(fields); i++ {
		if !fields[i].optional {
			return malformed("%s: missing field %s", name, fields[i].name)
		}
	}

	return nil
}

func addTLV(b *cryptobyte.Builder, tag Tag, f cryptobyte.BuilderContinuation) {
	child := cryptobyte.NewBuilder(nil)
	f(child)

	body, err := child.Bytes()
	if err != nil {
		b.SetError(err)
		return
	}

	b.AddBytes(tag.bytes())

	switch n := len(body); {
	case n < 0x80:
		b.AddUint8(uint8(n))
	case n <= 0xFF:
		b.AddUint8(0x81)
		b.AddUint8(uint8(n))
	case n <= 0xFFFF:
		b.AddUint8(0x82)
		b.AddUint16(uint16(n))
	case n <= 0xFFFFFF:
		b.AddUint8(0x83)
		b.AddUint24(uint32(n))
	default:
		b.SetError(fmt.Errorf("rspasn1: value of %d bytes too long", n))
		return
	}

	b.AddBytes(body)
}

func addOctets(b *cryptobyte.Builder, tag Tag, v []byte) {
	addTLV(b, tag, func(c *cryptobyte.Builder) { c.AddBytes(v) })
}

func addFixedOctets(b *cryptobyte.Builder, tag Tag, name string, v []byte, minLen, maxLen int) {
	if len(v) < minLen || len(v) > maxLen {
		b.SetError(fmt.Errorf("rspasn1: %s has %d bytes, want %d..%d", name, len(v), minLen, maxLen))
		return
	}

	addOctets(b, tag, v)
}

func addUTF8(b *cryptobyte.Builder, tag Tag, name, v string) {
	if !utf8.ValidString(v) {
		b.SetError(fmt.Errorf("rspasn1: %s is not valid UTF-8", name))
		return
	}

	addOctets(b, tag, []byte(v))
}

func addSizedUTF8(b *cryptobyte.Builder, tag Tag, name, v string, maxChars int) {
	if n := utf8.RuneCountInString(v); n > maxChars {
		b.SetError(fmt.Errorf("rspasn1: %s has %d characters, want at most %d", name, n, maxChars))
		return
	}

	addUTF8(b, tag, name, v)
}

func addBool(b *cryptobyte.Builder, tag Tag, v bool) {
	value := byte(0x00)
	if v {
		value = 0xFF
	}

	addOctets(b, tag, []byte{value})
}

func addNull(b *cryptobyte.Builder, tag Tag) {
	addOctets(b, tag, nil)
}

func addOID(b *cryptobyte.Builder, tag Tag, name string, oid asn1.ObjectIdentifier) {
	der, err := asn1.Marshal(oid)
	if err != nil {
		b.SetError(fmt.Errorf("rspasn1: %s: %w", name, err))
		return
	}

	el, err := readSingle(der, Tag(cbasn1.OBJECT_IDENTIFIER), name)
	if err != nil {
		b.SetError(err)
		return
	}

	addOctets(b, tag, el.content)
}

func addInt(b *cryptobyte.Builder, tag Tag, v int64) {
	if !tag.lowForm() {
		b.SetError(fmt.Errorf("rspasn1: INTEGER with tag %s not supported", tag))
		return
	}

	b.AddASN1Int64WithTag(v, cbasn1.Tag(tag))
}

func addNamedBits(b *cryptobyte.Builder, tag Tag, name string, v asn1.BitString) {
	padding := len(v.Bytes)*8 - v.BitLength
	if padding < 0 || padding > 7 || (len(v.Bytes) == 0 && v.BitLength != 0) {
		b.SetError(fmt.Errorf("rspasn1: %s has an invalid bit length", name))
		return
	}

	if padding > 0 && v.Bytes[len(v.Bytes)-1]&(1<<padding-1) != 0 {
		b.SetError(fmt.Errorf("rspasn1: %s has non-zero padding bits", name))
		return
	}

	v = trimNamedBits(v)
	padding = len(v.Bytes)*8 - v.BitLength

	addTLV(b, tag, func(c *cryptobyte.Builder) {
		c.AddUint8(uint8(padding))
		c.AddBytes(v.Bytes)
	})
}

func addRaw(b *cryptobyte.Builder, tag Tag, name string, raw []byte) {
	if _, err := readSingle(raw, tag, name); err != nil {
		b.SetError(err)
		return
	}

	b.AddBytes(raw)
}

func encode(f cryptobyte.BuilderContinuation) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	f(b)

	return b.Bytes()
}

func primitive(el element) error {
	if el.tag.bytes()[0]&0x20 != 0 {
		return malformed("tag %s is constructed, want primitive", el.tag)
	}

	return nil
}

func octets(el element, minLen, maxLen int) ([]byte, error) {
	if err := primitive(el); err != nil {
		return nil, err
	}

	if len(el.content) < minLen || len(el.content) > maxLen {
		return nil, malformed("%d bytes, want %d..%d", len(el.content), minLen, maxLen)
	}

	return append([]byte{}, el.content...), nil
}

func anyOctets(el element) ([]byte, error) {
	return octets(el, 0, len(el.content))
}

func utf8String(el element) (string, error) {
	if err := primitive(el); err != nil {
		return "", err
	}

	if !utf8.Valid(el.content) {
		return "", malformed("invalid UTF-8")
	}

	return string(el.content), nil
}

func integer(el element) (int64, error) {
	if !el.tag.lowForm() {
		return 0, malformed("INTEGER with tag %s not supported", el.tag)
	}

	var v int64

	s := cryptobyte.String(el.raw)
	if !s.ReadASN1Int64WithTag(&v, cbasn1.Tag(el.tag)) || !s.Empty() {
		return 0, malformed("invalid INTEGER")
	}

	return v, nil
}

func namedBits(el element) (asn1.BitString, error) {
	if err := primitive(el); err != nil {
		return asn1.BitString{}, err
	}

	if len(el.content) == 0 {
		return asn1.BitString{}, malformed("empty BIT STRING")
	}

	padding := int(el.content[0])
	data := el.content[1:]

	if padding > 7 || (len(data) == 0 && padding != 0) {
		return asn1.BitString{}, malformed("invalid BIT STRING padding")
	}

	if padding > 0 && data[len(data)-1]&(1<<padding-1) != 0 {
		return asn1.BitString{}, malformed("non-zero BIT STRING padding bits")
	}

	return trimNamedBits(asn1.BitString{Bytes: data, BitLength: len(data)*8 - padding}), nil
}

func trimNamedBits(v asn1.BitString) asn1.BitString {
	n := v.BitLength
	for n > 0 && v.At(n-1) == 0 {
		n--
	}

	return asn1.BitString{Bytes: append([]byte{}, v.Bytes[:(n+7)/8]...), BitLength: n}
}

func boolean(el element) (bool, error) {
	b, err := octets(el, 1, 1)
	if err != nil {
		return false, err
	}

	switch b[0] {
	case 0x00:
		return false, nil
	case 0xFF:
		return true, nil
	default:
		return false, malformed("BOOLEAN value %#x", b[0])
	}
}

func null(el element) error {
	_, err := octets(el, 0, 0)
	return err
}

func objectIdentifier(el element) (asn1.ObjectIdentifier, error) {
	if err := primitive(el); err != nil {
		return nil, err
	}

	var (
		oid asn1.ObjectIdentifier
		b   cryptobyte.Builder
	)

	b.AddASN1(cbasn1.OBJECT_IDENTIFIER, func(b *cryptobyte.Builder) { b.AddBytes(el.content) })

	der, err := b.Bytes()
	if err != nil {
		return nil, malformed("OBJECT IDENTIFIER: %v", err)
	}

	s := cryptobyte.String(der)
	if !s.ReadASN1ObjectIdentifier(&oid) || !s.Empty() {
		return nil, malformed("invalid OBJECT IDENTIFIER")
	}

	return oid, nil
}

func sizedUTF8String(el element, maxChars int) (string, error) {
	s, err := utf8String(el)
	if err != nil {
		return "", err
	}

	if n := utf8.RuneCountInString(s); n > maxChars {
		return "", malformed("%d characters, want at most %d", n, maxChars)
	}

	return s, nil
}

func sequenceOfCertificates(el element) ([][]byte, error) {
	out := [][]byte{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagSequence {
			return nil, malformed("item tag %s, want %s", item.tag, tagSequence)
		}

		out = append(out, certificate(item))
	}

	return out, nil
}

func sequenceOfOctets(el element) ([][]byte, error) {
	out := [][]byte{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagOctetString {
			return nil, malformed("item tag %s, want %s", item.tag, tagOctetString)
		}

		v, err := anyOctets(item)
		if err != nil {
			return nil, err
		}

		out = append(out, v)
	}

	return out, nil
}
