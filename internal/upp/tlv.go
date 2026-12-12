package upp

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

type class byte

const (
	classUniversal   class = 0x00
	classApplication class = 0x40
	classContext     class = 0x80
	classPrivate     class = 0xc0
)

type tag struct {
	class       class
	constructed bool
	number      int
}

func ctx(n int) tag             { return tag{class: classContext, number: n} }
func ctxCons(n int) tag         { return tag{class: classContext, constructed: true, number: n} }
func private(n int) tag         { return tag{class: classPrivate, number: n} }
func application(n int) tag     { return tag{class: classApplication, number: n} }
func applicationCons(n int) tag { return tag{class: classApplication, constructed: true, number: n} }

var (
	tagSequence    = tag{class: classUniversal, constructed: true, number: 16}
	tagOctetString = tag{class: classUniversal, number: 4}
	tagOID         = tag{class: classUniversal, number: 6}
)

func (t tag) String() string {
	names := map[class]string{classUniversal: "UNIVERSAL", classApplication: "APPLICATION", classContext: "", classPrivate: "PRIVATE"}

	return fmt.Sprintf("[%s %d]", names[t.class], t.number)
}

var (
	errTruncated   = errors.New("truncated")
	errNotDER      = errors.New("not DER")
	errUnexpected  = errors.New("unexpected tag")
	errOutOfRange  = errors.New("value out of range")
	errMissing     = errors.New("missing field")
	errTrailing    = errors.New("trailing data")
	errMaxDepth    = errors.New("nesting too deep")
	errBadOID      = errors.New("invalid object identifier")
	errNotUnsigned = errors.New("negative integer")
)

type DecodeError struct {
	Offset int
	Err    error
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("decode profile package at byte %d: %v", e.Offset, e.Err)
}

func (e *DecodeError) Unwrap() error {
	return e.Err
}

func appendTag(b []byte, t tag) []byte {
	first := byte(t.class)
	if t.constructed {
		first |= 0x20
	}

	if t.number < 31 {
		return append(b, first|byte(t.number))
	}

	b = append(b, first|0x1f)

	return appendBase128(b, uint64(t.number))
}

func appendBase128(b []byte, v uint64) []byte {
	n := 1
	for x := v >> 7; x > 0; x >>= 7 {
		n++
	}

	for i := n - 1; i >= 0; i-- {
		c := byte(v>>(7*i)) & 0x7f
		if i > 0 {
			c |= 0x80
		}

		b = append(b, c)
	}

	return b
}

func appendLength(b []byte, n int) []byte {
	if n < 0x80 {
		return append(b, byte(n))
	}

	var l []byte
	for x := n; x > 0; x >>= 8 {
		l = append([]byte{byte(x)}, l...)
	}

	b = append(b, 0x80|byte(len(l)))

	return append(b, l...)
}

func appendTLV(b []byte, t tag, value []byte) []byte {
	b = appendTag(b, t)
	b = appendLength(b, len(value))

	return append(b, value...)
}

func appendUint(b []byte, t tag, v int) []byte {
	return appendTLV(b, t, encodeUint(v))
}

func encodeUint(v int) []byte {
	if v == 0 {
		return []byte{0}
	}

	var out []byte
	for x := v; x > 0; x >>= 8 {
		out = append([]byte{byte(x)}, out...)
	}

	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}

	return out
}

func appendNull(b []byte, t tag) []byte {
	return append(appendTag(b, t), 0)
}

type OID []int

func ParseOID(s string) (OID, error) {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil, errBadOID
	}

	oid := make(OID, 0, len(parts))

	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, errBadOID
		}

		oid = append(oid, n)
	}

	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, errBadOID
	}

	return oid, nil
}

func mustOID(s string) OID {
	oid, err := ParseOID(s)
	if err != nil {
		panic(err)
	}

	return oid
}

func (o OID) String() string {
	parts := make([]string, len(o))
	for i, n := range o {
		parts[i] = strconv.Itoa(n)
	}

	return strings.Join(parts, ".")
}

func (o OID) Equal(p OID) bool {
	return slices.Equal(o, p)
}

func (o OID) encode() []byte {
	b := appendBase128(nil, uint64(o[0]*40+o[1]))
	for _, n := range o[2:] {
		b = appendBase128(b, uint64(n))
	}

	return b
}

func decodeOID(b []byte) (OID, error) {
	if len(b) == 0 {
		return nil, errBadOID
	}

	var arcs []uint64

	for len(b) > 0 {
		if b[0] == 0x80 {
			return nil, errBadOID
		}

		var v uint64

		for i := 0; ; i++ {
			if i >= len(b) || i > 8 {
				return nil, errBadOID
			}

			v = v<<7 | uint64(b[i]&0x7f)
			if b[i]&0x80 == 0 {
				b = b[i+1:]
				break
			}
		}

		if v > math.MaxInt32 {
			return nil, errBadOID
		}

		arcs = append(arcs, v)
	}

	first := arcs[0]
	oid := OID{}

	switch {
	case first < 40:
		oid = append(oid, 0, int(first))
	case first < 80:
		oid = append(oid, 1, int(first-40))
	default:
		oid = append(oid, 2, int(first-80))
	}

	for _, a := range arcs[1:] {
		oid = append(oid, int(a))
	}

	return oid, nil
}

const maxDepth = 16

type reader struct {
	data  []byte
	pos   int
	base  int
	depth int
}

func newReader(b []byte) *reader {
	return &reader{data: b}
}

func (r *reader) fail(err error) error {
	return &DecodeError{Offset: r.base + r.pos, Err: err}
}

func (r *reader) empty() bool {
	return r.pos >= len(r.data)
}

func (r *reader) peekTag() (tag, int, error) {
	b := r.data[r.pos:]
	if len(b) == 0 {
		return tag{}, 0, errTruncated
	}

	t := tag{class: class(b[0] & 0xc0), constructed: b[0]&0x20 != 0, number: int(b[0] & 0x1f)}
	if t.number != 0x1f {
		return t, 1, nil
	}

	n := 0

	for i := 1; ; i++ {
		if i >= len(b) || i > 4 {
			return tag{}, 0, errTruncated
		}

		if i == 1 && b[i] == 0x80 {
			return tag{}, 0, errNotDER
		}

		n = n<<7 | int(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			if n < 31 {
				return tag{}, 0, errNotDER
			}

			t.number = n

			return t, i + 1, nil
		}
	}
}

func (r *reader) next() (tag, *reader, error) {
	t, tl, err := r.peekTag()
	if err != nil {
		return tag{}, nil, r.fail(err)
	}

	start := r.pos + tl

	b := r.data[start:]
	if len(b) == 0 {
		return tag{}, nil, r.fail(errTruncated)
	}

	length := int(b[0])
	ll := 1

	if b[0]&0x80 != 0 {
		n := int(b[0] & 0x7f)
		if n == 0 || n > 3 || len(b) < 1+n {
			return tag{}, nil, r.fail(errNotDER)
		}

		if b[1] == 0 {
			return tag{}, nil, r.fail(errNotDER)
		}

		length = 0
		for _, c := range b[1 : 1+n] {
			length = length<<8 | int(c)
		}

		if length < 0x80 {
			return tag{}, nil, r.fail(errNotDER)
		}

		ll = 1 + n
	}

	if len(b)-ll < length {
		return tag{}, nil, r.fail(errTruncated)
	}

	if r.depth >= maxDepth {
		return tag{}, nil, r.fail(errMaxDepth)
	}

	valueStart := start + ll
	child := &reader{data: r.data[valueStart : valueStart+length], base: r.base + valueStart, depth: r.depth + 1}
	r.pos = valueStart + length

	return t, child, nil
}

func (r *reader) peekIs(t tag) bool {
	if r.empty() {
		return false
	}

	got, _, err := r.peekTag()

	return err == nil && got == t
}

func (r *reader) expect(t tag) (*reader, error) {
	if r.empty() {
		return nil, r.fail(fmt.Errorf("%w %v", errMissing, t))
	}

	at := r.pos

	got, child, err := r.next()
	if err != nil {
		return nil, err
	}

	if got != t {
		return nil, &DecodeError{Offset: r.base + at, Err: fmt.Errorf("%w %v, want %v", errUnexpected, got, t)}
	}

	return child, nil
}

func (r *reader) optional(t tag) (*reader, bool, error) {
	if !r.peekIs(t) {
		return nil, false, nil
	}

	child, err := r.expect(t)

	return child, err == nil, err
}

func (r *reader) bytes() []byte {
	b := slices.Clone(r.data[r.pos:])
	r.pos = len(r.data)

	return b
}

func (r *reader) uint(limit int) (int, error) {
	b := r.data[r.pos:]
	r.pos = len(r.data)

	if len(b) == 0 {
		return 0, r.fail(errNotDER)
	}

	if len(b) > 1 && (b[0] == 0 && b[1]&0x80 == 0 || b[0] == 0xff && b[1]&0x80 != 0) {
		return 0, r.fail(errNotDER)
	}

	if b[0]&0x80 != 0 {
		return 0, r.fail(errNotUnsigned)
	}

	if len(b) > 5 {
		return 0, r.fail(errOutOfRange)
	}

	v := 0
	for _, c := range b {
		v = v<<8 | int(c)
	}

	if v > limit {
		return 0, r.fail(errOutOfRange)
	}

	return v, nil
}

func (r *reader) null() error {
	if !r.empty() {
		return r.fail(errNotDER)
	}

	return nil
}

func (r *reader) done() error {
	if !r.empty() {
		return r.fail(errTrailing)
	}

	return nil
}

func (r *reader) oid() (OID, error) {
	oid, err := decodeOID(r.bytes())
	if err != nil {
		return nil, r.fail(err)
	}

	return oid, nil
}

func (r *reader) octets(minLen, maxLen int) ([]byte, error) {
	b := r.bytes()
	if len(b) < minLen || len(b) > maxLen {
		return nil, r.fail(fmt.Errorf("%w: %d bytes", errOutOfRange, len(b)))
	}

	return b, nil
}
