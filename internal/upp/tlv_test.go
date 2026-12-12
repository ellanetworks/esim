package upp

import (
	"bytes"
	"errors"
	"testing"
)

func TestAppendTag(t *testing.T) {
	for _, tc := range []struct {
		tag  tag
		want string
	}{
		{ctxCons(0), "A0"},
		{ctxCons(30), "BE"},
		{ctxCons(31), "BF1F"},
		{ctxCons(34), "BF22"},
		{ctxCons(200), "BF8148"},
		{private(6), "C6"},
		{application(15), "4F"},
		{tagSequence, "30"},
	} {
		hexEqual(t, appendTag(nil, tc.tag), tc.want)

		r := newReader(appendTLV(nil, tc.tag, nil))

		got, _, err := r.next()
		if err != nil || got != tc.tag {
			t.Fatalf("read back %v: %v, %v", tc.tag, got, err)
		}
	}
}

func TestAppendLength(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{0, "00"},
		{127, "7F"},
		{128, "8180"},
		{255, "81FF"},
		{256, "820100"},
		{65536, "83010000"},
	} {
		hexEqual(t, appendLength(nil, tc.n), tc.want)
	}
}

func TestEncodeUint(t *testing.T) {
	for _, tc := range []struct {
		v    int
		want string
	}{
		{0, "00"},
		{1, "01"},
		{127, "7F"},
		{128, "0080"},
		{129, "0081"},
		{170, "00AA"},
		{256, "0100"},
		{32767, "7FFF"},
	} {
		hexEqual(t, encodeUint(tc.v), tc.want)

		v, err := newReader(encodeUint(tc.v)).uint(1 << 20)
		if err != nil || v != tc.v {
			t.Fatalf("uint(%X) = %d, %v", encodeUint(tc.v), v, err)
		}
	}
}

func TestOID(t *testing.T) {
	oid := mustOID("2.23.143.1.2.4.2")
	hexEqual(t, oid.encode(), "67810F01020402")

	back, err := decodeOID(oid.encode())
	if err != nil || !back.Equal(oid) {
		t.Fatalf("decodeOID = %v, %v", back, err)
	}

	for _, bad := range []string{"", "1", "3.1", "1.40", "1.x"} {
		if _, err := ParseOID(bad); err == nil {
			t.Errorf("ParseOID(%q) accepted", bad)
		}
	}

	for _, bad := range []string{"", "80", "8F", "FFFFFFFFFF7F"} {
		if _, err := decodeOID(h(bad)); err == nil {
			t.Errorf("decodeOID(%s) accepted", bad)
		}
	}
}

func TestReaderRejectsNonDER(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		err  error
	}{
		{"truncated value", "A00580", errTruncated},
		{"truncated length", "A081", errNotDER},
		{"long form for short", "A08100", errNotDER},
		{"leading zero length", "A0820080" + string(bytes.Repeat([]byte("00"), 128)), errNotDER},
		{"indefinite", "A080", errNotDER},
		{"short multibyte tag", "BF1E00", errNotDER},
		{"multibyte padding", "BF808100", errNotDER},
		{"truncated tag", "BF", errTruncated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := newReader(h(tc.in)).next()
			if !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}

			var de *DecodeError
			if !errors.As(err, &de) {
				t.Fatalf("error %T is not a DecodeError", err)
			}
		})
	}
}

func TestUintRejectsNonMinimal(t *testing.T) {
	for _, in := range []string{"", "0001", "80", "FF80", "00000000AA"} {
		if _, err := newReader(h(in)).uint(1 << 30); err == nil {
			t.Errorf("uint(%s) accepted", in)
		}
	}

	if _, err := newReader(h("0100")).uint(255); !errors.Is(err, errOutOfRange) {
		t.Fatalf("error %v", err)
	}
}
