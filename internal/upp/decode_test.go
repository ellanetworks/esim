package upp

import (
	"bytes"
	"errors"
	"testing"
)

func TestDecodeKeepsUnknownElements(t *testing.T) {
	built, _ := mustBuild(t, minimalType(), func() Subscriber {
		s := testSubscriber()
		s.SUCI = nil

		return s
	}())
	der := built.Encode()

	gfm := appendTLV(nil, ctxCons(int(KindGenericFileManagement)), h("A0058000810164"))
	rfm := appendTLV(nil, ctxCons(int(KindRFM)), h("A0038101FF"))
	ssim := appendTLV(nil, ctxCons(int(KindSSIM)), h("A003810101810667810F010222A200"))
	in := concat(der, gfm, rfm, ssim)

	p, err := Decode(in)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(p.Encode(), in) {
		t.Fatal("unknown elements changed on re-encoding")
	}

	n := len(p.Elements)
	if p.Elements[n-2].Kind().String() != "rfm" || p.Elements[n-1].(*FileSystem).FieldName(2) != "field2" {
		t.Fatalf("elements %v", kinds(p))
	}
}

func TestDecodeExplicitDefaults(t *testing.T) {
	explicit := appendTLV(nil, ctxCons(int(KindPUKCodes)), concat(
		h("A0058000810102"),
		appendTLV(nil, ctxCons(1), appendTLV(nil, tagSequence, h("80010181083132333435363738820200AA"))),
	))

	p, err := Decode(explicit)
	if err != nil {
		t.Fatal(err)
	}

	puk := p.Elements[0].(*PUKCodes)
	if puk.Codes[0].Attempts != nil {
		t.Fatal("explicit DEFAULT attempts kept")
	}

	if len(p.Encode()) != len(explicit)-4 {
		t.Fatalf("re-encoded %X", p.Encode())
	}
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

func TestDecodeErrors(t *testing.T) {
	s := testSubscriber()
	built, _ := mustBuild(t, testType(), s)
	der := built.Encode()

	for _, tc := range []struct {
		name string
		in   []byte
		err  error
	}{
		{"truncated", der[:len(der)-1], errTruncated},
		{"primitive element", h("8000"), errUnexpected},
		{"universal element", h("3000"), errUnexpected},
		{"header without iccid", appendTLV(nil, ctxCons(0), h("800102810103")), errMissing},
		{"bad header id", appendTLV(nil, ctxCons(10), h("A00481020001")), errNotDER},
		{"id range", appendTLV(nil, ctxCons(10), h("A00481028000")), errNotUnsigned},
		{"end trailing", appendTLV(nil, ctxCons(10), h("A0038101010500")), errTrailing},
		{"file order", appendTLV(nil, ctxCons(int(KindMF)), concat(
			h("A003810101"), h("810667810F010201"), h("A400A300"),
		)), errUnexpected},
		{"bad file item", appendTLV(nil, ctxCons(int(KindMF)), concat(h("A003810101"), h("810667810F010201"), h("A2028500"))), errUnexpected},
		{"sqn count", appendTLV(nil, ctxCons(int(KindAKAParameter)), concat(
			h("A003810101"),
			appendTLV(nil, ctxCons(1), appendTLV(nil, ctxCons(1), concat(
				h("800101810101"), appendTLV(nil, ctx(2), make([]byte, 16)), appendTLV(nil, ctx(3), make([]byte, 16)),
			))),
			appendTLV(nil, ctxCons(5), h("0406000000000001")),
		)), errOutOfRange},
		{"pin value length", appendTLV(nil, ctxCons(int(KindPINCodes)), concat(
			h("A003810101"), h("A10BA009300780010181023132"),
		)), errOutOfRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(tc.in)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}
		})
	}
}

func TestDecodeDepthLimit(t *testing.T) {
	in := []byte{}
	for range 40 {
		in = appendTLV(nil, ctxCons(9), in)
	}

	p, err := Decode(in)
	if err != nil {
		t.Fatal(err)
	}

	if p.Elements[0].Kind() != KindNonStandard {
		t.Fatal("nonStandard not kept raw")
	}

	nested := in
	for range 20 {
		nested = appendTLV(nil, ctxCons(1), nested)
	}

	header := concat(h("A003810101"), h("810667810F010201"), appendTLV(nil, ctxCons(2), nested))
	if _, err := Decode(appendTLV(nil, ctxCons(int(KindMF)), header)); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func FuzzDecode(f *testing.F) {
	full, _ := Build(testType(), testSubscriber())
	f.Add(full.Package.Encode())

	s := testSubscriber()
	s.SUCI = nil
	s.PIN2, s.PUK2 = "0000", "00000000"
	minimal, _ := Build(minimalType(), s)
	f.Add(minimal.Package.Encode())
	f.Add([]byte{0xa0, 0x00})
	f.Add([]byte{0xbf, 0x22, 0x00})

	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := Decode(in)
		if err != nil {
			var de *DecodeError
			if !errors.As(err, &de) {
				t.Fatalf("error %T is not a DecodeError: %v", err, err)
			}

			return
		}

		enc := p.Encode()

		q, err := Decode(enc)
		if err != nil {
			t.Fatalf("re-decoding %X: %v", enc, err)
		}

		if !bytes.Equal(q.Encode(), enc) {
			t.Fatalf("encoding is not stable for %X", in)
		}
	})
}
