package signer

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestPlainDERConversion(t *testing.T) {
	ff := strings.Repeat("ff", 32)
	one := strings.Repeat("00", 31) + "01"
	lowHigh := "7f" + strings.Repeat("ff", 31)
	shortR := "0000" + strings.Repeat("11", 30)

	for _, tc := range []struct {
		name, plain, der string
	}{
		{
			name:  "high bit set on both",
			plain: ff + ff,
			der:   "3046" + "022100" + ff + "022100" + ff,
		},
		{
			name:  "minimal values",
			plain: one + one,
			der:   "3006" + "020101" + "020101",
		},
		{
			name:  "high bit clear",
			plain: lowHigh + lowHigh,
			der:   "3044" + "0220" + lowHigh + "0220" + lowHigh,
		},
		{
			name:  "leading zero bytes in r",
			plain: shortR + ff,
			der:   "3043" + "021e" + strings.Repeat("11", 30) + "022100" + ff,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain, der := unhex(t, tc.plain), unhex(t, tc.der)

			gotDER, err := PlainToDER(plain, P256ScalarSize)
			if err != nil || !bytes.Equal(gotDER, der) {
				t.Fatalf("PlainToDER = %x, %v, want %x", gotDER, err, der)
			}

			gotPlain, err := DERToPlain(der, P256ScalarSize)
			if err != nil || !bytes.Equal(gotPlain, plain) {
				t.Fatalf("DERToPlain = %x, %v, want %x", gotPlain, err, plain)
			}
		})
	}
}

func TestDERToPlainRejects(t *testing.T) {
	ff := strings.Repeat("ff", 32)

	for name, der := range map[string]string{
		"empty":                 "",
		"not a sequence":        "3106020101020101",
		"trailing data":         "3006020101020101" + "00",
		"trailing in sequence":  "3009020101020101" + "020101",
		"missing s":             "3003020101",
		"negative r":            "3006020180020101",
		"zero r":                "3006020100020101",
		"non-minimal integer":   "300702020001020101",
		"r too large":           "3046" + "022101" + ff + "022100" + ff,
		"indefinite length":     "3080020101020101" + "0000",
		"non-minimal length":    "308106020101020101",
		"octet string not int":  "3006040101020101",
		"r too large unpadded":  "3026" + "0221" + "01" + ff + "020101",
		"s high bit unpadded":   "3006020101020180",
		"r larger than 32 byte": "3027" + "0222" + "0001" + ff + "020101",
	} {
		if _, err := DERToPlain(unhex(t, der), P256ScalarSize); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: DERToPlain = %v, want ErrMalformedSignature", name, err)
		}
	}
}

func TestPlainToDERRejects(t *testing.T) {
	one := strings.Repeat("00", 31) + "01"
	zero := strings.Repeat("00", 32)

	for name, plain := range map[string]string{
		"empty":  "",
		"short":  one + one[2:],
		"long":   one + one + "00",
		"zero r": zero + one,
		"zero s": one + zero,
	} {
		if _, err := PlainToDER(unhex(t, plain), P256ScalarSize); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: PlainToDER = %v, want ErrMalformedSignature", name, err)
		}
	}
}

// BSI TR-03111 v2.10 section 5.2.2
func FuzzDERToPlain(f *testing.F) {
	ff := strings.Repeat("ff", 32)

	f.Add(unhex(f, "3046"+"022100"+ff+"022100"+ff))
	f.Add(unhex(f, "3006020101020101"))
	f.Add(unhex(f, "3006020180020101"))

	f.Fuzz(func(t *testing.T, der []byte) {
		plain, err := DERToPlain(der, P256ScalarSize)
		if err != nil {
			return
		}

		again, err := PlainToDER(plain, P256ScalarSize)
		if err != nil {
			t.Fatalf("PlainToDER(%x) from %x: %v", plain, der, err)
		}

		if !bytes.Equal(again, der) {
			t.Fatalf("round trip of %x gave %x", der, again)
		}
	})
}
