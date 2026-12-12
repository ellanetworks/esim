package upp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

func hexEqual(t *testing.T, got []byte, want string) {
	t.Helper()

	if !bytes.Equal(got, h(want)) {
		t.Fatalf("got %X, want %s", got, want)
	}
}

func TestEncodeIMSI(t *testing.T) {
	for _, tc := range []struct{ imsi, want string }{
		{"001010123456789", "080910101032547698"},
		{"00101012345678", "0801101010325476F8"},
		{"001010000000001", "080910100000000010"},
		{"310410123", "053901141032FFFFFF"},
		{"123456", "04113254F6FFFFFFFF"},
	} {
		t.Run(tc.imsi, func(t *testing.T) {
			got := encodeIMSI(tc.imsi)
			hexEqual(t, got, tc.want)

			back, ok := decodeIMSI(got)
			if !ok || back != tc.imsi {
				t.Fatalf("decodeIMSI = %q, %v", back, ok)
			}
		})
	}
}

func TestDecodeIMSIRejectsMalformed(t *testing.T) {
	for _, in := range []string{"", "00", "0A0910101032547698", "08011000103254769A"} {
		if _, ok := decodeIMSI(h(in)); ok {
			t.Errorf("decodeIMSI(%s) accepted", in)
		}
	}
}

func TestEncodeICCID(t *testing.T) {
	hexEqual(t, EncodeICCID("89000123456789012341"), "98001032547698103214")
	hexEqual(t, EncodeICCID("8988211000000000003"), "988812010000000000F3")
	hexEqual(t, headerICCID("89000123456789012341"), "89000123456789012341")
	hexEqual(t, headerICCID("8988211000000000003"), "8988211000000000003F")
}

func TestLuhn(t *testing.T) {
	for _, tc := range []struct {
		digits string
		valid  bool
	}{
		{"89000123456789012341", true},
		{"89000123456789012342", false},
		{"8988211000000000003", true},
		{"8988211000000000002", false},
	} {
		if got := luhnValid(tc.digits); got != tc.valid {
			t.Errorf("luhnValid(%s) = %v", tc.digits, got)
		}
	}
}

func TestEncodePLMN(t *testing.T) {
	for _, tc := range []struct {
		plmn PLMN
		want string
	}{
		{PLMN{"246", "81"}, "42F618"},
		{PLMN{"001", "01"}, "00F110"},
		{PLMN{"310", "410"}, "130014"},
		{PLMN{"999", "999"}, "999999"},
	} {
		hexEqual(t, encodePLMN(tc.plmn), tc.want)
	}
}

func TestEncodePLMNAccessList(t *testing.T) {
	list := []PLMNAccess{
		{PLMN: PLMN{"246", "81"}, AccessTechnologies: []AccessTechnology{AccessNGRAN, AccessEUTRAN}},
		{PLMN: PLMN{"001", "01"}, AccessTechnologies: []AccessTechnology{AccessEUTRAN}},
		{PLMN: PLMN{"310", "410"}},
	}

	hexEqual(t, encodePLMNAccessList(list, 1), "42F6184800"+"00F1104000"+"1300140000")
	hexEqual(t, encodePLMNAccessList(list[:1], 3), "42F6184800"+"FFFFFF0000"+"FFFFFF0000")
	hexEqual(t, encodePLMNAccessList(nil, 1), "FFFFFF0000")
}

func TestEncodeFPLMN(t *testing.T) {
	hexEqual(t, encodeFPLMN([]PLMN{{"246", "81"}}), "42F618"+"FFFFFF"+"FFFFFF"+"FFFFFF")
	hexEqual(t, encodeFPLMN(nil), "FFFFFFFFFFFFFFFFFFFFFFFF")

	five := encodeFPLMN([]PLMN{{"001", "01"}, {"001", "01"}, {"001", "01"}, {"001", "01"}, {"246", "81"}})
	hexEqual(t, five, "00F110"+"00F110"+"00F110"+"00F110"+"42F618")
}

func TestServiceTable(t *testing.T) {
	hexEqual(t, serviceTable(17, []int{1, 8, 9, 33, 136}), "8101000001000000000000000000000080")
	hexEqual(t, serviceTable(17, []int{19, 33, 42, 43, 85, 122, 124, 126}), "0000040001060000000010000000002A00")
	hexEqual(t, serviceTable(2, nil), "0000")
}

func TestEncodeACC(t *testing.T) {
	hexEqual(t, encodeACC("001010123456789"), "0200")
	hexEqual(t, encodeACC("001010123456780"), "0001")
	hexEqual(t, encodeACC("001010123456787"), "0080")
}

func TestEncodeAD(t *testing.T) {
	hexEqual(t, encodeAD(2), "00000002")
	hexEqual(t, encodeAD(3), "00000003")
}

func TestEncodeSPN(t *testing.T) {
	hexEqual(t, encodeSPN("Ella"), "00456C6C61FFFFFFFFFFFFFFFFFFFFFFFF")
	hexEqual(t, encodeSPN(""), "00FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")
	hexEqual(t, encodeSPN("ABCDEFGHIJKLMNOP"), "004142434445464748494A4B4C4D4E4F50")
}

func TestEncodePIN(t *testing.T) {
	hexEqual(t, encodePIN("1234"), "31323334FFFFFFFF")
	hexEqual(t, encodePIN("12345678"), "3132333435363738")
}

func TestEncodeSUCICalcInfo(t *testing.T) {
	keyA := bytes.Repeat([]byte{0xab}, 32)
	keyB := append([]byte{0x02}, bytes.Repeat([]byte{0xcd}, 32)...)

	hexEqual(t, encodeSUCICalcInfo(SUCINull, 0, nil), "A0020000")
	hexEqual(t, encodeSUCICalcInfo(SUCIProfileA, 7, keyA), "A0020101A1258001078120"+hex.EncodeToString(keyA))
	hexEqual(t, encodeSUCICalcInfo(SUCIProfileB, 255, keyB), "A0020201A1268001FF8121"+hex.EncodeToString(keyB))
}

func TestEncodeRoutingIndicator(t *testing.T) {
	for _, tc := range []struct{ ri, want string }{
		{"0", "F0FFFFFF"},
		{"17", "71FFFFFF"},
		{"123", "21F3FFFF"},
		{"1234", "2143FFFF"},
	} {
		hexEqual(t, encodeRoutingIndicator(tc.ri), tc.want)
	}
}

func TestDirRecord(t *testing.T) {
	hexEqual(t, dirRecord(h("A0000000871002FFFFFFFF89"), "USIM"), "61144F0CA0000000871002FFFFFFFF8950045553494D")
}

func TestRecordFile(t *testing.T) {
	fcp, content, err := recordFile([][]byte{h("0102"), h("030405")})
	if err != nil {
		t.Fatal(err)
	}

	hexEqual(t, fcp.FileDescriptor, "42210003")
	hexEqual(t, fcp.EFFileSize, "06")
	hexEqual(t, content, "0102FF030405")

	fcp, _, _ = recordFile(accessRules)
	hexEqual(t, fcp.FileDescriptor, "42210021")
	hexEqual(t, fcp.EFFileSize, "01CE")

	if _, _, err := recordFile([][]byte{make([]byte, 256)}); !errors.Is(err, ErrRecordTooLong) {
		t.Fatalf("err = %v, want ErrRecordTooLong", err)
	}
}

func TestHomeDomain(t *testing.T) {
	if got := HomeDomain("001010123456789", 2); got != "ims.mnc001.mcc001.3gppnetwork.org" {
		t.Fatal(got)
	}

	if got := HomeDomain("310410123456789", 3); got != "ims.mnc410.mcc310.3gppnetwork.org" {
		t.Fatal(got)
	}

	id := DefaultISIMIdentities("001010123456789", 2, "", "")
	if id.IMPI != "001010123456789@ims.mnc001.mcc001.3gppnetwork.org" || !slices.Equal(id.IMPU, []string{"sip:" + id.IMPI}) {
		t.Fatalf("%+v", id)
	}

	id = DefaultISIMIdentities("001010123456789", 2, "ims.example.org", "15551234")
	if id.IMPI != "001010123456789@ims.example.org" || id.Domain != "ims.example.org" || !slices.Equal(id.IMPU, []string{
		"sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org", "sip:+15551234@ims.example.org", "tel:+15551234",
	}) {
		t.Fatalf("%+v", id)
	}
}

func TestDecodeICCID(t *testing.T) {
	for _, iccid := range []string{"89000123456789012341", "8988211000000000003"} {
		if got := DecodeICCID(EncodeICCID(iccid)); got != iccid {
			t.Errorf("DecodeICCID = %s, want %s", got, iccid)
		}
	}
}
