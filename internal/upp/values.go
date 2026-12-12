package upp

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

func digitsOnly(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}

	return s != ""
}

// TS 31.102 clause 4.2.2
func encodeIMSI(imsi string) []byte {
	nibbles := []byte{0x01}
	if len(imsi)%2 == 1 {
		nibbles[0] = 0x09
	}

	for _, c := range imsi {
		nibbles = append(nibbles, byte(c-'0'))
	}

	if len(nibbles)%2 == 1 {
		nibbles = append(nibbles, 0x0f)
	}

	out := []byte{byte(len(nibbles) / 2)}
	for i := 0; i < len(nibbles); i += 2 {
		out = append(out, nibbles[i+1]<<4|nibbles[i])
	}

	return append(out, bytes.Repeat([]byte{0xff}, 9-len(out))...)
}

func decodeIMSI(b []byte) (string, bool) {
	if len(b) < 2 || int(b[0]) > len(b)-1 || b[0] == 0 {
		return "", false
	}

	var digits []byte

	for i, c := range b[1 : 1+int(b[0])] {
		lo, hi := c&0x0f, c>>4
		if i > 0 {
			digits = append(digits, lo)
		}

		digits = append(digits, hi)
	}

	odd := b[1]&0x08 != 0
	if !odd {
		if digits[len(digits)-1] != 0x0f {
			return "", false
		}

		digits = digits[:len(digits)-1]
	}

	out := make([]byte, len(digits))

	for i, d := range digits {
		if d > 9 {
			return "", false
		}

		out[i] = '0' + d
	}

	return string(out), true
}

func swappedBCD(digits string, size int) []byte {
	out := bytes.Repeat([]byte{0xff}, size)

	for i, c := range digits {
		d := byte(c - '0')
		if i%2 == 0 {
			out[i/2] = 0xf0 | d
		} else {
			out[i/2] = out[i/2]&0x0f | d<<4
		}
	}

	return out
}

// TS 102 221 clause 13.2
func EncodeICCID(iccid string) []byte {
	return swappedBCD(iccid, 10)
}

// TS 102 221 clause 13.2
func DecodeICCID(b []byte) string {
	var sb strings.Builder

	for _, v := range b {
		for _, d := range []byte{v & 0x0f, v >> 4} {
			if d > 9 {
				return sb.String()
			}

			sb.WriteByte('0' + d)
		}
	}

	return sb.String()
}

// TCA eUICC Profile Package v3.4.1 section 8.2.1
func headerICCID(iccid string) []byte {
	out := bytes.Repeat([]byte{0xff}, 10)

	for i, c := range iccid {
		d := byte(c - '0')
		if i%2 == 0 {
			out[i/2] = d<<4 | 0x0f
		} else {
			out[i/2] = out[i/2]&0xf0 | d
		}
	}

	return out
}

func luhnValid(digits string) bool {
	sum := 0
	double := false

	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}

		sum += d
		double = !double
	}

	return sum%10 == 0
}

type PLMN struct {
	MCC string `json:"mcc"`
	MNC string `json:"mnc"`
}

func (p PLMN) String() string {
	return p.MCC + "-" + p.MNC
}

// TS 31.102 clause 4.2.16
func encodePLMN(p PLMN) []byte {
	mnc3 := byte(0x0f)
	if len(p.MNC) == 3 {
		mnc3 = p.MNC[2] - '0'
	}

	return []byte{
		(p.MCC[1]-'0')<<4 | (p.MCC[0] - '0'),
		mnc3<<4 | (p.MCC[2] - '0'),
		(p.MNC[1]-'0')<<4 | (p.MNC[0] - '0'),
	}
}

type AccessTechnology string

const (
	AccessNGRAN  AccessTechnology = "ngran"
	AccessEUTRAN AccessTechnology = "eutran"
)

var AccessTechnologies = []AccessTechnology{AccessNGRAN, AccessEUTRAN}

// TS 31.102 clause 4.2.5
var accessTechnologyBits = map[AccessTechnology]uint16{
	AccessEUTRAN: 0x4000,
	AccessNGRAN:  0x0800,
}

type PLMNAccess struct {
	PLMN
	AccessTechnologies []AccessTechnology `json:"access_technologies"`
}

// TS 31.102 clause 4.2.5
func encodePLMNAccessList(list []PLMNAccess, minEntries int) []byte {
	var out []byte

	for _, e := range list {
		var act uint16
		for _, t := range e.AccessTechnologies {
			act |= accessTechnologyBits[t]
		}

		out = append(out, encodePLMN(e.PLMN)...)
		out = append(out, byte(act>>8), byte(act))
	}

	for i := len(list); i < minEntries; i++ {
		out = append(out, 0xff, 0xff, 0xff, 0x00, 0x00)
	}

	return out
}

// TS 31.102 clause 4.2.16
func encodeFPLMN(list []PLMN) []byte {
	var out []byte
	for _, p := range list {
		out = append(out, encodePLMN(p)...)
	}

	for i := len(list); i < 4; i++ {
		out = append(out, 0xff, 0xff, 0xff)
	}

	return out
}

// TS 31.102 clause 4.2.8
func serviceTable(size int, services []int) []byte {
	out := make([]byte, size)

	for _, s := range services {
		out[(s-1)/8] |= 1 << ((s - 1) % 8)
	}

	return out
}

// TS 31.102 clause 4.2.15
func encodeACC(imsi string) []byte {
	class := int(imsi[len(imsi)-1] - '0')
	v := uint16(1) << class

	return []byte{byte(v >> 8), byte(v)}
}

// TS 31.102 clause 4.2.18
func encodeAD(mncLength int) []byte {
	return []byte{0x00, 0x00, 0x00, byte(mncLength)}
}

// TS 31.102 clause 4.2.12
func encodeSPN(name string) []byte {
	out := append([]byte{0x00}, name...)

	return append(out, bytes.Repeat([]byte{0xff}, 17-len(out))...)
}

const tonNPIInternationalE164 = 0x91

// TS 31.102 clause 4.4.2.3
func encodeDiallingNumber(digits string) []byte {
	return append([]byte{byte(1 + (len(digits)+1)/2), tonNPIInternationalE164}, swappedBCD(digits, 10)...)
}

// TS 31.102 clause 4.2.26
func encodeMSISDN(msisdn string) []byte {
	out := bytes.Repeat([]byte{0xff}, 10)
	out = append(out, encodeDiallingNumber(msisdn)...)

	return append(out, 0xff, 0xff)
}

const smspServiceCentreAddressPresent = 0xfd

// TS 31.102 clause 4.2.27
func encodeSMSP(serviceCentre string) []byte {
	out := bytes.Repeat([]byte{0xff}, 10)
	out = append(out, smspServiceCentreAddressPresent)
	out = append(out, bytes.Repeat([]byte{0xff}, 12)...)
	out = append(out, encodeDiallingNumber(serviceCentre)...)

	return append(out, 0xff, 0xff, 0xff)
}

func encodePIN(digits string) []byte {
	out := []byte(digits)

	return append(out, bytes.Repeat([]byte{0xff}, 8-len(out))...)
}

type SUCIScheme string

const (
	SUCINone     SUCIScheme = "none"
	SUCINull     SUCIScheme = "null"
	SUCIProfileA SUCIScheme = "profile_a"
	SUCIProfileB SUCIScheme = "profile_b"
)

var SUCISchemes = []SUCIScheme{SUCINone, SUCINull, SUCIProfileA, SUCIProfileB}

// TS 33.501 clause C.1
var protectionSchemeIDs = map[SUCIScheme]byte{SUCINull: 0x0, SUCIProfileA: 0x1, SUCIProfileB: 0x2}

// TS 31.102 clause 4.4.11.8
func encodeSUCICalcInfo(scheme SUCIScheme, keyID byte, publicKey []byte) []byte {
	if scheme == SUCINull {
		return appendTLV(nil, ctxCons(0), []byte{protectionSchemeIDs[SUCINull], 0x00})
	}

	out := appendTLV(nil, ctxCons(0), []byte{protectionSchemeIDs[scheme], 0x01})

	keys := appendTLV(nil, ctx(0), []byte{keyID})
	keys = appendTLV(keys, ctx(1), publicKey)

	return appendTLV(out, ctxCons(1), keys)
}

// TS 31.102 clause 4.4.11.11
func encodeRoutingIndicator(ri string) []byte {
	return append(swappedBCD(ri, 2), 0xff, 0xff)
}

// TS 102 221 clause 13.1
func dirRecord(aid []byte, label string) []byte {
	b := appendTLV(nil, application(15), aid)
	b = appendTLV(b, application(16), []byte(label))

	return appendTLV(nil, applicationCons(1), b)
}

// TCA eUICC Profile Package v3.4.1 section 9.9
var accessRules = [][]byte{
	h("8001019000800102A406830101950108800158A40683010A950108"),
	h("800101A40683010195010880015AA40683010A950108"),
	h("80015BA40683010A950108"),
	h("800101900080011A9700800140A40683010A950108"),
	h("800103A406830101950108800158A40683010A950108"),
	h("800111A40683010195010880014AA40683010A950108"),
	h("800103A406830101950108800158A40683010A950108840132A406830101950108"),
	h("800101A406830101950108800102A406830181950108800158A40683010A950108"),
	h("800101900080011AA406830101950108800140A40683010A950108"),
	h("800101900080015AA40683010A950108"),
	h("8001019000800118A40683010A9501088001429700"),
	h("800101A40683010195010880015A9700"),
	h("800113A406830101950108800148A40683010A950108"),
	h("80015EA40683010A950108"),
}

func recordFile(records [][]byte) (FCP, []byte, error) {
	size := 0
	for _, r := range records {
		size = max(size, len(r))
	}

	if size > maxRecordSize {
		return FCP{}, nil, fmt.Errorf("%w: %d bytes", ErrRecordTooLong, size)
	}

	var content []byte
	for _, r := range records {
		content = append(content, r...)
		content = append(content, bytes.Repeat([]byte{0xff}, size-len(r))...)
	}

	return FCP{FileDescriptor: []byte{0x42, 0x21, 0x00, byte(size)}, EFFileSize: encodeSize(len(content))}, content, nil
}

func encodeSize(n int) []byte {
	return slices.Clone(bytes.TrimLeft([]byte{byte(n >> 8), byte(n)}, "\x00"))
}

func tlvString(s string) []byte {
	return appendTLV(nil, ctx(0), []byte(s))
}

func h(s string) []byte {
	out := make([]byte, len(s)/2)

	for i := range out {
		out[i] = unhex(s[2*i])<<4 | unhex(s[2*i+1])
	}

	return out
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
