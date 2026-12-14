package bpp

import (
	"crypto/rand"
	"fmt"
	"io"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const ppkLength = 3 * KeyLength

// SGP.22 v2.5 section 2.5.3
type PPK struct {
	InitialMCV [KeyLength]byte
	ENC        [KeyLength]byte
	MAC        [KeyLength]byte
}

// SGP.22 v2.5 section 2.5.3
func NewPPK(r io.Reader) (*PPK, error) {
	if r == nil {
		r = rand.Reader
	}

	b := make([]byte, ppkLength)
	defer clear(b)

	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}

	return ParsePPK(b)
}

func ParsePPK(b []byte) (*PPK, error) {
	if len(b) != ppkLength {
		return nil, fmt.Errorf("%w: profile protection keys length %d", ErrInvalidKey, len(b))
	}

	k := &PPK{}
	copy(k.InitialMCV[:], b[:KeyLength])
	copy(k.ENC[:], b[KeyLength:2*KeyLength])
	copy(k.MAC[:], b[2*KeyLength:])

	return k, nil
}

func (k *PPK) Bytes() []byte {
	out := make([]byte, 0, ppkLength)
	out = append(out, k.InitialMCV[:]...)
	out = append(out, k.ENC[:]...)

	return append(out, k.MAC[:]...)
}

func (k *PPK) Zeroize() {
	clear(k.InitialMCV[:])
	clear(k.ENC[:])
	clear(k.MAC[:])
}

func (k *PPK) channel() (*Channel, error) {
	return NewChannel(k.ENC[:], k.MAC[:], k.InitialMCV[:])
}

// SGP.22 v2.5 section 5.5.4
func (k *PPK) replaceSessionKeys() ([]byte, error) {
	return (&rspasn1.ReplaceSessionKeysRequest{
		InitialMACChainingValue: k.InitialMCV[:], PPKENC: k.ENC[:], PPKCMAC: k.MAC[:],
	}).Encode()
}

func ppkFromRequest(der []byte) (*PPK, error) {
	r, err := rspasn1.DecodeReplaceSessionKeysRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBPP, err)
	}

	k := &PPK{}
	copy(k.InitialMCV[:], r.InitialMACChainingValue)
	copy(k.ENC[:], r.PPKENC)
	copy(k.MAC[:], r.PPKCMAC)

	return k, nil
}

// SGP.22 v2.5 section 2.5.3
func Protect(upp []byte, k *PPK) ([]byte, error) {
	ch, err := k.channel()
	if err != nil {
		return nil, err
	}

	segments, err := ch.Encrypt(TagProfileSegment, upp)
	if err != nil {
		return nil, err
	}

	var out []byte
	for _, s := range segments {
		out = append(out, s...)
	}

	return out, nil
}

// SGP.22 v2.5 section 2.5.3
func Unprotect(ppp []byte, k *PPK) ([]byte, error) {
	segments, err := splitSegments(ppp)
	if err != nil {
		return nil, err
	}

	return decryptProtected(segments, k)
}

func decryptProtected(segments [][]byte, k *PPK) ([]byte, error) {
	ch, err := k.channel()
	if err != nil {
		return nil, err
	}

	return ch.DecryptAll(segments, TagProfileSegment)
}

func splitSegments(ppp []byte) ([][]byte, error) {
	var out [][]byte

	for len(ppp) > 0 {
		n, err := segmentLength(ppp)
		if err != nil {
			return nil, err
		}

		out = append(out, ppp[:n])
		ppp = ppp[n:]
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty protected profile package", ErrSecurity)
	}

	return out, nil
}

func segmentLength(b []byte) (int, error) {
	if len(b) < 2 {
		return 0, fmt.Errorf("%w: segment too short", ErrSecurity)
	}

	var n, hdr int

	switch {
	case b[1] < shortFormLengthLimit:
		n, hdr = int(b[1]), 2
	case b[1] == lengthLongForm1 && len(b) >= 3:
		n, hdr = int(b[2]), 3
	case b[1] == lengthLongForm2 && len(b) >= 4:
		n, hdr = int(b[2])<<8|int(b[3]), 4
	default:
		return 0, fmt.Errorf("%w: invalid segment length", ErrSecurity)
	}

	if len(b) < hdr+n {
		return 0, fmt.Errorf("%w: truncated segment", ErrSecurity)
	}

	return hdr + n, nil
}
