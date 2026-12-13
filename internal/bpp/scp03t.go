package bpp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	TagProfileSegment = 0x86
	TagCommand        = 0x87
	TagMACOnly        = 0x88

	MaxSegmentSize        = 1020
	macLength             = 8
	segmentHeaderLength   = 4
	MaxMACOnlyPayload     = MaxSegmentSize - segmentHeaderLength - macLength
	MaxEncryptedPayload   = MaxMACOnlyPayload - 1
	paddingMarker         = 0x80
	lengthLongForm2       = 0x82
	lengthLongForm1       = 0x81
	shortFormLengthLimit  = 0x80
	oneByteLongFormLimit  = 0x100
	twoByteLongFormLimit  = 0x10000
	counterHighWordOffset = 8
)

var ErrSecurity = errors.New("bpp: SCP03t security error")

type Cipher interface {
	Encrypt(counterBlock, plaintext []byte) ([]byte, error)
	MAC(chainingValue, data []byte) ([]byte, error)
}

type softCipher struct {
	enc cipher.Block
	mac cipher.Block
	mcv [aes.BlockSize]byte
}

func (s *softCipher) Encrypt(counterBlock, plaintext []byte) ([]byte, error) {
	icv := make([]byte, aes.BlockSize)
	s.enc.Encrypt(icv, counterBlock)

	out := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(s.enc, icv).CryptBlocks(out, plaintext)

	return out, nil
}

func (s *softCipher) MAC(chainingValue, data []byte) ([]byte, error) {
	if chainingValue == nil {
		chainingValue = s.mcv[:]
	}

	input := make([]byte, 0, len(chainingValue)+len(data))
	input = append(input, chainingValue...)
	input = append(input, data...)

	full := cmac(s.mac, input)

	return full[:], nil
}

// SGP.02 v4.2 section 4.1.3.3
type Channel struct {
	cipher  Cipher
	enc     cipher.Block
	mcv     []byte
	counter uint64
}

// SGP.02 v4.2 section 4.1.3.3
func NewChannel(enc, mac, initialMCV []byte) (*Channel, error) {
	e, err := aes.NewCipher(enc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	m, err := aes.NewCipher(mac)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	if len(initialMCV) != aes.BlockSize {
		return nil, fmt.Errorf("%w: initial MAC chaining value length %d", ErrInvalidKey, len(initialMCV))
	}

	sc := &softCipher{enc: e, mac: m}
	copy(sc.mcv[:], initialMCV)

	return &Channel{cipher: sc, enc: e}, nil
}

func NewCipherChannel(c Cipher) *Channel {
	return &Channel{cipher: c}
}

func NewSessionChannel(k *SessionKeys) (*Channel, error) {
	return NewChannel(k.ENC[:], k.MAC[:], k.InitialMCV[:])
}

func (c *Channel) counterBlock() []byte {
	c.counter++

	block := make([]byte, aes.BlockSize)
	binary.BigEndian.PutUint64(block[counterHighWordOffset:], c.counter)

	return block
}

func (c *Channel) icv() []byte {
	block := c.counterBlock()
	c.enc.Encrypt(block, block)

	return block
}

func appendLength(dst []byte, n int) []byte {
	switch {
	case n < shortFormLengthLimit:
		return append(dst, byte(n))
	case n < oneByteLongFormLimit:
		return append(dst, lengthLongForm1, byte(n))
	default:
		return append(dst, lengthLongForm2, byte(n>>8), byte(n))
	}
}

func (c *Channel) mac(header, body []byte) ([]byte, error) {
	data := make([]byte, 0, len(header)+len(body))
	data = append(data, header...)
	data = append(data, body...)

	full, err := c.cipher.MAC(c.mcv, data)
	if err != nil {
		return nil, err
	}

	if len(full) != aes.BlockSize {
		return nil, fmt.Errorf("%w: a %d-byte C-MAC", ErrSecurity, len(full))
	}

	c.mcv = full

	return full, nil
}

func (c *Channel) seal(tag byte, body []byte) ([]byte, error) {
	header := appendLength([]byte{tag}, len(body)+macLength)

	full, err := c.mac(header, body)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(header)+len(body)+macLength)
	out = append(out, header...)
	out = append(out, body...)

	return append(out, full[:macLength]...), nil
}

// SGP.02 v4.2 section 4.1.3.3
func (c *Channel) EncryptSegment(tag byte, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxEncryptedPayload {
		return nil, fmt.Errorf("bpp: segment payload %d bytes, maximum %d", len(plaintext), MaxEncryptedPayload)
	}

	padded := make([]byte, len(plaintext), len(plaintext)+aes.BlockSize)
	copy(padded, plaintext)
	padded = append(padded, paddingMarker)

	for len(padded)%aes.BlockSize != 0 {
		padded = append(padded, 0)
	}

	encrypted, err := c.cipher.Encrypt(c.counterBlock(), padded)
	if err != nil {
		return nil, err
	}

	if len(encrypted) != len(padded) {
		return nil, fmt.Errorf("%w: %d bytes of ciphertext for %d bytes", ErrSecurity, len(encrypted), len(padded))
	}

	return c.seal(tag, encrypted)
}

// SGP.02 v4.2 section 4.1.3.3
func (c *Channel) MACSegment(tag byte, data []byte) ([]byte, error) {
	if len(data) > MaxMACOnlyPayload {
		return nil, fmt.Errorf("bpp: segment payload %d bytes, maximum %d", len(data), MaxMACOnlyPayload)
	}

	c.counter++

	return c.seal(tag, data)
}

// SGP.22 v2.5 section 2.5.3
func (c *Channel) Encrypt(tag byte, data []byte) ([][]byte, error) {
	return split(data, MaxEncryptedPayload, func(chunk []byte) ([]byte, error) { return c.EncryptSegment(tag, chunk) })
}

// SGP.22 v2.5 section 2.5.4
func (c *Channel) MAC(tag byte, data []byte) ([][]byte, error) {
	return split(data, MaxMACOnlyPayload, func(chunk []byte) ([]byte, error) { return c.MACSegment(tag, chunk) })
}

func split(data []byte, size int, f func([]byte) ([]byte, error)) ([][]byte, error) {
	var out [][]byte

	for first := true; first || len(data) > 0; first = false {
		n := min(size, len(data))

		s, err := f(data[:n])
		if err != nil {
			return nil, err
		}

		out = append(out, s)
		data = data[n:]
	}

	return out, nil
}

func parseSegment(segment []byte) (tag byte, header, body []byte, err error) {
	if len(segment) < 2 {
		return 0, nil, nil, fmt.Errorf("%w: segment too short", ErrSecurity)
	}

	tag = segment[0]
	rest := segment[1:]

	var n, hdr int

	switch {
	case rest[0] < shortFormLengthLimit:
		n, hdr = int(rest[0]), 1
	case rest[0] == lengthLongForm1 && len(rest) >= 2:
		n, hdr = int(rest[1]), 2
	case rest[0] == lengthLongForm2 && len(rest) >= 3:
		n, hdr = int(rest[1])<<8|int(rest[2]), 3
	default:
		return 0, nil, nil, fmt.Errorf("%w: invalid segment length", ErrSecurity)
	}

	if len(rest) != hdr+n || n < macLength {
		return 0, nil, nil, fmt.Errorf("%w: segment length mismatch", ErrSecurity)
	}

	return tag, segment[:1+hdr], rest[hdr:], nil
}

func (c *Channel) verify(segment []byte, wantTag byte) ([]byte, error) {
	tag, header, body, err := parseSegment(segment)
	if err != nil {
		return nil, err
	}

	if tag != wantTag {
		return nil, fmt.Errorf("%w: segment tag %02X, want %02X", ErrSecurity, tag, wantTag)
	}

	data, mac := body[:len(body)-macLength], body[len(body)-macLength:]

	full, err := c.mac(header, data)
	if err != nil {
		return nil, err
	}

	if subtle.ConstantTimeCompare(full[:macLength], mac) != 1 {
		return nil, fmt.Errorf("%w: C-MAC mismatch", ErrSecurity)
	}

	return data, nil
}

// SGP.02 v4.2 section 4.1.3.3
func (c *Channel) DecryptSegment(segment []byte, tag byte) ([]byte, error) {
	data, err := c.verify(segment, tag)
	if err != nil {
		return nil, err
	}

	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: ciphertext length %d", ErrSecurity, len(data))
	}

	if c.enc == nil {
		return nil, fmt.Errorf("%w: the channel cannot decrypt", ErrSecurity)
	}

	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(c.enc, c.icv()).CryptBlocks(plain, data)

	i := bytes.LastIndexByte(plain, paddingMarker)
	if i < 0 || i < len(plain)-aes.BlockSize || !allZero(plain[i+1:]) {
		return nil, fmt.Errorf("%w: invalid padding", ErrSecurity)
	}

	return plain[:i], nil
}

// SGP.02 v4.2 section 4.1.3.3
func (c *Channel) VerifySegment(segment []byte, tag byte) ([]byte, error) {
	data, err := c.verify(segment, tag)
	if err != nil {
		return nil, err
	}

	c.counter++

	return append([]byte{}, data...), nil
}

func (c *Channel) DecryptAll(segments [][]byte, tag byte) ([]byte, error) {
	var out []byte

	for _, s := range segments {
		p, err := c.DecryptSegment(s, tag)
		if err != nil {
			return nil, err
		}

		out = append(out, p...)
	}

	return out, nil
}

func (c *Channel) VerifyAll(segments [][]byte, tag byte) ([]byte, error) {
	var out []byte

	for _, s := range segments {
		p, err := c.VerifySegment(s, tag)
		if err != nil {
			return nil, err
		}

		out = append(out, p...)
	}

	return out, nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}

	return true
}
