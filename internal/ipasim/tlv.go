package ipasim

import (
	"errors"
)

var errMalformedTag = errors.New("ipasim: malformed tag")

func readTag(b []byte) (uint32, int, error) {
	if len(b) == 0 {
		return 0, 0, errMalformedTag
	}

	tag, n := uint32(b[0]), 1
	if b[0]&0x1F != 0x1F {
		return tag, n, nil
	}

	for {
		if n >= len(b) || n > 3 {
			return 0, 0, errMalformedTag
		}

		tag = tag<<8 | uint32(b[n])
		n++

		if b[n-1]&0x80 == 0 {
			return tag, n, nil
		}
	}
}

func tagList(b []byte) ([]uint32, error) {
	var out []uint32

	for len(b) > 0 {
		tag, n, err := readTag(b)
		if err != nil {
			return nil, err
		}

		out = append(out, tag)
		b = b[n:]
	}

	return out, nil
}
