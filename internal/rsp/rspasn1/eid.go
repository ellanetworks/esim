package rspasn1

// SGP.22 v3.1 section 4.3.1
func ValidEID(eid string) bool {
	if len(eid) != 32 {
		return false
	}

	rem := 0

	for _, c := range eid {
		if c < '0' || c > '9' {
			return false
		}

		rem = (rem*10 + int(c-'0')) % 97
	}

	return rem == 1
}
