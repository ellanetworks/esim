package rspasn1

import "testing"

func TestValidEID(t *testing.T) {
	for eid, want := range map[string]bool{
		"89001012012341234012345678901224":  true,
		"89001567010203040506070809101152":  true,
		"89044011112233441122334411223321":  true,
		"00909231222999923581290365443008":  true,
		"89001012012341234012345678901225":  false,
		"8900101201234123401234567890122":   false,
		"890010120123412340123456789012240": false,
		"8900101201234123401234567890122a":  false,
	} {
		if got := ValidEID(eid); got != want {
			t.Errorf("ValidEID(%q) = %v", eid, got)
		}
	}
}
