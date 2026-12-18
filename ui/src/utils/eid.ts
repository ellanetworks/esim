export const EID_CHECK_DIGITS = "Invalid EID check digits";

export const validEIDCheckDigits = (eid: string) => BigInt(eid) % 97n === 1n;
