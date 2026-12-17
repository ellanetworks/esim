package rspasn1

// SGP.32 v1.3 section 2.11.2.1
const (
	ResultOK                         int64 = 0
	ResultICCIDOrAIDNotFound         int64 = 1
	ResultProfileNotInDisabledState  int64 = 2
	ResultProfileNotInEnabledState   int64 = 2
	ResultDisallowedByPolicy         int64 = 3
	ResultCatBusy                    int64 = 5
	ResultRollbackNotAvailable       int64 = 20
	ResultReturnFallbackProfile      int64 = 21
	ResultFallbackNotAllowed         int64 = 2
	ResultNoFallbackAttribute        int64 = 2
	ResultFallbackProfileEnabled     int64 = 3
	ResultInsufficientMemory         int64 = 1
	ResultAssociatedEimAlreadyExists int64 = 2
	ResultCIPKUnknown                int64 = 3
	ResultInvalidAssociationToken    int64 = 5
	ResultCounterValueOutOfRange     int64 = 6
	ResultCommandError               int64 = 7
	ResultEimNotFound                int64 = 1
	ResultLastEimDeleted             int64 = 2
	ResultUndefinedError             int64 = 127
)

// SGP.32 v1.3 section 2.11.2.1
const (
	ProfileInfoListErrorIncorrectInputValues int64 = 1
	ProfileInfoListErrorProfileChangeOngoing int64 = 11
	ProfileInfoListErrorUndefined            int64 = 127
)
