package eim

import "github.com/ellanetworks/esim/internal/es9client"

type Function string

const (
	FunctionInitiateAuthentication Function = "InitiateAuthentication"
	FunctionAuthenticateClient     Function = "AuthenticateClient"
	FunctionGetBoundProfilePackage Function = "GetBoundProfilePackage"
	FunctionCancelSession          Function = "CancelSession"
	FunctionHandleNotification     Function = "HandleNotification"
)

const (
	codeUndefined              int64 = 127
	codeTransactionIDUnknown   int64 = 10
	codeGBPPTransactionUnknown int64 = 95
)

type Status struct {
	Subject string
	Reason  string
}

type RelayedStatus struct {
	Subject string
	Reason  string
	Message string
}

var undefinedStatus = Status{Subject: "8", Reason: "4.2"}

// SGP.32 v1.3 section 6.3.2.1
// SGP.32 v1.3 section 6.3.2.2
// SGP.32 v1.3 section 6.3.2.3
// SGP.32 v1.3 section 6.3.2.5
var esipaStatuses = map[Function]map[int64]Status{
	FunctionInitiateAuthentication: {
		1: {"8.8.1", "3.8"}, 2: {"8.8.3", "3.1"}, 3: {"8.8.2", "3.1"}, 50: {"8.8.1", "3.10"}, 51: {"8.8", "3.10"},
		52: {"8.31.2", "3.10"},
	},
	FunctionAuthenticateClient: {
		1: {"8.1.2", "6.1"}, 2: {"8.1.2", "6.3"}, 3: {"8.1.3", "6.1"}, 4: {"8.1.3", "6.3"}, 5: {"8.1", "6.1"}, 6: {"8.2.6", "3.8"},
		7: {"8.1.1", "3.8"}, 8: {"8.2.5", "4.3"}, 9: {"8.11.1", "3.9"}, 10: {"8.10.1", "3.9"}, 11: {"8.1", "4.8"}, 18: {"8.8.5", "4.10"},
		50: {"8.2.8", "1.2"},
	},
	FunctionGetBoundProfilePackage: {
		1: {"8.1", "6.1"}, 2: {"8.2.7", "2.2"}, 3: {"8.2.7", "3.8"}, 4: {"8.2.7", "6.4"}, 5: {"8.2", "3.7"}, 50: {"8.2.9", "3.11"},
		95: {"8.10.1", "3.9"},
	},
	FunctionCancelSession: {
		1: {"8.10.1", "3.9"}, 2: {"8.1", "6.1"},
	},
}

func ESipaStatus(f Function, code int64) Status {
	if s, ok := esipaStatuses[f][code]; ok {
		return s
	}

	return undefinedStatus
}

func ESipaCode(f Function, s Status) int64 {
	for code, st := range esipaStatuses[f] {
		if st == s {
			return code
		}
	}

	return codeUndefined
}

// SGP.32 v1.3 section 5.14.1
// SGP.32 v1.3 section 5.14.2
// SGP.32 v1.3 section 5.14.3
// SGP.32 v1.3 section 5.14.8
func relayedStatus(failure *es9client.Failure) *RelayedStatus {
	if failure == nil || failure.HTTP != 0 || failure.Subject == "" {
		return nil
	}

	return &RelayedStatus{Subject: failure.Subject, Reason: failure.Reason, Message: failure.Message}
}

func relayCode(f Function, failure *es9client.Failure) int64 {
	switch {
	case failure.HTTP != 0:
		return codeUndefined
	case failure.Subject != "":
		return ESipaCode(f, Status{Subject: failure.Subject, Reason: failure.Reason})
	case failure.Code == 0:
		return codeUndefined
	}

	return failure.Code
}
