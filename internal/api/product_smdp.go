package api

import (
	_ "embed"
	"slices"

	"github.com/ellanetworks/esim/internal/db"
)

//go:embed openapi.yaml
var smdpOpenAPI []byte

var smdpReadPermissions = []Permission{PermReadProfileTypes, PermReadProfiles, PermReadES2PlusClients}

var smdpWritePermissions = []Permission{PermWriteProfileTypes, PermWriteProfiles, PermReadOrders}

func SMDP() *Product {
	return &Product{
		Permissions: map[db.Role][]Permission{
			db.RoleAdmin:          slices.Concat(smdpReadPermissions, smdpWritePermissions, []Permission{PermWriteES2PlusClients, PermReadProfileCodes}),
			db.RoleReadOnly:       smdpReadPermissions,
			db.RoleNetworkManager: slices.Concat(smdpReadPermissions, smdpWritePermissions),
		},
		Routes:  smdpRoutes,
		OpenAPI: smdpOpenAPI,
	}
}

func smdpRoutes(t *Toolkit) []Route {
	a := t.a

	return []Route{
		{"GET /api/v1/profile-types", PermReadProfileTypes, ListProfileTypes(a)},
		{"POST /api/v1/profile-types", PermWriteProfileTypes, CreateProfileType(a)},
		{"GET /api/v1/profile-types/{name}", PermReadProfileTypes, GetProfileType(a)},
		{"PUT /api/v1/profile-types/{name}", PermWriteProfileTypes, UpdateProfileType(a)},
		{"DELETE /api/v1/profile-types/{name}", PermWriteProfileTypes, DeleteProfileType(a)},

		{"GET /api/v1/profiles", PermReadProfiles, ListProfiles(a)},
		{"POST /api/v1/profiles", PermWriteProfiles, CreateProfile(a)},
		{"GET /api/v1/profiles/{iccid}", PermReadProfiles, GetProfile(a)},
		{"DELETE /api/v1/profiles/{iccid}", PermWriteProfiles, DeleteProfile(a)},
		{"GET /api/v1/profiles/{iccid}/codes", PermReadProfileCodes, GetProfileCodes(a)},
		{"GET /api/v1/profiles/{iccid}/order", PermReadProfiles, GetOrder(a)},
		{"GET /api/v1/profiles/{iccid}/order/activation-code", PermReadOrders, GetActivationCode(a)},
		{"POST /api/v1/profiles/{iccid}/order", PermWriteProfiles, CreateOrder(a)},
		{"DELETE /api/v1/profiles/{iccid}/order", PermWriteProfiles, CancelOrder(a)},
		{"GET /api/v1/profiles/{iccid}/es2plus-notifications", PermReadProfiles, ListES2PlusNotifications(a)},

		{"GET /api/v1/es2plus-clients", PermReadES2PlusClients, ListES2PlusClients(a)},
		{"POST /api/v1/es2plus-clients", PermWriteES2PlusClients, a.needsLogin(CreateES2PlusClient(a))},
		{"GET /api/v1/es2plus-clients/{name}", PermReadES2PlusClients, GetES2PlusClient(a)},
		{"PUT /api/v1/es2plus-clients/{name}", PermWriteES2PlusClients, a.needsLogin(UpdateES2PlusClient(a))},
		{"DELETE /api/v1/es2plus-clients/{name}", PermWriteES2PlusClients, a.needsLogin(DeleteES2PlusClient(a))},
	}
}
