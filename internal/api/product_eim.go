package api

import (
	"context"
	"crypto"
	_ "embed"
	"slices"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

//go:embed openapi_eim.yaml
var eimOpenAPI []byte

const (
	PermReadEUICCs       Permission = "euicc:read"
	PermWriteEUICCs      Permission = "euicc:write"
	PermQueuePSMOs       Permission = "euicc:psmo"
	PermQueueECOs        Permission = "euicc:eco"
	PermReadEimPackages  Permission = "eim_package:read"
	PermReadEIMIdentity  Permission = "eim:read"
	PermExportConfigData Permission = "eim:config_data"
	PermQueueDownloads   Permission = "euicc:download"
	PermCancelPackages   Permission = "eim_package:cancel"
)

var eimReadPermissions = []Permission{PermReadEUICCs, PermReadEimPackages, PermReadEIMIdentity, PermExportConfigData}

var eimWritePermissions = []Permission{PermWriteEUICCs, PermQueuePSMOs, PermQueueDownloads, PermCancelPackages}

type EIMCore interface {
	Register(ctx context.Context, r eim.Registration) error
	QueuePSMOs(ctx context.Context, eid string, psmos []rspasn1.Psmo, createdBy string) (db.EimPackage, error)
	QueueECOs(ctx context.Context, eid string, ecos []rspasn1.Eco, createdBy string) (db.EimPackage, error)
	QueueDownload(ctx context.Context, eid string, r eim.DownloadRequest, createdBy string) (db.EimPackage, error)
	Cancel(ctx context.Context, id int64) error
}

type EIMStore interface {
	GetManagedEUICC(ctx context.Context, eid string) (db.ManagedEUICC, error)
	ListManagedEUICCPage(ctx context.Context, f db.ManagedEUICCFilter, page, perPage int) ([]db.ManagedEUICC, int, error)
	DeleteIdleManagedEUICC(ctx context.Context, eid string) error
	GetEimPackage(ctx context.Context, id int64) (db.EimPackage, error)
	ListEimPackagePage(ctx context.Context, f db.EimPackageFilter, page, perPage int) ([]db.EimPackage, int, error)
	ListEimResults(ctx context.Context, packageID int64) ([]db.EimResult, error)
	ListEimPackages(ctx context.Context, eid string, states ...db.EimPackageState) ([]db.EimPackage, error)
	GetEimProfiles(ctx context.Context, eid string) (db.EimProfileInventory, error)
}

type EIMConfig struct {
	Core         EIMCore
	Store        EIMStore
	Identity     config.EIM
	ESipaAddress string
	PublicKey    crypto.PublicKey
}

func EIM(c EIMConfig) *Product {
	return &Product{
		Permissions: map[db.Role][]Permission{
			db.RoleAdmin:          slices.Concat(eimReadPermissions, eimWritePermissions, []Permission{PermQueueECOs}),
			db.RoleReadOnly:       eimReadPermissions,
			db.RoleNetworkManager: slices.Concat(eimReadPermissions, eimWritePermissions),
		},
		Routes:  func(t *Toolkit) []Route { return eimRoutes(t, c) },
		OpenAPI: eimOpenAPI,
		Status:  eimStatus,
	}
}

func eimRoutes(t *Toolkit, c EIMConfig) []Route {
	h := &eimHandlers{t: t, c: c}

	return []Route{
		{"GET /api/v1/euiccs", PermReadEUICCs, h.listEUICCs()},
		{"POST /api/v1/euiccs", PermWriteEUICCs, h.registerEUICC()},
		{"GET /api/v1/euiccs/{eid}", PermReadEUICCs, h.getEUICC()},
		{"DELETE /api/v1/euiccs/{eid}", PermWriteEUICCs, h.deleteEUICC()},
		{"GET /api/v1/euiccs/{eid}/profiles", PermReadEUICCs, h.getEUICCProfiles()},
		{"POST /api/v1/euiccs/{eid}/psmos", PermQueuePSMOs, h.queuePSMOs()},
		{"POST /api/v1/euiccs/{eid}/ecos", PermQueueECOs, h.queueECOs()},
		{"POST /api/v1/euiccs/{eid}/downloads", PermQueueDownloads, h.queueDownload()},

		{"GET /api/v1/packages", PermReadEimPackages, h.listPackages()},
		{"GET /api/v1/packages/{id}", PermReadEimPackages, h.getPackage()},
		{"POST /api/v1/packages/{id}/cancel", PermCancelPackages, h.cancelPackage()},

		{"GET /api/v1/eim", PermReadEIMIdentity, h.getIdentity()},
		{"POST /api/v1/eim/configuration-data", PermExportConfigData, h.exportConfigData()},
	}
}

type eimHandlers struct {
	t *Toolkit
	c EIMConfig
}
