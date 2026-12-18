import { useState } from "react";
import { Box, Link, MenuItem, TextField } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import { EimPackageStateChip } from "@/components/chips";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import {
  EIM_PACKAGE_KINDS,
  EIM_PACKAGE_STATES,
  eidError,
  eimPackageKindLabels,
  eimPackageStateLabels,
  listEimPackages,
  type EimPackage,
  type EimPackageKind,
  type EimPackageState,
} from "@/queries/eim";
import { formatTimestamp } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";

const ALL = "";

const columns: GridColDef<EimPackage>[] = [
  {
    field: "id",
    headerName: "Package",
    width: 110,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/packages/${row.id}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.id}
      </Link>
    ),
  },
  {
    field: "eid",
    headerName: "EID",
    flex: 1,
    minWidth: 300,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/euiccs/${encodeURIComponent(row.eid)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.eid}
      </Link>
    ),
  },
  {
    field: "kind",
    headerName: "Kind",
    width: 140,
    valueGetter: (_value, row) => eimPackageKindLabels[row.kind] ?? row.kind,
  },
  {
    field: "state",
    headerName: "State",
    width: 130,
    renderCell: ({ row }) => <EimPackageStateChip state={row.state} />,
  },
  {
    field: "counter_value",
    headerName: "Counter value",
    width: 130,
    valueGetter: (_value, row) => row.counter_value ?? "—",
  },
  { field: "deliveries", headerName: "Deliveries", width: 110 },
  { field: "created_by", headerName: "Created by", width: 200 },
  {
    field: "created_at",
    headerName: "Created",
    width: 190,
    valueGetter: (_value, row) => formatTimestamp(row.created_at),
  },
];

const pick = <T extends string>(list: readonly T[], value: string | null) =>
  list.includes(value as T) ? (value as T) : ALL;

export default function EimPackages() {
  const [searchParams, setSearchParams] = useSearchParams();
  const state = pick<EimPackageState>(
    EIM_PACKAGE_STATES,
    searchParams.get("state"),
  );
  const kind = pick<EimPackageKind>(
    EIM_PACKAGE_KINDS,
    searchParams.get("kind"),
  );
  const eid = searchParams.get("eid") ?? "";
  const eidProblem = eid === "" ? undefined : eidError(eid);
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });

  const filters = {
    state: state || undefined,
    kind: kind || undefined,
    eid: eid !== "" && eidProblem === undefined ? eid : undefined,
  };

  const packages = useQuery({
    queryKey: ["eimPackages", "list", pagination, filters],
    queryFn: () =>
      listEimPackages({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
        ...filters,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = packages;

  const filter = (key: "state" | "kind" | "eid", value: string) => {
    setPagination((p) => ({ ...p, page: 0 }));
    setSearchParams(
      (params) => {
        if (value === ALL) params.delete(key);
        else params.set(key, value);
        return params;
      },
      { replace: true },
    );
  };

  return (
    <Box component="section" aria-labelledby="packages-title">
      <PageHeader
        id="packages-title"
        title="Packages"
        count={data?.total_count}
        description="The eIM Packages queued for the eUICCs, the newest first. The IPA retrieves them, and returns a result the eIM verifies."
      />
      <QueryAlert query={packages} subject="packages" />
      <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2, mb: 2 }}>
        <TextField
          select
          size="small"
          label="State"
          value={state}
          onChange={(e) => filter("state", e.target.value)}
          sx={{ minWidth: 200 }}
        >
          <MenuItem value={ALL}>All</MenuItem>
          {EIM_PACKAGE_STATES.map((s) => (
            <MenuItem key={s} value={s}>
              {eimPackageStateLabels[s]}
            </MenuItem>
          ))}
        </TextField>
        <TextField
          select
          size="small"
          label="Kind"
          value={kind}
          onChange={(e) => filter("kind", e.target.value)}
          sx={{ minWidth: 200 }}
        >
          <MenuItem value={ALL}>All</MenuItem>
          {EIM_PACKAGE_KINDS.map((k) => (
            <MenuItem key={k} value={k}>
              {eimPackageKindLabels[k]}
            </MenuItem>
          ))}
        </TextField>
        <TextField
          size="small"
          label="EID"
          value={eid}
          onChange={(e) => filter("eid", e.target.value.trim())}
          error={eidProblem !== undefined}
          helperText={eidProblem}
          sx={{ minWidth: 340 }}
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />
      </Box>
      <DataGrid
        aria-label="Packages"
        rows={data?.items ?? []}
        columns={columns}
        loading={isFetching && !data}
        paginationMode="server"
        rowCount={data?.total_count ?? 0}
        paginationModel={pagination}
        onPaginationModelChange={setPagination}
        pageSizeOptions={[25, 50]}
        disableColumnMenu
        disableColumnSorting
        disableRowSelectionOnClick
        disableVirtualization
        autoHeight
        sx={GRID_SX}
      />
    </Box>
  );
}
