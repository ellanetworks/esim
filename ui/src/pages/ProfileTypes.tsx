import { useState } from "react";
import { Box, Button, Link, Tooltip } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import PageHeader from "@/components/PageHeader";
import { CreateProfileTypeDialog } from "@/components/ProfileTypeDialog";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import {
  applications,
  listProfileTypes,
  suciSchemeLabels,
  type ProfileType,
} from "@/queries/profile_types";
import { GRID_SX } from "@/utils/layout";
import { NO_PROFILE_TYPE_WRITE } from "@/utils/reasons";

const columns: GridColDef<ProfileType>[] = [
  {
    field: "name",
    headerName: "Name",
    flex: 1,
    minWidth: 200,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/profile-types/${encodeURIComponent(row.name)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.name}
      </Link>
    ),
  },
  {
    field: "profile_count",
    headerName: "Profiles",
    width: 120,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/profiles?profile_type=${encodeURIComponent(row.name)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.profile_count}
      </Link>
    ),
  },
  {
    field: "isim",
    headerName: "Applications",
    width: 160,
    valueGetter: (_value, row) => applications(row),
  },
  {
    field: "suci_protection_scheme",
    headerName: "SUCI protection",
    width: 200,
    valueGetter: (_value, row) => suciSchemeLabels[row.suci_protection_scheme],
  },
];

export default function ProfileTypes() {
  const auth = useAuth();
  const [creating, setCreating] = useState(false);
  const createReason = auth.can("profile_type:write")
    ? undefined
    : NO_PROFILE_TYPE_WRITE;
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });

  const types = useQuery({
    queryKey: ["profileTypes", pagination],
    queryFn: () =>
      listProfileTypes({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = types;

  return (
    <Box component="section" aria-labelledby="profile-types-title">
      <PageHeader
        id="profile-types-title"
        title="Profile Types"
        count={data?.total_count}
        description="Templates for the profiles the SM-DP+ generates: applications, PLMN lists, services and PIN policy. They hold no subscriber secrets."
        action={
          <Tooltip title={createReason ?? ""}>
            <span>
              <Button
                size="small"
                variant="contained"
                color="success"
                onClick={() => setCreating(true)}
                disabled={createReason !== undefined}
              >
                Create
              </Button>
            </span>
          </Tooltip>
        }
      />
      <QueryAlert query={types} subject="profile types" />
      <DataGrid
        aria-label="Profile types"
        rows={data?.items ?? []}
        columns={columns}
        getRowId={(row) => row.name}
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
      {creating && (
        <CreateProfileTypeDialog onClose={() => setCreating(false)} />
      )}
    </Box>
  );
}
