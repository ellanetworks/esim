import { useState } from "react";
import { Box, Button, Link, MenuItem, TextField, Tooltip } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink, useSearchParams } from "react-router-dom";
import { ProfileStateChip } from "@/components/chips";
import PageHeader from "@/components/PageHeader";
import ProfileDialog from "@/components/ProfileDialog";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { listProfileTypes } from "@/queries/profile_types";
import {
  listProfiles,
  PROFILE_STATES,
  type Profile,
  type ProfileState,
  profileStateLabels,
} from "@/queries/profiles";
import { GRID_SX } from "@/utils/layout";
import { NO_PROFILE_WRITE } from "@/utils/reasons";

const ALL = "";

const columns: GridColDef<Profile>[] = [
  {
    field: "iccid",
    headerName: "ICCID",
    flex: 1,
    minWidth: 220,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/profiles/${encodeURIComponent(row.iccid)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.iccid}
      </Link>
    ),
  },
  { field: "imsi", headerName: "IMSI", width: 180 },
  {
    field: "profile_type",
    headerName: "Profile type",
    width: 180,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/profile-types/${encodeURIComponent(row.profile_type)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.profile_type}
      </Link>
    ),
  },
  {
    field: "state",
    headerName: "State",
    width: 140,
    renderCell: ({ row }) => <ProfileStateChip state={row.state} />,
  },
];

export default function EsimProfiles() {
  const auth = useAuth();
  const [creating, setCreating] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const profileType = searchParams.get("profile_type") ?? ALL;
  const stateParam = searchParams.get("state") ?? ALL;
  const state = PROFILE_STATES.includes(stateParam as ProfileState)
    ? (stateParam as ProfileState)
    : ALL;
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });
  const createReason = auth.can("profile:write") ? undefined : NO_PROFILE_WRITE;

  const profiles = useQuery({
    queryKey: ["profiles", pagination, profileType, state],
    queryFn: () =>
      listProfiles({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
        profileType: profileType || undefined,
        state: state || undefined,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = profiles;

  const types = useQuery({
    queryKey: ["profileTypes", "all"],
    queryFn: () => listProfileTypes({ perPage: 100 }),
  });
  const typeNames = (types.data?.items ?? []).map((t) => t.name);
  if (profileType !== ALL && !typeNames.includes(profileType)) {
    typeNames.push(profileType);
  }

  const filter = (key: "profile_type" | "state", value: string) => {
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
    <Box component="section" aria-labelledby="profiles-title">
      <PageHeader
        id="profiles-title"
        title="Profiles"
        count={data?.total_count}
        description="Subscriber profiles the SM-DP+ can download to eUICCs. Their keys and codes are stored encrypted, and the keys are never shown."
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
      <QueryAlert query={profiles} subject="profiles" />
      <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2, mb: 2 }}>
        <TextField
          select
          size="small"
          label="Profile type"
          value={profileType}
          onChange={(e) => filter("profile_type", e.target.value)}
          sx={{ minWidth: 240 }}
        >
          <MenuItem value={ALL}>All</MenuItem>
          {typeNames.map((name) => (
            <MenuItem key={name} value={name}>
              {name}
            </MenuItem>
          ))}
        </TextField>
        <TextField
          select
          size="small"
          label="State"
          value={state}
          onChange={(e) => filter("state", e.target.value)}
          sx={{ minWidth: 240 }}
        >
          <MenuItem value={ALL}>All</MenuItem>
          {PROFILE_STATES.map((s) => (
            <MenuItem key={s} value={s}>
              {profileStateLabels[s]}
            </MenuItem>
          ))}
        </TextField>
      </Box>
      <DataGrid
        aria-label="Profiles"
        rows={data?.items ?? []}
        columns={columns}
        getRowId={(row) => row.iccid}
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
      {creating && <ProfileDialog onClose={() => setCreating(false)} />}
    </Box>
  );
}
