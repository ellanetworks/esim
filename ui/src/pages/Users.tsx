import { useState } from "react";
import { Box, Button, Link } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import SectionHeader from "@/components/SectionHeader";
import SessionSettingsDialog from "@/components/SessionSettingsDialog";
import SettingsTable from "@/components/SettingsTable";
import { signInMethods } from "@/components/UserCards";
import { CreateUserDialog } from "@/components/UserDialogs";
import { useAuth } from "@/contexts/AuthContext";
import { getOIDC, roleFromGroups, type OIDCSettings } from "@/queries/oidc";
import { getSessionSettings } from "@/queries/sessions";
import { listUsers, roleLabels, type User } from "@/queries/users";
import { describeDuration } from "@/utils/durations";
import { GRID_SX } from "@/utils/layout";

const roleSource = (user: User, oidc?: OIDCSettings) => {
  if (roleFromGroups(user, oidc)) return " (from groups)";
  return "";
};

const columns = (oidc?: OIDCSettings): GridColDef<User>[] => [
  {
    field: "email",
    headerName: "Email",
    flex: 1,
    minWidth: 220,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/users/${encodeURIComponent(row.email)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.email}
      </Link>
    ),
  },
  {
    field: "role_id",
    headerName: "Role",
    width: 240,
    valueGetter: (_value, row) =>
      roleLabels[row.role_id] + roleSource(row, oidc),
  },
  {
    field: "sign_in",
    headerName: "Sign-in",
    flex: 1,
    minWidth: 280,
    valueGetter: (_value, row) =>
      signInMethods(row).join(", ") || "Single sign-on, not linked yet",
  },
];

export default function Users() {
  const auth = useAuth();
  const [creating, setCreating] = useState(false);
  const [editingSessions, setEditingSessions] = useState(false);
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });

  const users = useQuery({
    queryKey: ["users", pagination],
    queryFn: () =>
      listUsers({ page: pagination.page + 1, perPage: pagination.pageSize }),
    placeholderData: (prev) => prev,
  });
  const oidc = useQuery({ queryKey: ["oidc"], queryFn: getOIDC });
  const sessions = useQuery({
    queryKey: ["sessionSettings"],
    queryFn: getSessionSettings,
    enabled: auth.can("session_settings:read"),
  });
  const { data, isFetching } = users;

  return (
    <Box component="section" aria-labelledby="users-title">
      <PageHeader
        id="users-title"
        title="Users"
        count={data?.total_count}
        description="The people and programs that use the UI and the API, and what each role may do."
        action={
          <Button
            size="small"
            variant="contained"
            color="success"
            onClick={() => setCreating(true)}
          >
            Create
          </Button>
        }
      />
      <QueryAlert query={users} subject="users" />
      <DataGrid
        aria-label="Users"
        rows={data?.items ?? []}
        columns={columns(oidc.data)}
        getRowId={(row) => row.email}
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
      {auth.can("session_settings:read") && (
        <Box
          component="section"
          aria-labelledby="sessions-title"
          sx={{ mt: 4 }}
        >
          <SectionHeader
            id="sessions-title"
            title="Sessions"
            action={
              <ActionButton
                size="small"
                variant="contained"
                color="success"
                disabled={!sessions.data}
                reason={
                  auth.can("session_settings:update")
                    ? undefined
                    : "Your role cannot change the session settings."
                }
                aria-label="Edit session settings"
                onClick={() => setEditingSessions(true)}
              >
                Edit
              </ActionButton>
            }
          />
          <QueryAlert query={sessions} subject="the session settings" />
          <SettingsTable
            label="Sessions"
            loading={sessions.isPending}
            rows={[
              {
                label: "Password session lifetime",
                help: "After this, users who logged in with a password log in again.",
                value:
                  sessions.data &&
                  describeDuration(
                    sessions.data.password_session_lifetime_seconds,
                  ),
              },
              {
                label: "Idle timeout",
                help: "After this long without activity, users log in again, whatever their sign-in method.",
                value:
                  sessions.data &&
                  describeDuration(sessions.data.idle_timeout_seconds),
              },
            ]}
          />
        </Box>
      )}
      {creating && <CreateUserDialog onClose={() => setCreating(false)} />}
      {editingSessions && sessions.data && (
        <SessionSettingsDialog
          settings={sessions.data}
          onClose={() => setEditingSessions(false)}
        />
      )}
    </Box>
  );
}
