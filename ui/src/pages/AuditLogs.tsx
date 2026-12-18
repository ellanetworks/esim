import { useMemo, useState } from "react";
import {
  Alert,
  Box,
  Link,
  MenuItem,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { DataGrid, type GridColDef } from "@mui/x-data-grid";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useUserActive } from "@/hooks/useUserActive";
import { Link as RouterLink } from "react-router-dom";
import EditDialog from "@/components/EditDialog";
import ActionButton from "@/components/ActionButton";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import TimeRangePicker, {
  AUDIT_RANGES,
  timeRangeFilter,
  timeRangeParams,
} from "@/components/TimeRangePicker";
import { useAuth } from "@/contexts/AuthContext";
import { useSnackbar } from "@/contexts/SnackbarContext";
import { useFilteredPagination } from "@/hooks/useFilteredPagination";
import { useSearchParamState } from "@/hooks/useSearchParamState";
import { useTimeRangeSearchParams } from "@/hooks/useTimeRangeSearchParams";
import {
  getAuditLogRetentionPolicy,
  listAuditLogs,
  updateAuditLogRetentionPolicy,
  type AuditLog,
} from "@/queries/audit_logs";
import { listUsers } from "@/queries/users";
import { formatDateTime } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";
import { APP_TITLE } from "@/utils/app";

export const MIN_RETENTION_DAYS = 1;
export const MAX_RETENTION_DAYS = 3650;

export const NO_RETENTION_WRITE =
  "Your role cannot change the retention policy.";

const EMPTY = "—";

const columns = (linkUsers: boolean): GridColDef<AuditLog>[] => [
  {
    field: "timestamp",
    headerName: "Timestamp",
    width: 180,
    valueFormatter: (value: string) => formatDateTime(value, { seconds: true }),
  },
  {
    field: "user",
    headerName: "User",
    flex: 1,
    minWidth: 120,
    renderCell: ({ row }) =>
      linkUsers && row.user.includes("@") ? (
        <Link
          component={RouterLink}
          to={`/users/${encodeURIComponent(row.user)}`}
          variant="body2"
          sx={{ color: "link", textDecoration: "underline" }}
        >
          {row.user}
        </Link>
      ) : (
        row.user || EMPTY
      ),
  },
  { field: "action", headerName: "Action", flex: 1, minWidth: 120 },
  {
    field: "ip",
    headerName: "IP Address",
    flex: 1,
    minWidth: 130,
    valueFormatter: (value: string) => value || EMPTY,
  },
  {
    field: "details",
    headerName: "Details",
    flex: 2,
    minWidth: 150,
    renderCell: ({ row }) => (
      <Tooltip title={row.details} enterDelay={500} placement="top-start">
        <Box
          sx={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {row.details || EMPTY}
        </Box>
      </Tooltip>
    ),
  },
];

export default function AuditLogs() {
  const auth = useAuth();
  const canListUsers = auth.can("user:admin");
  const gridColumns = useMemo(() => columns(canListUsers), [canListUsers]);
  const [editing, setEditing] = useState(false);
  const [timeRange, setTimeRange] = useTimeRangeSearchParams({
    defaultPreset: "7d",
  });
  const timeFilter = useMemo(() => timeRangeFilter(timeRange), [timeRange]);
  const [user, setUser] = useSearchParamState("user");
  const [action, setAction] = useSearchParamState("action");
  const queryFilters = useMemo(
    () => ({ user, action, ...timeFilter }),
    [user, action, timeFilter],
  );
  const [pagination, setPagination] = useFilteredPagination(queryFilters);
  const editReason = auth.can("audit_logs:set_retention")
    ? undefined
    : NO_RETENTION_WRITE;

  const retention = useQuery({
    queryKey: ["auditLogRetention"],
    queryFn: getAuditLogRetentionPolicy,
  });

  const users = useQuery({
    queryKey: ["users", "all"],
    queryFn: () => listUsers({ perPage: 100 }),
    enabled: canListUsers,
  });
  const emails = (users.data?.items ?? []).map((u) => u.email);
  if (user && !emails.includes(user)) emails.unshift(user);

  const active = useUserActive();
  const logs = useQuery({
    queryKey: ["auditLogs", pagination, queryFilters],
    queryFn: () =>
      listAuditLogs({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
        user: user || undefined,
        action: action || undefined,
        ...timeRangeParams(timeFilter, { ranges: AUDIT_RANGES }),
      }),
    placeholderData: (prev) => prev,
    refetchInterval: active ? 5000 : false,
  });
  const { data, isFetching } = logs;

  return (
    <Box component="section" aria-labelledby="audit-logs-title">
      <PageHeader
        id="audit-logs-title"
        title="Audit Logs"
        description={`Review security-relevant actions performed in ${APP_TITLE}. The audit log records who did what and when.`}
      />
      <QueryAlert query={logs} subject="audit logs" />
      <Box
        sx={{
          display: "flex",
          flexWrap: "wrap",
          gap: 2,
          mb: 2,
          alignItems: "center",
        }}
      >
        <TimeRangePicker
          value={timeRange}
          onChange={setTimeRange}
          ranges={AUDIT_RANGES}
        />
        {canListUsers ? (
          <TextField
            select
            size="small"
            label="User"
            value={user}
            onChange={(e) => setUser(e.target.value)}
            sx={{ minWidth: 200 }}
          >
            <MenuItem value="">All users</MenuItem>
            {emails.map((email) => (
              <MenuItem key={email} value={email}>
                {email}
              </MenuItem>
            ))}
          </TextField>
        ) : (
          <TextField
            size="small"
            label="User"
            value={user}
            onChange={(e) => setUser(e.target.value)}
            placeholder="e.g. admin@example.com"
            sx={{ minWidth: 200 }}
          />
        )}
        <TextField
          size="small"
          label="Action"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="e.g. create_profile"
          sx={{ minWidth: 200 }}
        />
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1,
            ml: { sm: "auto" },
          }}
        >
          <Typography variant="body2" color="textSecondary">
            Retention: <strong>{retention.data?.days ?? "…"}</strong> days
          </Typography>
          <ActionButton
            size="small"
            variant="contained"
            color="success"
            aria-label="Edit audit log retention"
            reason={editReason}
            onClick={() => setEditing(true)}
            disabled={!retention.data}
          >
            Edit
          </ActionButton>
        </Box>
      </Box>
      <DataGrid
        aria-label="Audit logs"
        rows={data?.items ?? []}
        columns={gridColumns}
        getRowId={(row) => row.id}
        loading={isFetching && !data}
        paginationMode="server"
        rowCount={data?.total_count ?? 0}
        paginationModel={pagination}
        onPaginationModelChange={setPagination}
        pageSizeOptions={[25, 50, 100]}
        disableColumnMenu
        disableColumnSorting
        disableRowSelectionOnClick
        disableVirtualization
        autoHeight
        sx={GRID_SX}
      />
      {editing && retention.data && (
        <RetentionDialog
          days={retention.data.days}
          onClose={() => setEditing(false)}
        />
      )}
    </Box>
  );
}

function RetentionDialog({
  days: initialDays,
  onClose,
}: {
  days: number;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [value, setValue] = useState(String(initialDays));
  const days = Number(value);
  const valid =
    /^\d+$/.test(value) &&
    days >= MIN_RETENTION_DAYS &&
    days <= MAX_RETENTION_DAYS;

  const mutation = useMutation({
    mutationFn: () => updateAuditLogRetentionPolicy(days),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["auditLogRetention"] });
      showSnackbar("Retention policy updated successfully.", "success");
      onClose();
    },
  });

  return (
    <EditDialog
      title="Edit Audit Log Retention Policy"
      valid={valid && days !== initialDays}
      pending={mutation.isPending}
      error={mutation.error}
      onSubmit={() => mutation.mutate()}
      onClose={onClose}
      failure="Could not update the audit log retention policy"
    >
      {valid && days < initialDays && (
        <Alert severity="warning">
          Logs older than {days} day{days === 1 ? "" : "s"} will be deleted.
        </Alert>
      )}
      <TextField
        label="Days"
        type="number"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        error={value !== "" && !valid}
        helperText={`${MIN_RETENTION_DAYS} to ${MAX_RETENTION_DAYS} days`}
        slotProps={{
          htmlInput: { min: MIN_RETENTION_DAYS, max: MAX_RETENTION_DAYS },
        }}
        required
        autoFocus
      />
    </EditDialog>
  );
}
