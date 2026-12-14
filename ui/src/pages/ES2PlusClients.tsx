import { useState } from "react";
import { Box, Stack } from "@mui/material";
import { Delete as DeleteIcon, Edit as EditIcon } from "@mui/icons-material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import ActionButton from "@/components/ActionButton";
import ConfirmDialog from "@/components/ConfirmDialog";
import ES2PlusClientDialog from "@/components/ES2PlusClientDialog";
import IconAction from "@/components/IconAction";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import {
  deleteES2PlusClient,
  listES2PlusClients,
  type ES2PlusClient,
} from "@/queries/es2plus_clients";
import { formatTimestamp } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";
import { NO_ES2PLUS_CLIENT_WRITE } from "@/utils/reasons";

type Editing =
  | { kind: "create" }
  | { kind: "edit"; client: ES2PlusClient }
  | { kind: "delete"; client: ES2PlusClient };

const columns = (
  reason: string | undefined,
  onEdit: (client: ES2PlusClient) => void,
  onDelete: (client: ES2PlusClient) => void,
): GridColDef<ES2PlusClient>[] => [
  { field: "name", headerName: "Name", flex: 1, minWidth: 160 },
  {
    field: "function_requester_identifier",
    headerName: "Function requester identifier",
    flex: 1,
    minWidth: 220,
  },
  {
    field: "notification_url",
    headerName: "Notification URL",
    flex: 1,
    minWidth: 220,
    valueGetter: (_value, row) => row.notification_url || "—",
  },
  {
    field: "trust_anchor_subject",
    headerName: "Trust anchor",
    flex: 1,
    minWidth: 200,
    valueGetter: (_value, row) => row.trust_anchor_subject || "—",
  },
  {
    field: "trust_anchor_expires_at",
    headerName: "Trust anchor expires",
    width: 190,
    valueGetter: (_value, row) =>
      row.trust_anchor_expires_at
        ? formatTimestamp(row.trust_anchor_expires_at)
        : "—",
  },
  {
    field: "actions",
    headerName: "Actions",
    width: 110,
    align: "right",
    headerAlign: "right",
    renderCell: ({ row }) => (
      <Stack
        direction="row"
        spacing={0.5}
        sx={{ justifyContent: "end", alignItems: "center", height: "100%" }}
      >
        <IconAction
          size="small"
          label={`Edit ${row.name}`}
          reason={reason}
          onClick={() => onEdit(row)}
        >
          <EditIcon fontSize="small" color={reason ? "disabled" : "primary"} />
        </IconAction>
        <IconAction
          size="small"
          label={`Delete ${row.name}`}
          reason={reason}
          onClick={() => onDelete(row)}
        >
          <DeleteIcon
            fontSize="small"
            color={reason ? "disabled" : "primary"}
          />
        </IconAction>
      </Stack>
    ),
  },
];

export default function ES2PlusClients() {
  const auth = useAuth();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [editing, setEditing] = useState<Editing | null>(null);
  const writeReason = auth.can("es2plus_client:write")
    ? undefined
    : NO_ES2PLUS_CLIENT_WRITE;
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });

  const clients = useQuery({
    queryKey: ["es2plusClients", pagination],
    queryFn: () =>
      listES2PlusClients({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = clients;

  const remove = useMutation({
    mutationFn: (name: string) => deleteES2PlusClient(name),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["es2plusClients"] });
      setEditing(null);
      showSnackbar("ES2+ client deleted successfully.", "success");
    },
    onError: (error) => {
      setEditing(null);
      showSnackbar(
        `Failed to delete ES2+ client: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  return (
    <Box component="section" aria-labelledby="es2plus-clients-title">
      <PageHeader
        id="es2plus-clients-title"
        title="ES2+ Clients"
        count={data?.total_count}
        description="The operator systems that order profile downloads over ES2+."
        action={
          <ActionButton
            size="small"
            variant="contained"
            color="success"
            reason={writeReason}
            onClick={() => setEditing({ kind: "create" })}
          >
            Create
          </ActionButton>
        }
      />
      <QueryAlert query={clients} subject="ES2+ clients" />
      <DataGrid
        aria-label="ES2+ clients"
        rows={data?.items ?? []}
        columns={columns(
          writeReason,
          (client) => setEditing({ kind: "edit", client }),
          (client) => setEditing({ kind: "delete", client }),
        )}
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
      {editing?.kind === "create" && (
        <ES2PlusClientDialog onClose={() => setEditing(null)} />
      )}
      {editing?.kind === "edit" && (
        <ES2PlusClientDialog
          client={editing.client}
          onClose={() => setEditing(null)}
        />
      )}
      {editing?.kind === "delete" && (
        <ConfirmDialog
          title="Delete ES2+ Client"
          description={`Delete ${editing.client.name}?`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate(editing.client.name)}
          onClose={() => setEditing(null)}
        />
      )}
    </Box>
  );
}
