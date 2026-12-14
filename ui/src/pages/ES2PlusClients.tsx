import { useState } from "react";
import { Box, Link } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import ES2PlusClientDialog from "@/components/ES2PlusClientDialog";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import {
  listES2PlusClients,
  type ES2PlusClient,
} from "@/queries/es2plus_clients";
import { formatTimestamp } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";
import { NO_ES2PLUS_CLIENT_WRITE } from "@/utils/reasons";

const columns: GridColDef<ES2PlusClient>[] = [
  {
    field: "name",
    headerName: "Name",
    flex: 1,
    minWidth: 160,
    renderCell: ({ row }) => (
      <Link
        component={RouterLink}
        to={`/es2plus-clients/${encodeURIComponent(row.name)}`}
        variant="body2"
        sx={{ color: "link", textDecoration: "underline" }}
      >
        {row.name}
      </Link>
    ),
  },
  {
    field: "function_requester_identifier",
    headerName: "Function requester identifier",
    flex: 1,
    minWidth: 240,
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
    valueGetter: (_value, row) => formatTimestamp(row.trust_anchor_expires_at),
  },
];

export default function ES2PlusClients() {
  const auth = useAuth();
  const [creating, setCreating] = useState(false);
  const createReason = auth.can("es2plus_client:write")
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
            reason={createReason}
            onClick={() => setCreating(true)}
          >
            Create
          </ActionButton>
        }
      />
      <QueryAlert query={clients} subject="ES2+ clients" />
      <DataGrid
        aria-label="ES2+ clients"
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
      {creating && <ES2PlusClientDialog onClose={() => setCreating(false)} />}
    </Box>
  );
}
