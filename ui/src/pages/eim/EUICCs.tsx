import { useState } from "react";
import { Box, Link, TextField } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
} from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import RegisterEUICCDialog from "@/components/eim/RegisterEUICCDialog";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { useSearchParamState } from "@/hooks/useSearchParamState";
import { eidPrefixError, listEUICCs, type EUICC } from "@/queries/eim";
import { formatTimestamp } from "@/utils/dates";
import { GRID_SX } from "@/utils/layout";
import { NO_EUICC_WRITE } from "@/utils/reasons";

const columns: GridColDef<EUICC>[] = [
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
  { field: "counter_value", headerName: "Counter value", width: 140 },
  {
    field: "euicc_certificate",
    headerName: "Certificates",
    width: 140,
    valueGetter: (_value, row) =>
      row.euicc_certificate ? "Known" : "Not yet known",
  },
  {
    field: "last_seen_at",
    headerName: "Last seen",
    width: 190,
    valueGetter: (_value, row) =>
      row.last_seen_at ? formatTimestamp(row.last_seen_at) : "Never",
  },
  {
    field: "created_at",
    headerName: "Registered",
    width: 190,
    valueGetter: (_value, row) => formatTimestamp(row.created_at),
  },
];

export default function EUICCs() {
  const auth = useAuth();
  const [registering, setRegistering] = useState(false);
  const [prefix, setPrefix] = useSearchParamState("eid");
  const [pagination, setPagination] = useState<GridPaginationModel>({
    page: 0,
    pageSize: 25,
  });
  const registerReason = auth.can("euicc:write") ? undefined : NO_EUICC_WRITE;
  const prefixProblem = eidPrefixError(prefix);
  const eid = prefixProblem === undefined && prefix ? prefix : undefined;

  const euiccs = useQuery({
    queryKey: ["euiccs", "list", pagination, eid],
    queryFn: () =>
      listEUICCs({
        page: pagination.page + 1,
        perPage: pagination.pageSize,
        eid,
      }),
    placeholderData: (prev) => prev,
  });
  const { data, isFetching } = euiccs;

  return (
    <Box component="section" aria-labelledby="euiccs-title">
      <PageHeader
        id="euiccs-title"
        title="eUICCs"
        count={data?.total_count}
        description="The eUICCs this eIM manages. The eIM answers only registered eUICCs."
        action={
          <ActionButton
            size="small"
            variant="contained"
            color="success"
            reason={registerReason}
            onClick={() => setRegistering(true)}
          >
            Register
          </ActionButton>
        }
      />
      <QueryAlert query={euiccs} subject="eUICCs" />
      <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2, mb: 2 }}>
        <TextField
          size="small"
          label="EID starts with"
          value={prefix}
          onChange={(e) => {
            setPagination((p) => ({ ...p, page: 0 }));
            setPrefix(e.target.value.trim());
          }}
          error={prefixProblem !== undefined}
          helperText={prefixProblem}
          sx={{ minWidth: 320 }}
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />
      </Box>
      <DataGrid
        aria-label="eUICCs"
        rows={data?.items ?? []}
        columns={columns}
        getRowId={(row) => row.eid}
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
      {registering && (
        <RegisterEUICCDialog onClose={() => setRegistering(false)} />
      )}
    </Box>
  );
}
