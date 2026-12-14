import { useState } from "react";
import { Box, Skeleton, Stack } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import ConfirmDialog from "@/components/ConfirmDialog";
import CopyButton from "@/components/CopyButton";
import ES2PlusClientDialog from "@/components/ES2PlusClientDialog";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import {
  deleteES2PlusClient,
  getES2PlusClient,
  type ES2PlusClient,
} from "@/queries/es2plus_clients";
import { formatTimestamp } from "@/utils/dates";
import { NO_ES2PLUS_CLIENT_WRITE } from "@/utils/reasons";

function ClientCard({ client }: { client: ES2PlusClient }) {
  return (
    <InfoCard title="ES2+ Client">
      <InfoRow label="Name">{client.name}</InfoRow>
      <InfoRow label="Function requester identifier">
        {client.function_requester_identifier}
      </InfoRow>
      <InfoRow label="Notification URL">
        {client.notification_url || "—"}
      </InfoRow>
      <InfoRow label="Trust anchor subject">
        {client.trust_anchor_subject || "—"}
      </InfoRow>
      <InfoRow label="Trust anchor expires">
        {formatTimestamp(client.trust_anchor_expires_at)}
      </InfoRow>
      <InfoRow label="Trust anchor">
        <Box
          sx={{ display: "flex", alignItems: "flex-start", gap: 0.5, py: 0.5 }}
        >
          <Box
            component="pre"
            aria-label="Trust anchor PEM"
            sx={{
              m: 0,
              flex: 1,
              minWidth: 0,
              fontFamily: "monospace",
              fontSize: 12,
              whiteSpace: "pre-wrap",
              wordBreak: "break-all",
            }}
          >
            {client.trust_anchor.trim()}
          </Box>
          <CopyButton value={client.trust_anchor} label="trust anchor" />
        </Box>
      </InfoRow>
    </InfoCard>
  );
}

export default function ES2PlusClientDetail() {
  const name = useParams<{ name: string }>().name ?? "";
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [editing, setEditing] = useState<"edit" | "delete" | null>(null);
  const writeReason = auth.can("es2plus_client:write")
    ? undefined
    : NO_ES2PLUS_CLIENT_WRITE;

  const client = useQuery({
    queryKey: ["es2plusClients", "client", name],
    queryFn: () => getES2PlusClient(name),
  });

  const remove = useMutation({
    mutationFn: () => deleteES2PlusClient(name),
    onSuccess: () => {
      queryClient.removeQueries({
        queryKey: ["es2plusClients", "client", name],
      });
      void queryClient.invalidateQueries({ queryKey: ["es2plusClients"] });
      showSnackbar("ES2+ client deleted successfully.", "success");
      navigate("/es2plus-clients", { replace: true });
    },
    onError: (error) => {
      setEditing(null);
      showSnackbar(
        `Failed to delete ES2+ client: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  const c = client.data;

  return (
    <Box component="section" aria-labelledby="es2plus-client-title">
      <PageHeader
        id="es2plus-client-title"
        title={name}
        parent={{ label: "ES2+ Clients", to: "/es2plus-clients" }}
        action={
          <Stack direction="row" spacing={1}>
            <ActionButton
              size="small"
              variant="contained"
              color="success"
              reason={writeReason}
              disabled={!c}
              onClick={() => setEditing("edit")}
            >
              Edit
            </ActionButton>
            <ActionButton
              size="small"
              variant="outlined"
              color="error"
              reason={writeReason}
              disabled={!c}
              onClick={() => setEditing("delete")}
            >
              Delete
            </ActionButton>
          </Stack>
        }
      />
      <QueryAlert query={client} subject="this ES2+ client" />
      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: {
            xs: "minmax(0, 1fr)",
            md: "repeat(2, minmax(0, 1fr))",
          },
          gap: 3,
        }}
      >
        {c ? (
          <ClientCard client={c} />
        ) : (
          !client.isError && <Skeleton variant="rounded" height={240} />
        )}
      </Box>
      {c && editing === "edit" && (
        <ES2PlusClientDialog client={c} onClose={() => setEditing(null)} />
      )}
      {editing === "delete" && (
        <ConfirmDialog
          title="Delete ES2+ Client"
          description={`Delete ${name}?`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate()}
          onClose={() => setEditing(null)}
        />
      )}
    </Box>
  );
}
