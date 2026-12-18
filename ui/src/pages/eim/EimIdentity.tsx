import { useState } from "react";
import { Box, Skeleton } from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import ActionButton from "@/components/ActionButton";
import CodeBlock from "@/components/CodeBlock";
import ExportConfigDataDialog from "@/components/eim/ExportConfigDataDialog";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import { useAuth } from "@/contexts/AuthContext";
import { getEimIdentity, type EimIdType } from "@/queries/eim";
import { NO_CONFIG_DATA } from "@/utils/reasons";

const ID_TYPES: Record<EimIdType, string> = {
  oid: "OID",
  fqdn: "FQDN",
  proprietary: "Proprietary",
};

export default function EimIdentity() {
  const auth = useAuth();
  const [exporting, setExporting] = useState(false);
  const exportReason = auth.can("eim:config_data") ? undefined : NO_CONFIG_DATA;

  const identity = useQuery({
    queryKey: ["eim", "identity"],
    queryFn: getEimIdentity,
  });
  const id = identity.data;

  return (
    <Box component="section" aria-labelledby="eim-title">
      <PageHeader
        id="eim-title"
        title="eIM Identity"
        description="How eUICCs know this eIM. Provision the configuration data on an eUICC, at manufacture or with AddInitialEim, before you register it."
        action={
          <ActionButton
            size="small"
            variant="contained"
            color="success"
            reason={exportReason}
            disabled={!id}
            onClick={() => setExporting(true)}
          >
            Export configuration data
          </ActionButton>
        }
      />
      <QueryAlert query={identity} subject="eIM identity" />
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
        {id ? (
          <>
            <InfoCard title="eIM">
              <InfoRow label="eIM ID">{id.eim_id}</InfoRow>
              <InfoRow label="eIM ID type">
                {ID_TYPES[id.eim_id_type] ?? id.eim_id_type}
              </InfoRow>
              <InfoRow label="FQDN">{id.fqdn || "—"}</InfoRow>
              <InfoRow label="ESipa address">{id.esipa_address}</InfoRow>
            </InfoCard>
            <InfoCard title="Signing public key">
              <CodeBlock value={id.public_key} label="eIM public key PEM" />
            </InfoCard>
          </>
        ) : (
          !identity.isError && (
            <>
              <Skeleton variant="rounded" height={200} />
              <Skeleton variant="rounded" height={200} />
            </>
          )
        )}
      </Box>
      {exporting && (
        <ExportConfigDataDialog onClose={() => setExporting(false)} />
      )}
    </Box>
  );
}
