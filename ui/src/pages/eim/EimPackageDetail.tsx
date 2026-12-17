import { Box, Link, Skeleton, Typography } from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { Link as RouterLink, useParams } from "react-router-dom";
import { EimPackageStateChip } from "@/components/chips";
import CodeBlock from "@/components/CodeBlock";
import DetailTable from "@/components/DetailTable";
import CancelPackageButton from "@/components/eim/CancelPackageButton";
import ProfileTable from "@/components/eim/ProfileTable";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import SectionHeader from "@/components/SectionHeader";
import {
  cancellable,
  eimPackageKindLabels,
  getEimPackage,
  type CommandOutcome,
  type EimPackageDetail as Detail,
  type EimPackageResult,
} from "@/queries/eim";
import { formatTimestamp } from "@/utils/dates";

const RESULT_KINDS: Record<EimPackageResult["kind"], string> = {
  euicc_package_result: "eUICC Package result",
  ipa_euicc_data: "IPA eUICC data",
  response_error: "Response error",
};

const when = (v?: string) => (v ? formatTimestamp(v) : "—");

const commandDetail = (c: CommandOutcome) =>
  [
    c.profiles !== undefined && `${c.profiles} profiles`,
    c.eim_ids && `eIMs: ${c.eim_ids.join(", ")}`,
    c.association_token !== undefined &&
      `Association token ${c.association_token}`,
  ]
    .filter(Boolean)
    .join(" · ") || "—";

function PackageCard({ pkg }: { pkg: Detail }) {
  return (
    <InfoCard
      title="Package"
      action={cancellable(pkg) && <CancelPackageButton pkg={pkg} />}
    >
      <InfoRow label="ID">{pkg.id}</InfoRow>
      <InfoRow label="EID">
        <Link
          component={RouterLink}
          to={`/euiccs/${encodeURIComponent(pkg.eid)}`}
          sx={{ color: "link", textDecoration: "underline" }}
        >
          {pkg.eid}
        </Link>
      </InfoRow>
      <InfoRow label="Kind">
        {eimPackageKindLabels[pkg.kind] ?? pkg.kind}
      </InfoRow>
      <InfoRow label="State">
        <EimPackageStateChip state={pkg.state} />
      </InfoRow>
      <InfoRow label="Counter value">{pkg.counter_value ?? "—"}</InfoRow>
      <InfoRow label="Transaction ID">{pkg.transaction_id}</InfoRow>
      <InfoRow label="Association token">
        {pkg.association_token ?? "—"}
      </InfoRow>
      <InfoRow label="Deliveries">{pkg.deliveries}</InfoRow>
      <InfoRow label="Created by">{pkg.created_by}</InfoRow>
      <InfoRow label="Created">{when(pkg.created_at)}</InfoRow>
      <InfoRow label="Delivered">{when(pkg.delivered_at)}</InfoRow>
      <InfoRow label="Completed">{when(pkg.completed_at)}</InfoRow>
    </InfoCard>
  );
}

function ResultCard({ result }: { result: EimPackageResult }) {
  const o = result.outcome;
  return (
    <InfoCard title={`Result ${result.id}`}>
      <InfoRow label="Kind">{RESULT_KINDS[result.kind] ?? result.kind}</InfoRow>
      <InfoRow label="Received">{when(result.received_at)}</InfoRow>
      <InfoRow label="Verified">{result.verified ? "Yes" : "No"}</InfoRow>
      {result.pending && (
        <InfoRow label="Pending">Waits for the eUICC certificates</InfoRow>
      )}
      <InfoRow label="Sequence number">{result.seq_number ?? "—"}</InfoRow>
      <InfoRow label="Outcome">{o.status}</InfoRow>
      {o.error_code !== undefined && (
        <InfoRow label="Error code">{o.error_code}</InfoRow>
      )}
      {o.mode && <InfoRow label="Download mode">{o.mode}</InfoRow>}
      {o.smdp_address && (
        <InfoRow label="SM-DP+ address">{o.smdp_address}</InfoRow>
      )}
      {o.iccid && <InfoRow label="ICCID">{o.iccid}</InfoRow>}
      {o.detail && <InfoRow label="Detail">{o.detail}</InfoRow>}
      <Box sx={{ pt: 1 }}>
        {o.commands && o.commands.length > 0 && (
          <Box sx={{ mb: 2 }}>
            <DetailTable
              label={`Commands of result ${result.id}`}
              rows={o.commands}
              rowKey={(c) => `${o.commands?.indexOf(c)}-${c.command}`}
              empty="No commands."
              columns={[
                { header: "Command", cell: (c) => c.command },
                { header: "Result", cell: (c) => (c.ok ? "OK" : "Failed") },
                { header: "Code", cell: (c) => c.code ?? "—" },
                { header: "Details", cell: commandDetail },
              ]}
            />
          </Box>
        )}
        {result.profiles && (
          <Box sx={{ mb: 2 }}>
            <ProfileTable
              label={`Profiles of result ${result.id}`}
              profiles={result.profiles}
              empty="No profiles."
            />
          </Box>
        )}
        <Typography variant="body2" sx={{ color: "text.secondary" }}>
          DER, in base64
        </Typography>
        <CodeBlock
          value={result.der}
          label={`Result ${result.id} DER`}
          maxHeight={160}
        />
      </Box>
    </InfoCard>
  );
}

export default function EimPackageDetail() {
  const id = useParams<{ id: string }>().id ?? "";
  const query = useQuery({
    queryKey: ["eimPackages", "package", id],
    queryFn: () => getEimPackage(id),
  });
  const pkg = query.data;

  return (
    <Box component="section" aria-labelledby="package-title">
      <PageHeader
        id="package-title"
        title={id}
        parent={{ label: "Packages", to: "/packages" }}
      />
      <QueryAlert query={query} subject="this package" />
      {pkg ? (
        <>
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
            <PackageCard pkg={pkg} />
            <InfoCard title="Package DER">
              <CodeBlock value={pkg.der} label="Package DER" maxHeight={360} />
            </InfoCard>
          </Box>
          <Box
            component="section"
            aria-labelledby="results-title"
            sx={{ mt: 4 }}
          >
            <SectionHeader
              id="results-title"
              title="Results"
              description="What the eUICC or the IPA returned for this package."
            />
            {pkg.results.length === 0 ? (
              <Typography variant="body2" color="textSecondary">
                No result yet.
              </Typography>
            ) : (
              <Box sx={{ display: "grid", gap: 3 }}>
                {pkg.results.map((r) => (
                  <ResultCard key={r.id} result={r} />
                ))}
              </Box>
            )}
          </Box>
        </>
      ) : (
        !query.isError && <Skeleton variant="rounded" height={280} />
      )}
    </Box>
  );
}
