import { useState, type ReactNode } from "react";
import { Box, Link, Skeleton, Stack, Typography } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import CodeBlock from "@/components/CodeBlock";
import ConfirmDialog from "@/components/ConfirmDialog";
import CancelPackageButton from "@/components/eim/CancelPackageButton";
import DownloadDialog from "@/components/eim/DownloadDialog";
import EcoDialog from "@/components/eim/EcoDialog";
import PackageTable from "@/components/eim/PackageTable";
import ProfileTable from "@/components/eim/ProfileTable";
import PsmoDialog from "@/components/eim/PsmoDialog";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import SectionHeader from "@/components/SectionHeader";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import {
  cancellable,
  deleteEUICC,
  getEUICC,
  getLastListedProfiles,
  listEimPackages,
  listPendingPackages,
  type EimPackage,
  type EUICC,
} from "@/queries/eim";
import { ApiError } from "@/queries/utils";
import { formatTimestamp } from "@/utils/dates";
import { NO_DOWNLOAD, NO_ECO, NO_EUICC_WRITE, NO_PSMO } from "@/utils/reasons";

const HISTORY_SIZE = 10;

const GRID = {
  display: "grid",
  gridTemplateColumns: {
    xs: "minmax(0, 1fr)",
    md: "repeat(2, minmax(0, 1fr))",
  },
  gap: 3,
} as const;

const known = (value?: string) => (value ? "Received" : "Not received");

function EUICCCard({ euicc }: { euicc: EUICC }) {
  return (
    <InfoCard title="eUICC">
      <InfoRow label="EID">{euicc.eid}</InfoRow>
      <InfoRow label="Counter value">{euicc.counter_value}</InfoRow>
      <InfoRow label="Maximum counter value">{euicc.max_counter_value}</InfoRow>
      <InfoRow label="Association token">
        {euicc.association_token ?? "—"}
      </InfoRow>
      <InfoRow label="Maximum package size">
        {euicc.max_package_size > 0
          ? `${euicc.max_package_size} bytes`
          : "Unknown"}
      </InfoRow>
      <InfoRow label="Last sequence number">{euicc.last_seq_number}</InfoRow>
      <InfoRow label="Registered">{formatTimestamp(euicc.created_at)}</InfoRow>
      <InfoRow label="Last seen">
        {euicc.last_seen_at ? formatTimestamp(euicc.last_seen_at) : "Never"}
      </InfoRow>
    </InfoCard>
  );
}

function Certificate({ pem, label }: { pem?: string; label: string }) {
  if (!pem) return <>Not yet known</>;
  return <CodeBlock value={pem} label={label} maxHeight={160} />;
}

function CertificatesCard({ euicc }: { euicc: EUICC }) {
  return (
    <InfoCard title="Certificates and IPA data">
      <InfoRow label="eUICC certificate">
        <Certificate
          pem={euicc.euicc_certificate}
          label="eUICC certificate PEM"
        />
      </InfoRow>
      <InfoRow label="EUM certificate">
        <Certificate pem={euicc.eum_certificate} label="EUM certificate PEM" />
      </InfoRow>
      <InfoRow label="EUICCInfo1">{known(euicc.euicc_info1)}</InfoRow>
      <InfoRow label="EUICCInfo2">{known(euicc.euicc_info2)}</InfoRow>
      <InfoRow label="IPA capabilities">
        {known(euicc.ipa_capabilities)}
      </InfoRow>
    </InfoCard>
  );
}

function Section({
  id,
  title,
  description,
  action,
  children,
}: {
  id: string;
  title: string;
  description?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Box component="section" aria-labelledby={id} sx={{ mt: 4 }}>
      <SectionHeader
        id={id}
        title={title}
        description={description}
        action={action}
      />
      {children}
    </Box>
  );
}

const cancelAction = (p: EimPackage) =>
  cancellable(p) ? <CancelPackageButton pkg={p} /> : null;

export default function EUICCDetail() {
  const eid = useParams<{ eid: string }>().eid ?? "";
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [dialog, setDialog] = useState<
    "psmo" | "eco" | "download" | "delete" | null
  >(null);
  const writeReason = auth.can("euicc:write") ? undefined : NO_EUICC_WRITE;
  const psmoReason = auth.can("euicc:psmo") ? undefined : NO_PSMO;
  const ecoReason = auth.can("euicc:eco") ? undefined : NO_ECO;
  const downloadReason = auth.can("euicc:download") ? undefined : NO_DOWNLOAD;

  const euicc = useQuery({
    queryKey: ["euiccs", "euicc", eid],
    queryFn: () => getEUICC(eid),
  });
  const pending = useQuery({
    queryKey: ["eimPackages", "pending", eid],
    queryFn: () => listPendingPackages(eid),
    enabled: euicc.isSuccess,
  });
  const downloads = useQuery({
    queryKey: ["eimPackages", "downloads", eid],
    queryFn: () => listEimPackages({ eid, kind: "download", perPage: 10 }),
    enabled: euicc.isSuccess,
  });
  const history = useQuery({
    queryKey: ["eimPackages", "history", eid],
    queryFn: () => listEimPackages({ eid, perPage: HISTORY_SIZE }),
    enabled: euicc.isSuccess,
  });
  const profiles = useQuery({
    queryKey: ["eimPackages", "profiles", eid],
    queryFn: () => getLastListedProfiles(eid),
    enabled: euicc.isSuccess,
  });

  const remove = useMutation({
    mutationFn: () => deleteEUICC(eid),
    onSuccess: () => {
      queryClient.removeQueries({ queryKey: ["euiccs", "euicc", eid] });
      void queryClient.invalidateQueries({ queryKey: ["euiccs"] });
      showSnackbar("eUICC deleted successfully.", "success");
      navigate("/euiccs", { replace: true });
    },
    onError: (error) => {
      setDialog(null);
      showSnackbar(
        error instanceof ApiError && error.status === 409
          ? `Cannot delete the eUICC: ${error.message}. Wait for them to finish, or cancel them.`
          : `Failed to delete eUICC: ${errorMessage(error)}`,
        "error",
      );
    },
  });

  const e = euicc.data;
  const listed = profiles.data;

  return (
    <Box component="section" aria-labelledby="euicc-title">
      <PageHeader
        id="euicc-title"
        title={eid}
        parent={{ label: "eUICCs", to: "/euiccs" }}
        action={
          <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap" }}>
            <ActionButton
              size="small"
              variant="contained"
              color="success"
              reason={downloadReason}
              disabled={!e}
              onClick={() => setDialog("download")}
            >
              Download a Profile
            </ActionButton>
            <ActionButton
              size="small"
              variant="contained"
              color="success"
              reason={psmoReason}
              disabled={!e}
              onClick={() => setDialog("psmo")}
            >
              Queue PSMO
            </ActionButton>
            <ActionButton
              size="small"
              variant="outlined"
              reason={ecoReason}
              disabled={!e}
              onClick={() => setDialog("eco")}
            >
              Queue eCO
            </ActionButton>
            <ActionButton
              size="small"
              variant="outlined"
              color="error"
              reason={writeReason}
              disabled={!e}
              onClick={() => setDialog("delete")}
            >
              Delete
            </ActionButton>
          </Stack>
        }
      />
      <QueryAlert query={euicc} subject="this eUICC" />
      <Box sx={GRID}>
        {e ? (
          <>
            <EUICCCard euicc={e} />
            <CertificatesCard euicc={e} />
          </>
        ) : (
          !euicc.isError && (
            <>
              <Skeleton variant="rounded" height={280} />
              <Skeleton variant="rounded" height={280} />
            </>
          )
        )}
      </Box>
      {e && (
        <>
          <Section
            id="euicc-profiles"
            title="Profiles"
            description={
              listed
                ? `From the verified list profiles result of package ${listed.package.id}, received ${formatTimestamp(listed.result.received_at)}.`
                : "From the last verified list profiles result."
            }
          >
            <QueryAlert query={profiles} subject="profiles" />
            {profiles.isPending ? (
              <Skeleton variant="rounded" height={80} />
            ) : (
              <ProfileTable
                label="Profiles"
                profiles={listed?.profiles ?? []}
                empty={
                  listed
                    ? "The eUICC has no profiles."
                    : "No verified profile list yet. Queue a List profiles PSMO."
                }
              />
            )}
          </Section>
          <Section
            id="euicc-downloads"
            title="Downloads"
            description="The latest profile downloads queued for this eUICC."
          >
            <QueryAlert query={downloads} subject="downloads" />
            <PackageTable
              label="Downloads"
              packages={downloads.data?.items ?? []}
              empty="No downloads."
              action={cancelAction}
            />
          </Section>
          <Section
            id="euicc-pending"
            title="Pending packages"
            description="Packages the eUICC has not finished yet."
          >
            <QueryAlert query={pending} subject="pending packages" />
            <PackageTable
              label="Pending packages"
              packages={pending.data ?? []}
              empty="No pending packages."
              action={cancelAction}
            />
          </Section>
          <Section
            id="euicc-history"
            title="History"
            description={`The latest ${HISTORY_SIZE} packages.`}
            action={
              <Typography variant="body2">
                <Link
                  component={RouterLink}
                  to={`/packages?eid=${encodeURIComponent(eid)}`}
                  sx={{ color: "link", textDecoration: "underline" }}
                >
                  All packages of this eUICC
                </Link>
              </Typography>
            }
          >
            <QueryAlert query={history} subject="packages" />
            <PackageTable
              label="History"
              packages={history.data?.items ?? []}
              empty="No packages."
            />
          </Section>
        </>
      )}
      {dialog === "psmo" && (
        <PsmoDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "eco" && (
        <EcoDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "download" && (
        <DownloadDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "delete" && (
        <ConfirmDialog
          title="Delete eUICC"
          description={`Delete ${eid} and its packages? The eIM will no longer answer it.`}
          confirmLabel="Delete"
          pending={remove.isPending}
          onConfirm={() => remove.mutate()}
          onClose={() => setDialog(null)}
        />
      )}
    </Box>
  );
}
