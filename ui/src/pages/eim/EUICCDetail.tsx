import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Alert,
  Box,
  Link,
  Skeleton,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate, useParams } from "react-router-dom";
import ActionButton from "@/components/ActionButton";
import CodeBlock from "@/components/CodeBlock";
import ConfirmDialog from "@/components/ConfirmDialog";
import CancelPackageButton from "@/components/eim/CancelPackageButton";
import DownloadDialog from "@/components/eim/DownloadDialog";
import DeviceSettingsDialog from "@/components/eim/DeviceSettingsDialog";
import EcoDialog from "@/components/eim/EcoDialog";
import PackageTable from "@/components/eim/PackageTable";
import RegisterEUICCDialog from "@/components/eim/RegisterEUICCDialog";
import ProfileActions from "@/components/eim/ProfileActions";
import ProfileTable, {
  type ProfileNoteColumn,
} from "@/components/eim/ProfileTable";
import { InfoCard, InfoRow } from "@/components/InfoCard";
import PageHeader from "@/components/PageHeader";
import QueryAlert from "@/components/QueryAlert";
import SectionHeader from "@/components/SectionHeader";
import { useAuth } from "@/contexts/AuthContext";
import { errorMessage, useSnackbar } from "@/contexts/SnackbarContext";
import useQueuePsmo from "@/hooks/useQueuePsmo";
import {
  deleteEUICC,
  getEUICC,
  getEUICCProfiles,
  listEimPackages,
  CANCELLABLE_STATES,
  type EimPackage,
  type EUICC,
  type EUICCProfile,
  type EUICCProfiles,
  type PendingProfileChange,
} from "@/queries/eim";
import { ApiError } from "@/queries/utils";
import { formatTimestamp } from "@/utils/dates";
import {
  DISASSOCIATED,
  NO_DOWNLOAD,
  NO_ECO,
  NO_EUICC_WRITE,
  NO_PSMO,
} from "@/utils/reasons";

const PACKAGES_SIZE = 10;

const POLL_MS = 5000;

const inFlight = (p: EimPackage) => CANCELLABLE_STATES.includes(p.state);

const OPERATION_LABELS: Record<PendingProfileChange["operation"], string> = {
  enable: "Enable",
  disable: "Disable",
  delete: "Delete",
  set_fallback_attribute: "Set fallback",
  unset_fallback_attribute: "Unset fallback",
};

const FALLBACK_OPERATIONS: PendingProfileChange["operation"][] = [
  "set_fallback_attribute",
  "unset_fallback_attribute",
];

const profilesDescription = (listed: EUICCProfiles) => {
  const newest = listed.profiles.reduce<string | undefined>(
    (max, p) => (max === undefined || p.updated_at > max ? p.updated_at : max),
    undefined,
  );
  return [
    newest && `Last known state, as of ${formatTimestamp(newest)}.`,
    listed.listed_at && `Last full list ${formatTimestamp(listed.listed_at)}.`,
  ]
    .filter(Boolean)
    .join(" ");
};

const sourceLabel = (p: EUICCProfile) => {
  const pkg = p.source_package_id ? ` of package ${p.source_package_id}` : "";
  const from = {
    list: `From the profile list${pkg}`,
    result: `From the result${pkg}`,
    download: `From the download${pkg}`,
  }[p.source];
  return `${from}, ${formatTimestamp(p.updated_at)}`;
};

function SourcedICCID({ profile }: { profile: EUICCProfile }) {
  return (
    <Tooltip title={sourceLabel(profile)} describeChild arrow>
      <Box component="span" sx={{ whiteSpace: "nowrap" }}>
        {profile.iccid}
      </Box>
    </Tooltip>
  );
}

function PendingNotes({
  profile,
  column,
}: {
  profile: EUICCProfile;
  column: ProfileNoteColumn;
}) {
  const notes = profile.pending.filter(
    (c) =>
      FALLBACK_OPERATIONS.includes(c.operation) === (column === "fallback"),
  );
  if (notes.length === 0) return null;
  return (
    <>
      {notes.map((c) => (
        <Typography
          key={`${c.package_id}-${c.operation}`}
          variant="caption"
          sx={{ color: "text.secondary", whiteSpace: "normal", maxWidth: 200 }}
        >
          {OPERATION_LABELS[c.operation]} {c.state} ·{" "}
          <Link
            component={RouterLink}
            to={`/packages/${c.package_id}`}
            sx={{
              color: "link",
              textDecoration: "underline",
              whiteSpace: "nowrap",
            }}
          >
            package {c.package_id}
          </Link>
        </Typography>
      ))}
    </>
  );
}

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
  return <CodeBlock value={pem} label={label} preview />;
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

const cancelAction = (p: EimPackage) => <CancelPackageButton pkg={p} />;

export default function EUICCDetail() {
  const eid = useParams<{ eid: string }>().eid ?? "";
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { showSnackbar } = useSnackbar();
  const [dialog, setDialog] = useState<
    "settings" | "eco" | "download" | "delete" | "register" | null
  >(null);
  const writeReason = auth.can("euicc:write") ? undefined : NO_EUICC_WRITE;
  const psmoReason = auth.can("euicc:psmo") ? undefined : NO_PSMO;
  const ecoReason = auth.can("euicc:eco") ? undefined : NO_ECO;
  const downloadReason = auth.can("euicc:download") ? undefined : NO_DOWNLOAD;

  const euicc = useQuery({
    queryKey: ["euiccs", "euicc", eid],
    queryFn: () => getEUICC(eid),
  });
  const packages = useQuery({
    queryKey: ["eimPackages", "euicc", eid],
    queryFn: async () =>
      (await listEimPackages({ eid, perPage: PACKAGES_SIZE })).items,
    enabled: euicc.isSuccess,
    refetchInterval: (q) => (q.state.data?.some(inFlight) ? POLL_MS : false),
  });
  const profiles = useQuery({
    queryKey: ["euiccs", "euicc", eid, "profiles"],
    queryFn: () => getEUICCProfiles(eid),
    enabled: euicc.isSuccess,
    refetchInterval: () => (packages.data?.some(inFlight) ? POLL_MS : false),
  });

  const inFlightKey = (packages.data ?? [])
    .filter(inFlight)
    .map((p) => p.id)
    .join(",");
  const previousInFlight = useRef(inFlightKey);
  useEffect(() => {
    const finished = previousInFlight.current
      .split(",")
      .some((id) => id !== "" && !inFlightKey.split(",").includes(id));
    previousInFlight.current = inFlightKey;
    if (finished) {
      void queryClient.invalidateQueries({
        queryKey: ["euiccs", "euicc", eid],
      });
    }
  }, [inFlightKey, eid, queryClient]);

  const refresh = useQueuePsmo(eid);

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

  const refreshProfiles = () =>
    refresh.mutate(
      { list_profile_info: {} },
      {
        onError: (error) =>
          showSnackbar(
            `Failed to queue the PSMO: ${errorMessage(error)}`,
            "error",
          ),
      },
    );

  const e = euicc.data;
  const listed = profiles.data;
  const gone = e?.associated === false ? DISASSOCIATED : undefined;
  const queueReason = psmoReason ?? gone;

  return (
    <Box component="section" aria-labelledby="euicc-title">
      <PageHeader
        id="euicc-title"
        title={eid}
        parent={{ label: "eUICCs", to: "/euiccs" }}
        action={
          <Stack
            direction="row"
            useFlexGap
            spacing={1}
            sx={{ flexWrap: "wrap", justifyContent: "flex-end" }}
          >
            <ActionButton
              size="small"
              variant="outlined"
              reason={queueReason}
              disabled={!e}
              onClick={() => setDialog("settings")}
            >
              Device Settings
            </ActionButton>
            <ActionButton
              size="small"
              variant="outlined"
              reason={ecoReason ?? gone}
              disabled={!e}
              onClick={() => setDialog("eco")}
            >
              Manage eIMs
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
      {e?.associated === false && (
        <Alert
          severity="warning"
          sx={{ mb: 3 }}
          action={
            <ActionButton
              size="small"
              color="inherit"
              reason={writeReason}
              onClick={() => setDialog("register")}
            >
              Register again
            </ActionButton>
          }
        >
          {e.disassociated_at
            ? `This eIM was removed from the device on ${formatTimestamp(e.disassociated_at)}.`
            : "This eIM was removed from the device."}{" "}
          Register the eUICC again after re-adding the eIM to it.
        </Alert>
      )}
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
            description={listed ? profilesDescription(listed) : undefined}
            action={
              <Stack
                direction="row"
                useFlexGap
                spacing={1}
                sx={{ flexShrink: 0 }}
              >
                <ActionButton
                  size="small"
                  variant="outlined"
                  reason={queueReason}
                  disabled={refresh.isPending}
                  aria-label="Refresh profiles"
                  onClick={refreshProfiles}
                >
                  Refresh
                </ActionButton>
                <ActionButton
                  size="small"
                  variant="contained"
                  color="success"
                  reason={downloadReason ?? gone}
                  onClick={() => setDialog("download")}
                >
                  Download a Profile
                </ActionButton>
              </Stack>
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
                  listed?.listed_at
                    ? "The eUICC has no profiles."
                    : "No profiles known yet. Refresh to list them."
                }
                iccid={(p) => <SourcedICCID profile={p} />}
                note={(p, column) => (
                  <PendingNotes profile={p} column={column} />
                )}
                action={(p) => (
                  <ProfileActions eid={eid} profile={p} blocked={gone} />
                )}
              />
            )}
          </Section>
          <Section
            id="euicc-packages"
            title="Packages"
            description={`The latest ${PACKAGES_SIZE} packages, newest first.`}
            action={
              <Link
                component={RouterLink}
                to={`/packages?eid=${encodeURIComponent(eid)}`}
                variant="body2"
                sx={{
                  color: "link",
                  textDecoration: "underline",
                  flexShrink: 0,
                }}
              >
                All packages of this eUICC
              </Link>
            }
          >
            <QueryAlert query={packages} subject="packages" />
            <PackageTable
              label="Packages"
              packages={packages.data ?? []}
              empty="No packages."
              action={cancelAction}
            />
          </Section>
        </>
      )}
      {dialog === "settings" && (
        <DeviceSettingsDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "eco" && (
        <EcoDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "download" && (
        <DownloadDialog eid={eid} onClose={() => setDialog(null)} />
      )}
      {dialog === "register" && (
        <RegisterEUICCDialog initialEid={eid} onClose={() => setDialog(null)} />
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
