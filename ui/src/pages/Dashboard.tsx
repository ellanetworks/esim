import type { ReactNode } from "react";
import {
  Box,
  Card,
  type CardProps,
  CardActionArea,
  CardContent,
  CardHeader,
  Skeleton,
  Tooltip,
  Typography,
} from "@mui/material";
import Grid from "@mui/material/Grid";
import { useQuery } from "@tanstack/react-query";
import { useUserActive } from "@/hooks/useUserActive";
import { Link as RouterLink } from "react-router-dom";
import PageHeader from "@/components/PageHeader";
import { profileStateColors } from "@/components/chips";
import { getMetrics, type Sample, sumOf } from "@/queries/metrics";
import {
  PROFILE_STATES,
  type ProfileState,
  profileStateLabels,
} from "@/queries/profiles";
import { getStatus } from "@/queries/status";
import { formatDateTime } from "@/utils/dates";

export const DASHBOARD_REFRESH_MS = 5000;

const DAY_S = 24 * 60 * 60;

const WARNING_DAYS = 30;

const ERROR_DAYS = 7;

const nf = new Intl.NumberFormat();

const ALWAYS_SHOWN: ProfileState[] = [
  "available",
  "released",
  "downloaded",
  "installed",
  "error",
];

const STATE_HINTS: Record<ProfileState, string> = {
  available: "No download order.",
  allocated: "A download order is reserved for the profile.",
  linked: "A download order is reserved for the profile and bound to an EID.",
  confirmed:
    "A download order is reserved for the profile and has a confirmation code.",
  released: "A download order is ready for download.",
  downloaded: "A bound profile package was delivered.",
  installed: "The eUICC reported a successful installation.",
  error: "The download failed and the order is terminated.",
  unavailable: "The profile cannot be ordered again.",
};

const CERTIFICATES: Record<string, string> = {
  dpauth: "CERT.DPauth",
  dppb: "CERT.DPpb",
  dptls: "CERT.DP.TLS",
};

const headerSx = {
  backgroundColor: "backgroundSubtle",
  borderTopLeftRadius: 8,
  borderTopRightRadius: 8,
  "& .MuiCardHeader-title": { fontWeight: 600, fontSize: "1rem" },
};

const titleLinkSx = {
  textDecoration: "none",
  color: "inherit",
  "&:hover": { textDecoration: "underline" },
};

const TILE = { xs: 12, sm: "grow" } as const;

interface PanelProps extends Omit<CardProps, "title"> {
  title: string;
  to?: string;
  loading?: boolean;
  error?: boolean;
  minHeight?: number;
  alignTop?: boolean;
  action?: ReactNode;
  children?: ReactNode;
}

function Panel({
  title,
  to,
  loading,
  error,
  minHeight = 104,
  alignTop,
  action,
  children,
  ...cardProps
}: PanelProps) {
  return (
    <Card
      {...cardProps}
      sx={{
        height: "100%",
        display: "flex",
        flexDirection: "column",
        borderRadius: 3,
        boxShadow: 2,
      }}
    >
      <CardHeader
        title={
          to ? (
            <Box component={RouterLink} to={to} sx={titleLinkSx}>
              {title}
            </Box>
          ) : (
            title
          )
        }
        action={action}
        slotProps={{ title: { component: "h3" } }}
        sx={headerSx}
      />
      <CardContent
        sx={{
          flexGrow: 1,
          display: "flex",
          alignItems: alignTop ? "flex-start" : "center",
          justifyContent: alignTop ? "flex-start" : "center",
          minHeight,
        }}
      >
        {loading ? (
          <Skeleton
            variant="rounded"
            width={alignTop ? "100%" : 120}
            height={alignTop ? minHeight - 32 : 40}
          />
        ) : error ? (
          <Typography variant="body2" color="error">
            Failed to load data.
          </Typography>
        ) : (
          children
        )}
      </CardContent>
    </Card>
  );
}

interface KpiCardProps {
  title: string;
  hint: string;
  value?: ReactNode;
  caption?: ReactNode;
  loading?: boolean;
  error?: boolean;
  to?: string;
}

function KpiCard({ title, hint, value, caption, to, ...state }: KpiCardProps) {
  const content = (
    <>
      <Box sx={{ textAlign: "center" }}>
        {typeof value === "string" ? (
          <Typography variant="h4">{value}</Typography>
        ) : (
          value
        )}
        {caption && (
          <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
            {caption}
          </Typography>
        )}
      </Box>
    </>
  );

  if (to) {
    return (
      <Tooltip title={hint} arrow describeChild>
        <CardActionArea
          component={RouterLink}
          to={to}
          sx={{ height: "100%", borderRadius: 3 }}
        >
          <Panel title={title} {...state}>
            {content}
          </Panel>
        </CardActionArea>
      </Tooltip>
    );
  }

  return (
    <Tooltip title={hint} arrow describeChild>
      <Panel title={title} tabIndex={0} {...state}>
        {content}
      </Panel>
    </Tooltip>
  );
}

function Ratio({
  value,
  color,
}: {
  value: string;
  color?: "warning.main" | "error.main";
}) {
  return (
    <Typography variant="h4" sx={{ color }}>
      {value}
    </Typography>
  );
}

function HeaderNote({ children }: { children: ReactNode }) {
  return (
    <Typography variant="body2" color="textSecondary">
      {children}
    </Typography>
  );
}

const segmentColor = (state: ProfileState) => {
  const color = profileStateColors[state];
  return color === "default" ? "grey.500" : `${color}.main`;
};

const share = (profiles: number, total: number) =>
  total ? Math.round((100 * profiles) / total) : 0;

const stateLink = (state: ProfileState) => `/profiles?state=${state}`;

function StatusBreakdown({
  counts,
  total,
}: {
  counts: { state: ProfileState; profiles: number }[];
  total: number;
}) {
  const describe = (c: { state: ProfileState; profiles: number }) =>
    `${profileStateLabels[c.state]}: ${nf.format(c.profiles)} (${share(c.profiles, total)}%)`;
  return (
    <Box sx={{ width: "100%" }}>
      <Box
        aria-hidden
        sx={{
          display: "flex",
          gap: "2px",
          height: 8,
          borderRadius: 4,
          overflow: "hidden",
          bgcolor: "action.hover",
          mb: 2,
        }}
      >
        {counts
          .filter((c) => c.profiles > 0)
          .map((c) => (
            <Tooltip key={c.state} title={describe(c)} arrow>
              <Box
                sx={{
                  flexGrow: c.profiles,
                  flexBasis: 0,
                  bgcolor: segmentColor(c.state),
                }}
              />
            </Tooltip>
          ))}
      </Box>
      <Box
        component="ul"
        aria-label="Profiles by state"
        sx={{
          m: 0,
          p: 0,
          listStyle: "none",
          display: "flex",
          flexWrap: "wrap",
          columnGap: 3,
          rowGap: 1,
        }}
      >
        {counts.map((c) => (
          <li key={c.state}>
            <Tooltip title={STATE_HINTS[c.state]} arrow describeChild>
              <Box
                component={RouterLink}
                to={stateLink(c.state)}
                aria-label={describe(c)}
                sx={{
                  ...titleLinkSx,
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 1,
                }}
              >
                <Box
                  aria-hidden
                  sx={{
                    width: 8,
                    height: 8,
                    borderRadius: "50%",
                    bgcolor: segmentColor(c.state),
                  }}
                />
                <Typography variant="body2" color="textSecondary">
                  {profileStateLabels[c.state]}
                </Typography>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {nf.format(c.profiles)}
                </Typography>
              </Box>
            </Tooltip>
          </li>
        ))}
      </Box>
    </Box>
  );
}

export function certificatesHealth(
  samples: Sample[],
  now: number,
): { hint: string; value: ReactNode; caption?: string } {
  const expiries = samples
    .filter((s) => s.name === "ellaesim_certificate_expiry_timestamp_seconds")
    .sort((a, b) => a.value - b.value);
  if (expiries.length === 0) {
    return { hint: "ES9+ is not configured.", value: "N/A" };
  }
  const soonest = expiries[0];
  const name = CERTIFICATES[soonest.labels.role] ?? soonest.labels.role;
  const days = Math.floor((soonest.value - now) / DAY_S);
  const expiresAt = formatDateTime(
    new Date(soonest.value * 1000).toISOString(),
  );
  if (days < 0) {
    return {
      hint: `${name} expired on ${expiresAt}.`,
      value: <Ratio value="Expired" color="error.main" />,
      caption: name,
    };
  }
  return {
    hint: `${name} expires first, on ${expiresAt}.`,
    value: (
      <Ratio
        value={`${nf.format(days)} ${days === 1 ? "day" : "days"}`}
        color={
          days < ERROR_DAYS
            ? "error.main"
            : days < WARNING_DAYS
              ? "warning.main"
              : undefined
        }
      />
    ),
    caption: name,
  };
}

const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

const sizeFormat = new Intl.NumberFormat(undefined, {
  maximumFractionDigits: 2,
});

export const formatBytes = (bytes: number): string => {
  let n = bytes;
  let i = 0;
  while (n >= 1024 && i < BYTE_UNITS.length - 1) {
    n /= 1024;
    i++;
  }
  return `${sizeFormat.format(n)} ${BYTE_UNITS[i]}`;
};

export const formatUptime = (seconds: number): string => {
  const s = Math.max(0, Math.floor(seconds));
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days} d ${hours} h`;
  if (hours > 0) return `${hours} h ${minutes} min`;
  return `${minutes} min`;
};

const ENCRYPTION_KEYS: Record<string, { label: string; hint: string }> = {
  file: {
    label: "File",
    hint: "A key file protects the stored subscriber keys, profiles and secrets.",
  },
  pkcs11: {
    label: "HSM",
    hint: "A key on an HSM protects the stored subscriber keys, profiles and secrets. The key never leaves the HSM.",
  },
};

const LOCKED_HINT =
  "The SM-DP+ cannot use its encryption key: logins fail, and profiles cannot be created or downloaded. It unlocks once the key is back.";

function Section({
  title,
  first,
  children,
}: {
  title: string;
  first?: boolean;
  children: ReactNode;
}) {
  return (
    <Box component="section" aria-label={title}>
      <Typography variant="h5" component="h2" sx={{ mt: first ? 0 : 3, mb: 2 }}>
        {title}
      </Typography>
      <Grid container spacing={4} sx={{ alignItems: "stretch" }}>
        {children}
      </Grid>
    </Box>
  );
}

function SystemItem({
  label,
  hint,
  loading,
  children,
}: {
  label: string;
  hint: string;
  loading?: boolean;
  children: ReactNode;
}) {
  return (
    <Tooltip title={hint} arrow describeChild>
      <Grid
        size={{ xs: 6, sm: 4, md: "grow" }}
        tabIndex={0}
        sx={{ minWidth: 0 }}
      >
        <Typography component="dt" variant="body2" color="textSecondary">
          {label}
        </Typography>
        <Typography component="dd" variant="body1" noWrap sx={{ m: 0 }}>
          {loading ? <Skeleton width={80} /> : children}
        </Typography>
      </Grid>
    </Tooltip>
  );
}

export default function Dashboard() {
  const active = useUserActive();
  const metrics = useQuery({
    queryKey: ["metrics"],
    queryFn: getMetrics,
    refetchInterval: active ? DASHBOARD_REFRESH_MS : false,
  });
  const status = useQuery({ queryKey: ["status"], queryFn: getStatus });

  const samples = metrics.data ?? [];
  const memory = sumOf(samples, "process_resident_memory_bytes");
  const database = sumOf(samples, "ellaesim_database_storage_bytes");
  const startedAt = sumOf(samples, "process_start_time_seconds");
  const encryptionKey = ENCRYPTION_KEYS[status.data?.encryption_key ?? ""];
  const locked = status.data?.encryption_locked === true;

  const byState = PROFILE_STATES.map((state) => ({
    state,
    profiles: sumOf(samples, "ellaesim_profiles", { state }) ?? 0,
  }));
  const total = byState.reduce((n, c) => n + c.profiles, 0);
  const available = byState.find((c) => c.state === "available")?.profiles;
  const hasProfiles = sumOf(samples, "ellaesim_profiles") !== undefined;
  const stateCounts = byState.filter(
    (c) => ALWAYS_SHOWN.includes(c.state) || c.profiles > 0,
  );
  const certificates = certificatesHealth(
    samples,
    metrics.dataUpdatedAt / 1000,
  );

  const failedToLoad = !!metrics.error && metrics.data === undefined;
  const metricCard = { loading: metrics.isPending, error: failedToLoad };

  return (
    <Box component="section" aria-labelledby="dashboard-title">
      <PageHeader id="dashboard-title" title="Dashboard" />

      <Section title="Overview" first>
        <Grid size={TILE}>
          <KpiCard
            title="Profiles"
            hint="Profiles stored on the SM-DP+, in every state."
            value={hasProfiles ? nf.format(total) : "N/A"}
            caption={
              hasProfiles ? `${nf.format(available ?? 0)} available` : undefined
            }
            to="/profiles"
            {...metricCard}
          />
        </Grid>
        <Grid size={TILE}>
          <KpiCard
            title="Certificates"
            hint={certificates.hint}
            value={certificates.value}
            caption={certificates.caption}
            {...metricCard}
          />
        </Grid>
      </Section>

      <Section title="Profiles">
        <Grid size={12}>
          <Panel
            title="Profiles by State"
            to="/profiles"
            {...metricCard}
            action={
              hasProfiles && (
                <HeaderNote>
                  {`${nf.format(total)} ${total === 1 ? "profile" : "profiles"}`}
                </HeaderNote>
              )
            }
          >
            {hasProfiles ? (
              <StatusBreakdown counts={stateCounts} total={total} />
            ) : (
              <Typography variant="body2" color="textSecondary">
                N/A
              </Typography>
            )}
          </Panel>
        </Grid>
      </Section>

      <Section title="System">
        <Grid size={12}>
          <Card sx={{ borderRadius: 3, boxShadow: 2, p: 2 }}>
            <Grid container spacing={2} component="dl" sx={{ m: 0 }}>
              <SystemItem
                label="SM-DP+ Address"
                hint={`${status.data?.smdp_address || "Not configured"}: the address that phones connect to for profile downloads, in every activation code.`}
                loading={status.isPending}
              >
                {status.data?.smdp_address || "N/A"}
              </SystemItem>
              <SystemItem
                label="Encryption Key"
                hint={
                  locked
                    ? LOCKED_HINT
                    : (encryptionKey?.hint ??
                      "Where the encryption key of this SM-DP+ is.")
                }
                loading={status.isPending}
              >
                {locked ? (
                  <Box component="span" sx={{ color: "error.main" }}>
                    Locked
                  </Box>
                ) : (
                  (encryptionKey?.label ?? "N/A")
                )}
              </SystemItem>
              <SystemItem
                label="Uptime"
                hint={
                  startedAt === undefined
                    ? "Time since the SM-DP+ process was started."
                    : `Started ${formatDateTime(new Date(startedAt * 1000).toISOString())}.`
                }
                loading={metrics.isPending}
              >
                {startedAt === undefined
                  ? "N/A"
                  : formatUptime(metrics.dataUpdatedAt / 1000 - startedAt)}
              </SystemItem>
              <SystemItem
                label="Process Memory"
                hint="RAM used by the SM-DP+ process (resident set size): what the operating system and a container memory limit count."
                loading={metrics.isPending}
              >
                {memory === undefined ? "N/A" : formatBytes(memory)}
              </SystemItem>
              <SystemItem
                label="Database Size"
                hint="Size of the database on disk, its write-ahead log included."
                loading={metrics.isPending}
              >
                {database === undefined ? "N/A" : formatBytes(database)}
              </SystemItem>
            </Grid>
          </Card>
        </Grid>
      </Section>
    </Box>
  );
}
