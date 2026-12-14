import { Chip, Stack } from "@mui/material";
import {
  ArrowDownward as ArrowDownwardIcon,
  ArrowUpward as ArrowUpwardIcon,
  Delete as DeleteIcon,
} from "@mui/icons-material";
import DetailTable, { type DetailColumn } from "@/components/DetailTable";
import IconAction from "@/components/IconAction";
import {
  ACCESS_TECHNOLOGIES,
  accessTechnologyLabels,
  formatPLMN,
  NOTIFICATION_EVENTS,
  notificationEventLabels,
  type NotificationConfig,
  type PLMN,
  type PLMNAccess,
} from "@/queries/profile_types";

export type PLMNListKey = "hplmnwact" | "oplmnwact" | "fplmn";

export const PLMN_LISTS: Record<
  PLMNListKey,
  { title: string; label: string; ordered: boolean }
> = {
  hplmnwact: {
    title: "Home Networks (HPLMNwAcT)",
    label: "Home networks",
    ordered: true,
  },
  oplmnwact: {
    title: "Preferred Roaming Networks (OPLMNwAcT)",
    label: "Preferred roaming networks",
    ordered: true,
  },
  fplmn: {
    title: "Forbidden Networks (FPLMN)",
    label: "Forbidden networks",
    ordered: false,
  },
};

interface Indexed<T> {
  index: number;
  entry: T;
}

const hasAccess = (p: PLMN): p is PLMNAccess =>
  "access_technologies" in (p as PLMNAccess);

export function PLMNTable({
  list,
  entries,
  onChange,
}: {
  list: PLMNListKey;
  entries: PLMN[];
  onChange?: (entries: PLMN[]) => void;
}) {
  const { label, ordered } = PLMN_LISTS[list];
  const rows: Indexed<PLMN>[] = entries.map((entry, index) => ({
    index,
    entry,
  }));
  const move = (from: number, to: number) => {
    if (!onChange) return;
    const next = [...entries];
    [next[from], next[to]] = [next[to], next[from]];
    onChange(next);
  };

  const columns: DetailColumn<Indexed<PLMN>>[] = [];
  if (ordered) columns.push({ header: "#", cell: (r) => r.index + 1 });
  columns.push(
    { header: "MCC", cell: (r) => r.entry.mcc },
    { header: "MNC", cell: (r) => r.entry.mnc },
  );
  if (list !== "fplmn")
    columns.push({
      header: "Access",
      cell: ({ entry }) =>
        hasAccess(entry) && entry.access_technologies.length > 0 ? (
          <Stack direction="row" spacing={0.5}>
            {ACCESS_TECHNOLOGIES.filter((t) =>
              entry.access_technologies.includes(t),
            ).map((t) => (
              <Chip key={t} label={accessTechnologyLabels[t]} size="small" />
            ))}
          </Stack>
        ) : (
          "—"
        ),
    });
  if (onChange)
    columns.push({
      header: "Actions",
      align: "right",
      cell: (r) => (
        <Stack direction="row" spacing={0.5} sx={{ justifyContent: "end" }}>
          {ordered && (
            <>
              <IconAction
                size="small"
                label={`Move ${formatPLMN(r.entry)} up`}
                reason={r.index === 0 ? "It is first." : undefined}
                onClick={() => move(r.index, r.index - 1)}
              >
                <ArrowUpwardIcon fontSize="small" />
              </IconAction>
              <IconAction
                size="small"
                label={`Move ${formatPLMN(r.entry)} down`}
                reason={
                  r.index === entries.length - 1 ? "It is last." : undefined
                }
                onClick={() => move(r.index, r.index + 1)}
              >
                <ArrowDownwardIcon fontSize="small" />
              </IconAction>
            </>
          )}
          <IconAction
            size="small"
            label={`Remove ${formatPLMN(r.entry)}`}
            onClick={() => onChange(entries.filter((_, i) => i !== r.index))}
          >
            <DeleteIcon fontSize="small" color="primary" />
          </IconAction>
        </Stack>
      ),
    });

  return (
    <DetailTable
      label={label}
      columns={columns}
      rows={rows}
      rowKey={(r) => `${r.index}-${formatPLMN(r.entry)}`}
      empty="No networks yet."
    />
  );
}

export function ServicesTable({
  label,
  names,
  services,
  onRemove,
}: {
  label: string;
  names: Record<number, string>;
  services: number[];
  onRemove?: (service: number) => void;
}) {
  const columns: DetailColumn<number>[] = [
    { header: "Service", cell: (s) => s },
    { header: "Name", cell: (s) => names[s] ?? "—" },
  ];
  if (onRemove)
    columns.push({
      header: "Actions",
      align: "right",
      cell: (s) => (
        <IconAction
          size="small"
          label={`Remove service ${s}`}
          onClick={() => onRemove(s)}
        >
          <DeleteIcon fontSize="small" color="primary" />
        </IconAction>
      ),
    });

  return (
    <DetailTable
      label={label}
      columns={columns}
      rows={[...services].sort((a, b) => a - b)}
      rowKey={(s) => String(s)}
      empty="No services yet."
    />
  );
}

export function NotificationsTable({
  entries,
  onChange,
}: {
  entries: NotificationConfig[];
  onChange?: (entries: NotificationConfig[]) => void;
}) {
  const rows: Indexed<NotificationConfig>[] = entries.map((entry, index) => ({
    index,
    entry,
  }));
  const columns: DetailColumn<Indexed<NotificationConfig>>[] = [
    { header: "Address", cell: (r) => r.entry.address },
    {
      header: "Events",
      cell: ({ entry }) => (
        <Stack direction="row" spacing={0.5}>
          {NOTIFICATION_EVENTS.filter((e) => entry.events.includes(e)).map(
            (e) => (
              <Chip key={e} label={notificationEventLabels[e]} size="small" />
            ),
          )}
        </Stack>
      ),
    },
  ];
  if (onChange)
    columns.push({
      header: "Actions",
      align: "right",
      cell: (r) => (
        <IconAction
          size="small"
          label={`Remove ${r.entry.address}`}
          onClick={() => onChange(entries.filter((_, i) => i !== r.index))}
        >
          <DeleteIcon fontSize="small" color="primary" />
        </IconAction>
      ),
    });

  return (
    <DetailTable
      label="Notifications"
      columns={columns}
      rows={rows}
      rowKey={(r) => `${r.index}-${r.entry.address}`}
      empty="No notifications."
    />
  );
}
