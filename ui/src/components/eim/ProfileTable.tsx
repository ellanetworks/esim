import type { ReactNode } from "react";
import { Stack } from "@mui/material";
import DetailTable, { type DetailColumn } from "@/components/DetailTable";

export interface ProfileFields {
  iccid?: string | null;
  isdp_aid?: string | null;
  state?: string | null;
  class?: string | null;
  name?: string | null;
  service_provider_name?: string | null;
  nickname?: string | null;
  fallback_attribute?: boolean | null;
}

export type ProfileNoteColumn = "state" | "fallback";

const capital = (s?: string | null) =>
  s ? s[0].toUpperCase() + s.slice(1) : "—";

const yesNo = (v?: boolean | null) =>
  v === true ? "Yes" : v === false ? "No" : "—";

export default function ProfileTable<T extends ProfileFields>({
  label,
  profiles,
  empty,
  action,
  iccid,
  note,
}: {
  label: string;
  profiles: T[];
  empty: string;
  action?: (p: T) => ReactNode;
  iccid?: (p: T) => ReactNode;
  note?: (p: T, column: ProfileNoteColumn) => ReactNode;
}) {
  const withNote = (p: T, column: ProfileNoteColumn, value: ReactNode) => {
    const extra = note?.(p, column);
    if (!extra) return value;
    return (
      <Stack spacing={0.5} sx={{ alignItems: "flex-start" }}>
        <span>{value}</span>
        {extra}
      </Stack>
    );
  };
  const columns: DetailColumn<T>[] = [
    {
      header: "ICCID",
      cell: (p) => (iccid ? iccid(p) : (p.iccid ?? "—")),
    },
    { header: "Name", cell: (p) => p.name || "—" },
    {
      header: "Service provider",
      cell: (p) => p.service_provider_name || "—",
    },
    { header: "Nickname", cell: (p) => p.nickname || "—" },
    { header: "Class", cell: (p) => capital(p.class) },
    {
      header: "State",
      cell: (p) => withNote(p, "state", capital(p.state)),
    },
    {
      header: "Fallback",
      cell: (p) => withNote(p, "fallback", yesNo(p.fallback_attribute)),
    },
  ];
  if (action) columns.push({ header: "Actions", cell: action, align: "right" });

  return (
    <DetailTable
      label={label}
      rows={profiles}
      rowKey={(p) => p.iccid ?? p.isdp_aid ?? JSON.stringify(p)}
      empty={empty}
      columns={columns}
    />
  );
}
