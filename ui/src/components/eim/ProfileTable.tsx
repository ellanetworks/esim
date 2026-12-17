import DetailTable from "@/components/DetailTable";
import type { ProfileInfo } from "@/queries/eim";

const capital = (s?: string) => (s ? s[0].toUpperCase() + s.slice(1) : "—");

export default function ProfileTable({
  label,
  profiles,
  empty,
}: {
  label: string;
  profiles: ProfileInfo[];
  empty: string;
}) {
  return (
    <DetailTable
      label={label}
      rows={profiles}
      rowKey={(p) => p.iccid ?? p.isdp_aid ?? JSON.stringify(p)}
      empty={empty}
      columns={[
        { header: "ICCID", cell: (p) => p.iccid ?? "—" },
        { header: "Name", cell: (p) => p.name || "—" },
        {
          header: "Service provider",
          cell: (p) => p.service_provider_name || "—",
        },
        { header: "Nickname", cell: (p) => p.nickname || "—" },
        { header: "Class", cell: (p) => capital(p.class) },
        { header: "State", cell: (p) => capital(p.state) },
        {
          header: "Fallback",
          cell: (p) => (p.fallback_attribute ? "Yes" : "No"),
        },
      ]}
    />
  );
}
