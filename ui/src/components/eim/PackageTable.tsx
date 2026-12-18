import type { ReactNode } from "react";
import { Link, Stack, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import { EimPackageStateChip } from "@/components/chips";
import DetailTable, { type DetailColumn } from "@/components/DetailTable";
import {
  eimPackageKindLabels,
  eimPackageReasonLabel,
  type EimPackage,
} from "@/queries/eim";
import { formatTimestamp } from "@/utils/dates";

export default function PackageTable({
  label,
  packages,
  empty,
  action,
}: {
  label: string;
  packages: EimPackage[];
  empty: string;
  action?: (p: EimPackage) => ReactNode;
}) {
  const columns: DetailColumn<EimPackage>[] = [
    {
      header: "Package",
      cell: (p) => (
        <Link
          component={RouterLink}
          to={`/packages/${p.id}`}
          variant="body2"
          sx={{ color: "link", textDecoration: "underline" }}
        >
          {p.id}
        </Link>
      ),
    },
    { header: "Kind", cell: (p) => eimPackageKindLabels[p.kind] ?? p.kind },
    {
      header: "State",
      cell: (p) => {
        const reason = eimPackageReasonLabel(p);
        return (
          <Stack spacing={0.5} sx={{ alignItems: "flex-start" }}>
            <EimPackageStateChip state={p.state} />
            {reason && (
              <Typography
                variant="caption"
                sx={{
                  color: "text.secondary",
                  whiteSpace: "normal",
                  maxWidth: 220,
                }}
              >
                {reason}
              </Typography>
            )}
          </Stack>
        );
      },
    },
    {
      header: "Counter value",
      cell: (p) => p.counter_value ?? "—",
      align: "right",
    },
    { header: "Created by", cell: (p) => p.created_by },
    { header: "Created", cell: (p) => formatTimestamp(p.created_at) },
  ];
  if (action) columns.push({ header: "Actions", cell: action, align: "right" });

  return (
    <DetailTable
      label={label}
      rows={packages}
      rowKey={(p) => String(p.id)}
      empty={empty}
      columns={columns}
    />
  );
}
