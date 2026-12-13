import {
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";

export interface AuditLogRetentionPolicy {
  days: number;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  level: string;
  user: string;
  action: string;
  ip: string;
  details: string;
}

export interface AuditLogFilters {
  start?: string;
  end?: string;
  user?: string;
  action?: string;
}

export const listAuditLogs = ({
  page = 1,
  perPage = 25,
  ...filters
}: PageParams & AuditLogFilters = {}) =>
  apiFetch<Page<AuditLog>>(
    withQuery("/api/v1/logs/audit", {
      page,
      per_page: perPage,
      ...filters,
    }),
  );

export const getAuditLogRetentionPolicy = () =>
  apiFetch<AuditLogRetentionPolicy>("/api/v1/logs/audit/retention");

export const updateAuditLogRetentionPolicy = (days: number) =>
  apiFetch<void>("/api/v1/logs/audit/retention", {
    method: "PUT",
    body: { days },
  });
