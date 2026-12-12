import { apiFetch } from "@/queries/utils";

export interface Status {
  version: string;
  revision: string;
  initialized: boolean;
  encryption_key?: "file" | "pkcs11";
  encryption_locked?: boolean;
  smdp_address?: string;
}

export const getStatus = (): Promise<Status> =>
  apiFetch<Status>("/api/v1/status");
