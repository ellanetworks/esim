import {
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";
import { EID_CHECK_DIGITS, validEIDCheckDigits } from "@/utils/eid";

export interface EUICC {
  eid: string;
  counter_value: number;
  max_counter_value: number;
  association_token?: number;
  euicc_certificate?: string;
  eum_certificate?: string;
  euicc_info1?: string;
  euicc_info2?: string;
  ipa_capabilities?: string;
  max_package_size: number;
  last_seq_number: number;
  created_at: string;
  updated_at: string;
  last_seen_at?: string;
  associated?: boolean;
  disassociated_at?: string;
}

export interface RegisterEUICCParams {
  eid: string;
  counter_value?: number;
  euicc_certificate?: string;
  eum_certificate?: string;
}

export const EIM_PACKAGE_STATES = [
  "queued",
  "delivered",
  "running",
  "unverified",
  "done",
  "failed",
  "cancelled",
] as const;

export type EimPackageState = (typeof EIM_PACKAGE_STATES)[number];

export const eimPackageStateLabels: Record<EimPackageState, string> = {
  queued: "Queued",
  delivered: "Delivered",
  running: "Running",
  unverified: "Unverified",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};

export const EIM_PACKAGE_KINDS = [
  "psmo",
  "eco",
  "ipa_euicc_data",
  "download",
] as const;

export type EimPackageKind = (typeof EIM_PACKAGE_KINDS)[number];

export const eimPackageKindLabels: Record<EimPackageKind, string> = {
  psmo: "PSMO",
  eco: "eCO",
  ipa_euicc_data: "IPA eUICC data",
  download: "Download",
};

export type EimPackageReason =
  | "rolled_back"
  | "disassociated"
  | "cancelled_after_delivery"
  | "delivery_limit";

export const eimPackageReasonLabel = (p: EimPackage): string | undefined => {
  switch (p.reason) {
    case "rolled_back":
      return "Rolled back by the device";
    case "disassociated":
      return "The eIM was removed from this device";
    case "cancelled_after_delivery":
      return "Cancelled after delivery: the device may still run it";
    case "delivery_limit":
      return `No result after ${p.deliveries} ${p.deliveries === 1 ? "delivery" : "deliveries"}`;
    default:
      return undefined;
  }
};

export interface EimPackage {
  id: number;
  eid: string;
  kind: EimPackageKind;
  state: EimPackageState;
  counter_value?: number;
  transaction_id: string;
  association_token?: number;
  deliveries: number;
  reason?: EimPackageReason;
  created_by: string;
  created_at: string;
  updated_at: string;
  delivered_at?: string;
  completed_at?: string;
}

export interface CommandOutcome {
  command: string;
  ok: boolean;
  code?: number;
  association_token?: number;
  profiles?: number;
  eim_ids?: string[];
}

export interface Outcome {
  status: string;
  mode?: "direct" | "indirect";
  iccid?: string;
  transaction_id?: string;
  smdp_address?: string;
  error_code?: number;
  seq_number?: number;
  association_token?: number;
  commands?: CommandOutcome[];
  detail?: string;
}

export interface ProfileInfo {
  iccid?: string;
  isdp_aid?: string;
  state?: "disabled" | "enabled";
  class?: "test" | "provisioning" | "operational";
  name?: string;
  service_provider_name?: string;
  nickname?: string;
  fallback_attribute: boolean;
}

export interface EimPackageResult {
  id: number;
  kind: "euicc_package_result" | "ipa_euicc_data" | "response_error";
  verified: boolean;
  pending: boolean;
  seq_number?: number;
  received_at: string;
  outcome: Outcome;
  profiles?: ProfileInfo[];
  der: string;
}

export interface EimPackageDetail extends EimPackage {
  der: string;
  results: EimPackageResult[];
}

export const PROFILE_CLASSES = ["test", "provisioning", "operational"] as const;

export type Psmo =
  | { enable: { iccid: string; rollback?: boolean } }
  | { disable: { iccid: string } }
  | { delete: { iccid: string } }
  | {
      list_profile_info: {
        iccid?: string;
        isdp_aid?: string;
        profile_class?: (typeof PROFILE_CLASSES)[number];
        tags?: string;
      };
    }
  | { get_rat: Record<string, never> }
  | {
      configure_immediate_enable: {
        immediate_enable?: boolean;
        default_smdp_oid?: string;
        default_smdp_address?: string;
      };
    }
  | { set_fallback_attribute: { iccid: string } }
  | { unset_fallback_attribute: Record<string, never> }
  | { set_default_dp_address: { address: string } };

export const EIM_ID_TYPES = ["oid", "fqdn", "proprietary"] as const;

export type EimIdType = (typeof EIM_ID_TYPES)[number];

export const EIM_PROTOCOLS = [
  "retrieve_https",
  "retrieve_coaps",
  "inject_https",
  "inject_coaps",
  "proprietary",
] as const;

export type EimProtocol = (typeof EIM_PROTOCOLS)[number];

export interface EimConfigParams {
  eim_id: string;
  eim_id_type?: EimIdType;
  eim_fqdn?: string;
  counter_value?: number;
  association_token?: boolean;
  eim_public_key?: string;
  eim_certificate?: string;
  trusted_eim_public_key_tls?: string;
  trusted_certificate_tls?: string;
  eim_supported_protocols?: EimProtocol[];
  euicc_ci_pkid?: string;
  indirect_profile_download?: boolean;
}

export type Eco =
  | { add_eim: EimConfigParams }
  | { update_eim: EimConfigParams }
  | { delete_eim: { eim_id: string } }
  | { list_eim: Record<string, never> };

export interface QueueDownloadParams {
  activation_code?: string;
  smdp_address?: string;
  matching_id?: string;
}

export const CANCELLABLE_STATES: EimPackageState[] = [
  "queued",
  "delivered",
  "running",
];

export const cancellable = (p: EimPackage) =>
  p.state === "queued" ||
  p.state === "delivered" ||
  (p.kind === "download" && p.state === "running");

export const activationCodeError = (v: string): string | undefined => {
  const parts = v.replace(/^LPA:/, "").split("$");
  return parts.length >= 3 &&
    parts[0] === "1" &&
    parts[1] !== "" &&
    v.length <= 259
    ? undefined
    : "Such as 1$smdp.example.com$MATCHING-ID.";
};

export interface EimIdentity {
  eim_id: string;
  eim_id_type: EimIdType;
  fqdn: string;
  esipa_address: string;
  public_key: string;
}

export interface ExportConfigDataParams {
  counter_value?: number;
  association_token?: boolean;
  trusted_tls_certificate?: string;
  euicc_ci_pkid?: string;
  add_initial_eim_request?: boolean;
}

export interface ConfigurationData {
  der: string;
  hex: string;
}

const EID = /^[0-9]{32}$/;
const EID_PREFIX = /^[0-9]{1,32}$/;
const HEX = /^([0-9A-Fa-f]{2})+$/;
const OID = /^[0-2](\.(0|[1-9][0-9]*))+$/;

export const MAX_REGISTER_COUNTER = 8388606;
export const MAX_EXPORT_COUNTER = 8388607;

export const eidError = (v: string): string | undefined =>
  !EID.test(v)
    ? "32 digits."
    : validEIDCheckDigits(v)
      ? undefined
      : EID_CHECK_DIGITS;

export const eidPrefixError = (v: string): string | undefined =>
  v === "" || EID_PREFIX.test(v) ? undefined : "Up to 32 digits.";

export const hexError = (v: string): string | undefined =>
  HEX.test(v) ? undefined : "Hex bytes, such as 0A1B.";

export const oidError = (v: string): string | undefined =>
  OID.test(v) ? undefined : "A dotted OID, such as 2.999.1.";

const pemError =
  (kind: "CERTIFICATE" | "PUBLIC KEY", label: string) =>
  (v: string): string | undefined =>
    v.includes(`-----BEGIN ${kind}-----`) && v.includes(`-----END ${kind}-----`)
      ? undefined
      : label;

export const certificateError = pemError("CERTIFICATE", "One PEM certificate.");

export const publicKeyError = pemError("PUBLIC KEY", "One PEM public key.");

export const counterError =
  (max: number) =>
  (v: string): string | undefined =>
    /^[0-9]+$/.test(v) && Number(v) <= max ? undefined : `0 to ${max}.`;

const euiccPath = (eid: string) => `/api/v1/euiccs/${encodeURIComponent(eid)}`;

export const listEUICCs = ({
  page = 1,
  perPage = 25,
  eid,
}: PageParams & { eid?: string } = {}) =>
  apiFetch<Page<EUICC>>(
    withQuery("/api/v1/euiccs", { page, per_page: perPage, eid }),
  );

export const getEUICC = (eid: string) => apiFetch<EUICC>(euiccPath(eid));

export const registerEUICC = (params: RegisterEUICCParams) =>
  apiFetch<EUICC>("/api/v1/euiccs", { method: "POST", body: params });

export const deleteEUICC = (eid: string) =>
  apiFetch<void>(euiccPath(eid), { method: "DELETE" });

export const queuePSMOs = (eid: string, psmos: Psmo[]) =>
  apiFetch<EimPackage>(`${euiccPath(eid)}/psmos`, {
    method: "POST",
    body: { psmos },
  });

export const queueECOs = (eid: string, ecos: Eco[]) =>
  apiFetch<EimPackage>(`${euiccPath(eid)}/ecos`, {
    method: "POST",
    body: { ecos },
  });

export const queueDownload = (eid: string, params: QueueDownloadParams) =>
  apiFetch<EimPackage>(`${euiccPath(eid)}/downloads`, {
    method: "POST",
    body: params,
  });

export const cancelEimPackage = (id: number) =>
  apiFetch<EimPackage>(`/api/v1/packages/${id}/cancel`, { method: "POST" });

export interface EimPackageFilter extends PageParams {
  eid?: string;
  state?: EimPackageState;
  kind?: EimPackageKind;
}

export const listEimPackages = ({
  page = 1,
  perPage = 25,
  eid,
  state,
  kind,
}: EimPackageFilter = {}) =>
  apiFetch<Page<EimPackage>>(
    withQuery("/api/v1/packages", {
      page,
      per_page: perPage,
      eid,
      state,
      kind,
    }),
  );

export const getEimPackage = (id: number | string) =>
  apiFetch<EimPackageDetail>(
    `/api/v1/packages/${encodeURIComponent(String(id))}`,
  );

export type ProfileOperation =
  | "enable"
  | "disable"
  | "delete"
  | "set_fallback_attribute"
  | "unset_fallback_attribute";

export interface PendingProfileChange {
  package_id: number;
  operation: ProfileOperation;
  state: "queued" | "delivered" | "running";
}

export interface EUICCProfile {
  iccid: string;
  isdp_aid?: string | null;
  state?: "disabled" | "enabled" | null;
  class?: "test" | "provisioning" | "operational" | null;
  name?: string | null;
  service_provider_name?: string | null;
  nickname?: string | null;
  fallback_attribute?: boolean | null;
  fallback_allowed?: boolean | null;
  ecall_indication?: boolean | null;
  updated_at: string;
  source: "list" | "result" | "download";
  source_package_id?: number | null;
  pending: PendingProfileChange[];
}

export interface EUICCProfiles {
  listed_at?: string | null;
  profiles: EUICCProfile[];
}

export const getEUICCProfiles = (eid: string) =>
  apiFetch<EUICCProfiles>(`${euiccPath(eid)}/profiles`);

export const getEimIdentity = () => apiFetch<EimIdentity>("/api/v1/eim");

export const exportConfigurationData = (params: ExportConfigDataParams) =>
  apiFetch<ConfigurationData>("/api/v1/eim/configuration-data", {
    method: "POST",
    body: params,
  });
