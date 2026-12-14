import {
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";

export type SUCIScheme = "none" | "null" | "profile_a" | "profile_b";

export type AccessTechnology = "ngran" | "eutran";

export interface PLMN {
  mcc: string;
  mnc: string;
}

export interface PLMNAccess extends PLMN {
  access_technologies: AccessTechnology[];
}

export interface PINPolicy {
  pin1_enabled: boolean;
  pin_attempts: number;
  puk_attempts: number;
}

export type PPR = "ppr1" | "ppr2";

export type NotificationEvent = "install" | "enable" | "disable" | "delete";

export interface NotificationConfig {
  address: string;
  events: NotificationEvent[];
}

export interface ProfileMetadata {
  service_provider_name: string;
  profile_name: string;
  icon: string;
  profile_owner: boolean;
  profile_policy_rules: PPR[];
  notifications: NotificationConfig[];
}

export interface ProfileTypeSettings {
  isim: boolean;
  suci_protection_scheme: SUCIScheme;
  spn: string;
  smsc_address: string;
  hplmnwact: PLMNAccess[];
  oplmnwact: PLMNAccess[];
  fplmn: PLMN[];
  usim_services: number[];
  isim_services: number[];
  pin: PINPolicy;
  allow_field_test_euiccs: boolean;
  metadata?: ProfileMetadata;
}

export interface ProfileType extends ProfileTypeSettings {
  metadata: ProfileMetadata;
  name: string;
  profile_count: number;
  created_at: string;
  updated_at: string;
}

export const profileTypeSettings = ({
  isim,
  suci_protection_scheme,
  spn,
  smsc_address,
  hplmnwact,
  oplmnwact,
  fplmn,
  usim_services,
  isim_services,
  pin,
  allow_field_test_euiccs,
  metadata,
}: ProfileTypeSettings): ProfileTypeSettings => ({
  isim,
  suci_protection_scheme,
  spn,
  smsc_address,
  hplmnwact,
  oplmnwact,
  fplmn,
  usim_services,
  isim_services,
  pin,
  allow_field_test_euiccs,
  metadata,
});

export const suciSchemeLabels: Record<SUCIScheme, string> = {
  none: "None",
  null: "Null scheme",
  profile_a: "ECIES Profile A",
  profile_b: "ECIES Profile B",
};

export const accessTechnologyLabels: Record<AccessTechnology, string> = {
  ngran: "5G",
  eutran: "LTE",
};

export const ACCESS_TECHNOLOGIES: AccessTechnology[] = ["ngran", "eutran"];

export const MAX_PLMNS = 50;
export const MAX_FPLMNS = 50;

export const USIM_SERVICES: Record<number, string> = {
  2: "Fixed Dialling Numbers",
  10: "Short Message Storage",
  28: "Data download via SMS-PP",
  30: "Call Control by USIM",
  31: "MO-SMS Control by USIM",
  32: "RUN AT COMMAND command",
  34: "Enabled Services Table",
  38: "GSM security context",
  54: "Call control on GPRS by USIM",
  70: "Data download via USSD",
  72: "Additional TERMINAL PROFILE after UICC activation",
  77: "Terminal Applications",
  87: "Call control on EPS PDN connection by USIM",
  93: "Communication Control for IMS by USIM",
  94: "Extended Terminal Applications",
  99: "URI support by UICC",
  100: "Extended EARFCN support",
  103: "Media Type support",
  104: "IMS call disconnection cause",
  105: "URI support for MO SHORT MESSAGE CONTROL",
  113: "URI support for SMS-PP DOWNLOAD",
  127: "Control plane-based steering of UE in VPLMN",
  128: "Call control on PDU Session by USIM",
};

export const ISIM_SERVICES: Record<number, string> = {
  9: "Communication Control for IMS by ISIM",
  11: "URI support by UICC",
  12: "Media Type support",
  13: "IMS call disconnection cause",
  14: "URI support for MO SHORT MESSAGE CONTROL",
  16: "URI support for SMS-PP DOWNLOAD",
};

export const ISIM_EXCLUSIVE_USIM_SERVICES = [99];

export const NOTIFICATION_EVENTS: NotificationEvent[] = [
  "install",
  "enable",
  "disable",
  "delete",
];

export const notificationEventLabels: Record<NotificationEvent, string> = {
  install: "Install",
  enable: "Enable",
  disable: "Disable",
  delete: "Delete",
};

export const MAX_NOTIFICATIONS = 8;
export const MAX_ICON_SIZE = 1024;

export const defaultProfileTypeSettings = (): ProfileTypeSettings => ({
  isim: false,
  suci_protection_scheme: "none",
  spn: "",
  smsc_address: "",
  hplmnwact: [],
  oplmnwact: [],
  fplmn: [],
  usim_services: [],
  isim_services: [],
  pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
  allow_field_test_euiccs: true,
});

const NAME = /^[A-Za-z0-9._-]{1,64}$/;
const SPN = /^[ -#%-?A-Za-z]{0,16}$/;
const SMSC_ADDRESS = /^[0-9]{1,15}$/;
const MCC = /^[0-9]{3}$/;
const MNC = /^[0-9]{2,3}$/;

export const nameError = (name: string): string | undefined =>
  NAME.test(name)
    ? undefined
    : "1 to 64 letters, digits, dots, underscores or hyphens.";

export const spnError = (spn: string): string | undefined =>
  SPN.test(spn)
    ? undefined
    : "At most 16 letters, digits, spaces or !\"#%&'()*+,-./:;<=>?";

const ADDRESS =
  /^(?=.{1,253}(:|$))([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(:[1-9][0-9]{0,4})?$/;

const hasControl = (s: string) =>
  Array.from(s).some((c) => {
    const code = c.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code < 0xa0);
  });

export const deviceSPNError = (name: string): string | undefined =>
  Array.from(name).length <= 32 && !hasControl(name)
    ? undefined
    : "At most 32 characters.";

export const profileNameError = (name: string): string | undefined =>
  Array.from(name).length >= 1 &&
  Array.from(name).length <= 64 &&
  !hasControl(name)
    ? undefined
    : "1 to 64 characters.";

export const notificationAddressError = (
  address: string,
): string | undefined => {
  const port = Number(address.split(":")[1] ?? "1");
  return ADDRESS.test(address) && port <= 65535 && port !== 443
    ? undefined
    : "A domain name with an optional port.";
};

export const iconMediaType = (icon: string) =>
  icon.startsWith("/9j/") ? "image/jpeg" : "image/png";

export const iconError = (bytes: Uint8Array): string | undefined => {
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const jpeg = [0xff, 0xd8, 0xff];
  const starts = (sig: number[]) => sig.every((b, i) => bytes[i] === b);
  if (!starts(png) && !starts(jpeg)) return "Choose a PNG or JPEG image.";
  if (bytes.length > MAX_ICON_SIZE) return "The icon is larger than 1 KB.";
  return undefined;
};

export const smscAddressError = (address: string): string | undefined =>
  SMSC_ADDRESS.test(address)
    ? undefined
    : "An E.164 number of 1 to 15 digits, without +.";

export const samePLMN = (a: PLMN, b: PLMN) =>
  a.mcc === b.mcc && a.mnc === b.mnc;

export const plmnError = (p: PLMN): string | undefined => {
  if (!MCC.test(p.mcc)) return "MCC: 3 digits.";
  if (!MNC.test(p.mnc)) return "MNC: 2 or 3 digits.";
  return undefined;
};

export const attemptsError = (n: number): string | undefined =>
  Number.isInteger(n) && n >= 1 && n <= 15 ? undefined : "1 to 15.";

export const usimServicesError = (
  services: number[],
  isim: boolean,
): string | undefined => {
  const bad = services.find(
    (s) => isim && ISIM_EXCLUSIVE_USIM_SERVICES.includes(s),
  );
  return bad === undefined
    ? undefined
    : `USIM service ${bad} conflicts with the ISIM.`;
};

export const isimServicesError = (
  services: number[],
  isim: boolean,
): string | undefined =>
  services.length > 0 && !isim ? "ISIM services need an ISIM." : undefined;

export const formatPLMN = (p: PLMN) => `${p.mcc}-${p.mnc}`;

export const applications = (t: ProfileTypeSettings) =>
  t.isim ? "USIM, ISIM" : "USIM";

const profileTypePath = (name: string) =>
  `/api/v1/profile-types/${encodeURIComponent(name)}`;

export const listProfileTypes = ({ page = 1, perPage = 25 }: PageParams = {}) =>
  apiFetch<Page<ProfileType>>(
    withQuery("/api/v1/profile-types", { page, per_page: perPage }),
  );

export const getProfileType = (name: string) =>
  apiFetch<ProfileType>(profileTypePath(name));

export const createProfileType = (
  name: string,
  settings: Partial<ProfileTypeSettings>,
) =>
  apiFetch<void>("/api/v1/profile-types", {
    method: "POST",
    body: { name, ...settings },
  });

export const updateProfileType = (
  name: string,
  settings: ProfileTypeSettings,
) => apiFetch<void>(profileTypePath(name), { method: "PUT", body: settings });

export const deleteProfileType = (name: string) =>
  apiFetch<void>(profileTypePath(name), { method: "DELETE" });
