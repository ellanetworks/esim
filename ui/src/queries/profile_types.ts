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
  refuse_field_test_euiccs: boolean;
}

export interface ProfileType extends ProfileTypeSettings {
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
  refuse_field_test_euiccs,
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
  refuse_field_test_euiccs,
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
  refuse_field_test_euiccs: false,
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
