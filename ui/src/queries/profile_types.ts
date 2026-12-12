import {
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";

export type SUCIScheme = "none" | "null" | "profile_a" | "profile_b";

export type AccessTechnology = "utran" | "eutran" | "ngran" | "gsm";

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
  five_g: boolean;
  suci_protection_scheme: SUCIScheme;
  spn: string;
  smsc_address: string;
  hplmnwact: PLMNAccess[];
  oplmnwact: PLMNAccess[];
  fplmn: PLMN[];
  usim_services: number[];
  isim_services: number[];
  pin: PINPolicy;
}

export interface ProfileType extends ProfileTypeSettings {
  name: string;
  created_at: string;
  updated_at: string;
}

export const suciSchemeLabels: Record<SUCIScheme, string> = {
  none: "None",
  null: "Null scheme",
  profile_a: "ECIES Profile A",
  profile_b: "ECIES Profile B",
};

export const accessTechnologyLabels: Record<AccessTechnology, string> = {
  utran: "UTRAN",
  eutran: "E-UTRAN",
  ngran: "NG-RAN",
  gsm: "GSM",
};

export const ACCESS_TECHNOLOGIES: AccessTechnology[] = [
  "eutran",
  "ngran",
  "utran",
  "gsm",
];

export const MAX_PLMNS = 50;
export const MAX_USIM_SERVICE = 136;
export const MAX_ISIM_SERVICE = 112;
export const RESERVED_USIM_SERVICES = [
  19, 20, 27, 33, 42, 43, 85, 122, 123, 124, 125, 126, 133,
];
export const ISIM_EXCLUSIVE_USIM_SERVICES = [95, 99, 115];

export const defaultProfileTypeSettings = (): ProfileTypeSettings => ({
  isim: false,
  five_g: true,
  suci_protection_scheme: "none",
  spn: "",
  smsc_address: "",
  hplmnwact: [],
  oplmnwact: [],
  fplmn: [],
  usim_services: [],
  isim_services: [],
  pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
});

const NAME = /^[A-Za-z0-9._-]{1,64}$/;
const SPN = /^[\x20-\x7e]{0,16}$/;
const SMSC_ADDRESS = /^[0-9]{0,15}$/;
const MCC = /^[0-9]{3}$/;
const MNC = /^[0-9]{2,3}$/;

export const nameError = (name: string): string | undefined =>
  NAME.test(name)
    ? undefined
    : "1 to 64 letters, digits, dots, underscores or hyphens.";

export const spnError = (spn: string): string | undefined =>
  SPN.test(spn) && !/[@$_`]/.test(spn)
    ? undefined
    : "At most 16 printable ASCII characters, without @, $, _ or `.";

export const smscAddressError = (address: string): string | undefined =>
  SMSC_ADDRESS.test(address)
    ? undefined
    : "An E.164 number of at most 15 digits, without +.";

export const plmnError = (p: PLMN): string | undefined => {
  if (!MCC.test(p.mcc)) return "MCC: 3 digits.";
  if (!MNC.test(p.mnc)) return "MNC: 2 or 3 digits.";
  return undefined;
};

export const attemptsError = (n: number): string | undefined =>
  Number.isInteger(n) && n >= 1 && n <= 15 ? undefined : "1 to 15.";

export const parseServices = (text: string): number[] | undefined => {
  const parts = text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
  const numbers = parts.map((s) => (/^[0-9]+$/.test(s) ? Number(s) : NaN));
  return numbers.some(Number.isNaN) ? undefined : numbers;
};

export const usimServicesError = (
  services: number[] | undefined,
  isim: boolean,
): string | undefined => {
  if (services === undefined) return "Numbers, separated by commas.";
  const bad = services.find(
    (s) =>
      s < 1 ||
      s > MAX_USIM_SERVICE ||
      RESERVED_USIM_SERVICES.includes(s) ||
      (isim && ISIM_EXCLUSIVE_USIM_SERVICES.includes(s)),
  );
  return bad === undefined ? undefined : `Service ${bad} cannot be listed.`;
};

export const isimServicesError = (
  services: number[] | undefined,
  isim: boolean,
): string | undefined => {
  if (services === undefined) return "Numbers, separated by commas.";
  if (services.length > 0 && !isim) return "Needs an ISIM.";
  const bad = services.find((s) => s < 1 || s > MAX_ISIM_SERVICE);
  return bad === undefined ? undefined : `Service ${bad} cannot be listed.`;
};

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
  settings: ProfileTypeSettings,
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
