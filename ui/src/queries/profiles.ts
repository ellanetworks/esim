import {
  ApiError,
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";
import { EID_CHECK_DIGITS, validEIDCheckDigits } from "@/utils/eid";

export type ProfileState =
  | "available"
  | "allocated"
  | "linked"
  | "confirmed"
  | "released"
  | "downloaded"
  | "installed"
  | "error"
  | "unavailable";

export type FinalState = "available" | "unavailable";

export interface SUCI {
  key_id: number;
  public_key: string;
  routing_indicator?: string;
}

export interface Profile {
  iccid: string;
  imsi: string;
  mnc_length: number;
  profile_type: string;
  msisdn?: string;
  ims_domain?: string;
  suci?: SUCI;
  state: ProfileState;
  created_at: string;
  updated_at: string;
}

export interface CreateProfileParams {
  iccid: string;
  imsi: string;
  mnc_length: number;
  profile_type: string;
  ki: string;
  opc: string;
  msisdn?: string;
  suci?: SUCI;
}

export interface Order {
  iccid: string;
  eid?: string;
  confirmation_code_required: boolean;
  state: ProfileState;
  download_attempts: number;
  created_at: string;
  expires_at?: string;
  es2plus_client?: string;
  smds_address?: string;
  smds_event_registered: boolean;
}

export type DeliveryState = "pending" | "delivered" | "failed";

export interface ES2PlusNotification {
  notification_point_id: number;
  status: string;
  state: DeliveryState;
  attempts: number;
  created_at?: string;
  delivered_at?: string;
}

export const deliveryStateLabels: Record<DeliveryState, string> = {
  pending: "Pending",
  delivered: "Delivered",
  failed: "Failed",
};

export const notificationPointLabels: Record<number, string> = {
  1: "Eligibility check",
  2: "Confirmation",
  3: "Download",
  4: "Installation",
};

export const notificationStatusLabel = (status: string): string =>
  status === "" ? "—" : status === "Executed-Success" ? "Success" : "Failed";

export interface ActivationCode {
  matching_id: string;
  activation_code: string;
}

export type CreatedOrder = Order & ActivationCode;

export interface ProfileCodes {
  pin1: string;
  puk1: string;
  pin2: string;
  puk2: string;
  adm1: string;
}

export interface CreateOrderParams {
  eid?: string;
  confirmation_code?: string;
  expires_at?: string;
}

export const PROFILE_STATES: ProfileState[] = [
  "available",
  "allocated",
  "linked",
  "confirmed",
  "released",
  "downloaded",
  "installed",
  "error",
  "unavailable",
];

export const profileStateLabels: Record<ProfileState, string> = {
  available: "Available",
  allocated: "Allocated",
  linked: "Linked",
  confirmed: "Confirmed",
  released: "Released",
  downloaded: "Downloaded",
  installed: "Installed",
  error: "Error",
  unavailable: "Unavailable",
};

const ICCID = /^89[0-9]{16,18}$/;
const IMSI = /^[0-9]{6,15}$/;
const KEY = /^[0-9A-Fa-f]{32}$/;
const MSISDN = /^[0-9]{0,15}$/;
const EID = /^[0-9]{32}$/;
const PUBLIC_KEY = /^([0-9A-Fa-f]{2})+$/;
const ROUTING_INDICATOR = /^[0-9]{0,4}$/;

export const luhnValid = (digits: string) => {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
};

export const iccidError = (iccid: string): string | undefined => {
  if (!ICCID.test(iccid)) return "18 to 20 digits, starting with 89.";
  if (!luhnValid(iccid)) return "The check digit is wrong.";
  return undefined;
};

export const imsiError = (imsi: string): string | undefined =>
  IMSI.test(imsi) ? undefined : "6 to 15 digits.";

export const keyError = (key: string): string | undefined =>
  KEY.test(key) ? undefined : "32 hexadecimal digits.";

export const msisdnError = (msisdn: string): string | undefined =>
  MSISDN.test(msisdn) ? undefined : "At most 15 digits, without +.";

export const eidError = (eid: string): string | undefined =>
  eid === ""
    ? undefined
    : !EID.test(eid)
      ? "32 digits."
      : validEIDCheckDigits(eid)
        ? undefined
        : EID_CHECK_DIGITS;

export const keyIdError = (id: string): string | undefined =>
  /^[0-9]{1,3}$/.test(id) && Number(id) <= 255 ? undefined : "0 to 255.";

export const publicKeyError = (key: string): string | undefined =>
  PUBLIC_KEY.test(key) ? undefined : "Hexadecimal bytes.";

export const routingIndicatorError = (ri: string): string | undefined =>
  ROUTING_INDICATOR.test(ri) ? undefined : "At most 4 digits.";

const profilePath = (iccid: string) =>
  `/api/v1/profiles/${encodeURIComponent(iccid)}`;

const orderPath = (iccid: string) => `${profilePath(iccid)}/order`;

export const listProfiles = ({
  page = 1,
  perPage = 25,
  profileType,
  state,
}: PageParams & { profileType?: string; state?: ProfileState } = {}) =>
  apiFetch<Page<Profile>>(
    withQuery("/api/v1/profiles", {
      page,
      per_page: perPage,
      profile_type: profileType,
      state,
    }),
  );

export const getProfile = (iccid: string) =>
  apiFetch<Profile>(profilePath(iccid));

export const createProfile = (params: CreateProfileParams) =>
  apiFetch<void>("/api/v1/profiles", { method: "POST", body: params });

export const deleteProfile = (iccid: string) =>
  apiFetch<void>(profilePath(iccid), { method: "DELETE" });

export const getOrder = async (iccid: string): Promise<Order | null> => {
  try {
    return await apiFetch<Order>(orderPath(iccid));
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
};

export const createOrder = (iccid: string, params: CreateOrderParams) =>
  apiFetch<CreatedOrder>(orderPath(iccid), { method: "POST", body: params });

export const MAX_REASON_LENGTH = 256;

export const getActivationCode = (iccid: string, reason: string) =>
  apiFetch<ActivationCode>(
    withQuery(`${orderPath(iccid)}/activation-code`, { reason }),
  );

export const getProfileCodes = (iccid: string, reason: string) =>
  apiFetch<ProfileCodes>(withQuery(`${profilePath(iccid)}/codes`, { reason }));

export const cancelOrder = (iccid: string, finalState: FinalState) =>
  apiFetch<void>(withQuery(orderPath(iccid), { final_state: finalState }), {
    method: "DELETE",
  });

export const listES2PlusNotifications = (
  iccid: string,
  { page = 1, perPage = 10 }: PageParams = {},
) =>
  apiFetch<Page<ES2PlusNotification>>(
    withQuery(`${profilePath(iccid)}/es2plus-notifications`, {
      page,
      per_page: perPage,
    }),
  );
