import {
  apiFetch,
  withQuery,
  type Page,
  type PageParams,
} from "@/queries/utils";

export interface ES2PlusClientSettings {
  function_requester_identifier: string;
  trust_anchor: string;
  notification_url: string;
}

export interface ES2PlusClient extends ES2PlusClientSettings {
  name: string;
  trust_anchor_subject: string;
  trust_anchor_expires_at: string;
  created_at: string;
  updated_at: string;
}

const NAME = /^[A-Za-z0-9._-]{1,64}$/;
const OID = /^[0-2](\.(0|[1-9][0-9]*))+$/;

export const clientNameError = (name: string): string | undefined =>
  NAME.test(name)
    ? undefined
    : "1 to 64 letters, digits, dots, underscores or hyphens.";

export const functionRequesterError = (oid: string): string | undefined =>
  OID.test(oid) ? undefined : "A dotted OID, such as 1.3.6.1.4.1.99999.1.";

export const trustAnchorError = (pem: string): string | undefined =>
  pem.includes("-----BEGIN CERTIFICATE-----") &&
  pem.includes("-----END CERTIFICATE-----")
    ? undefined
    : "One PEM certificate.";

export const notificationURLError = (value: string): string | undefined => {
  if (value === "") return undefined;
  try {
    const url = new URL(value);
    if (
      url.protocol === "https:" &&
      url.host !== "" &&
      url.username === "" &&
      url.password === "" &&
      url.search === "" &&
      url.hash === ""
    )
      return undefined;
  } catch {
    return "An https:// URL.";
  }
  return "An https:// URL.";
};

const clientPath = (name: string) =>
  `/api/v1/es2plus-clients/${encodeURIComponent(name)}`;

export const listES2PlusClients = ({
  page = 1,
  perPage = 25,
}: PageParams = {}) =>
  apiFetch<Page<ES2PlusClient>>(
    withQuery("/api/v1/es2plus-clients", { page, per_page: perPage }),
  );

export const createES2PlusClient = (
  name: string,
  settings: ES2PlusClientSettings,
) =>
  apiFetch<void>("/api/v1/es2plus-clients", {
    method: "POST",
    body: { name, ...settings },
  });

export const updateES2PlusClient = (
  name: string,
  settings: ES2PlusClientSettings,
) => apiFetch<void>(clientPath(name), { method: "PUT", body: settings });

export const deleteES2PlusClient = (name: string) =>
  apiFetch<void>(clientPath(name), { method: "DELETE" });
