import { vi } from "vitest";
import type {
  EimIdentity,
  EimPackage,
  EimPackageDetail,
  EUICC,
  EUICCProfiles,
  ProfileOperation,
} from "@/queries/eim";
import { page } from "@/test/fixtures";
import { json, stubApi } from "@/test/render";

export const EID = "89049032123451234512345678900168";
export const OTHER_EID = "89049032123451234512345678901332";
export const ICCID = "8901000000000000001";
export const OTHER_ICCID = "8901000000000000019";

export const PEM =
  "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

export const euicc: EUICC = {
  eid: EID,
  counter_value: 3,
  max_counter_value: 8388607,
  association_token: 7,
  euicc_certificate: PEM,
  eum_certificate: PEM,
  euicc_info2: "AQI=",
  max_package_size: 1024,
  last_seq_number: 2,
  created_at: "2026-12-01T12:00:00.000Z",
  updated_at: "2026-12-01T12:00:00.000Z",
  last_seen_at: "2026-12-02T08:30:00.000Z",
};

export const newEuicc: EUICC = {
  eid: OTHER_EID,
  counter_value: 0,
  max_counter_value: 8388607,
  max_package_size: 0,
  last_seq_number: 0,
  created_at: "2026-12-03T12:00:00.000Z",
  updated_at: "2026-12-03T12:00:00.000Z",
};

export const pkg = (
  id: number,
  patch: Partial<EimPackage> = {},
): EimPackage => ({
  id,
  eid: EID,
  kind: "psmo",
  state: "done",
  counter_value: id,
  transaction_id: "0A0B",
  deliveries: 1,
  created_by: "admin@example.com",
  created_at: "2026-12-02T09:00:00.000Z",
  updated_at: "2026-12-02T09:00:00.000Z",
  ...patch,
});

export const listed: EimPackageDetail = {
  ...pkg(2),
  der: "MAoCAQE=",
  results: [
    {
      id: 11,
      kind: "euicc_package_result",
      verified: true,
      pending: false,
      seq_number: 2,
      received_at: "2026-12-02T09:05:00.000Z",
      outcome: {
        status: "executed",
        seq_number: 2,
        commands: [{ command: "listProfileInfo", ok: true, profiles: 1 }],
      },
      profiles: [
        {
          iccid: ICCID,
          isdp_aid: "A0000005591010FFFFFFFF8900001100",
          state: "enabled",
          class: "operational",
          name: "Ella IoT",
          service_provider_name: "Ella",
          fallback_attribute: true,
        },
        {
          iccid: OTHER_ICCID,
          state: "disabled",
          class: "test",
          name: "Ella Test",
          fallback_attribute: false,
        },
      ],
      der: "vy0DAgEB",
    },
  ],
};

export const identity: EimIdentity = {
  eim_id: "eim.example.com",
  eim_id_type: "fqdn",
  fqdn: "eim.example.com",
  esipa_address: "0.0.0.0:5051",
  public_key: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
};

export interface Call {
  method: string;
  path: string;
  query?: string;
  body?: unknown;
}

export const inventory = (): EUICCProfiles => ({
  listed_at: "2026-12-02T09:05:00.000Z",
  profiles: [
    {
      iccid: ICCID,
      isdp_aid: "A0000005591010FFFFFFFF8900001100",
      state: "enabled",
      class: "operational",
      name: "Ella IoT",
      service_provider_name: "Ella",
      fallback_attribute: true,
      updated_at: "2026-12-02T09:05:00.000Z",
      source: "list",
      source_package_id: 2,
      pending: [],
    },
    {
      iccid: OTHER_ICCID,
      state: "disabled",
      class: "test",
      name: "Ella Test",
      fallback_attribute: false,
      updated_at: "2026-12-02T09:10:00.000Z",
      source: "result",
      source_package_id: 5,
      pending: [],
    },
  ],
});

const PSMO_OPERATIONS: Record<string, ProfileOperation> = {
  enable: "enable",
  disable: "disable",
  delete: "delete",
  set_fallback_attribute: "set_fallback_attribute",
  unset_fallback_attribute: "unset_fallback_attribute",
};

export interface EimApi {
  packages?: EimPackage[];
  profiles?: EUICCProfiles;
  euiccPatch?: Partial<EUICC>;
  deleteStatus?: number;
}

export const serveEim = ({
  packages,
  profiles = inventory(),
  euiccPatch = {},
  deleteStatus = 200,
}: EimApi = {}) => {
  const all = packages ?? [
    pkg(4, { kind: "download", state: "queued", counter_value: undefined }),
    pkg(3, { state: "queued" }),
    pkg(2),
    pkg(1, {
      kind: "eco",
      state: "failed",
      reason: "delivery_limit",
      deliveries: 3,
    }),
  ];
  const calls: Call[] = [];
  const record = (url: URL, init?: RequestInit) =>
    calls.push({
      method: String(init?.method ?? "GET"),
      path: url.pathname,
      ...(url.search && { query: url.search }),
      ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}),
    });
  const queued = (id: number, kind: EimPackage["kind"]) =>
    json(201, {
      result: pkg(id, { kind, state: "queued", created_by: "me" }),
    });

  const routes: Record<string, (url: URL, init?: RequestInit) => Response> = {
    "/api/v1/euiccs": (url, init) => {
      record(url, init);
      if (init?.method === "POST") {
        return json(201, { result: newEuicc });
      }
      const prefix = url.searchParams.get("eid") ?? "";
      return json(200, {
        result: page([euicc, newEuicc].filter((e) => e.eid.startsWith(prefix))),
      });
    },
    [`/api/v1/euiccs/${EID}`]: (url, init) => {
      if (init?.method === "DELETE") {
        record(url, init);
        return deleteStatus === 200
          ? json(200, { result: { message: "eUICC deleted successfully" } })
          : json(deleteStatus, {
              error:
                "The eUICC has eIM Packages that are queued or waiting for a result",
            });
      }
      return json(200, { result: { ...euicc, ...euiccPatch } });
    },
    [`/api/v1/euiccs/${EID}/profiles`]: () => json(200, { result: profiles }),
    [`/api/v1/euiccs/${EID}/psmos`]: (url, init) => {
      record(url, init);
      const body = JSON.parse(String(init?.body)) as {
        psmos: Record<string, { iccid?: string }>[];
      };
      for (const psmo of body.psmos) {
        for (const [name, args] of Object.entries(psmo)) {
          const operation = PSMO_OPERATIONS[name];
          if (!operation) continue;
          const target = profiles.profiles.find((p) =>
            operation === "unset_fallback_attribute"
              ? p.fallback_attribute
              : p.iccid === args.iccid,
          );
          target?.pending.push({ package_id: 9, operation, state: "queued" });
        }
      }
      return queued(9, "psmo");
    },
    [`/api/v1/euiccs/${EID}/ecos`]: (url, init) => {
      record(url, init);
      return queued(10, "eco");
    },
    [`/api/v1/euiccs/${EID}/downloads`]: (url, init) => {
      record(url, init);
      return queued(12, "download");
    },
    "/api/v1/packages": (url) => {
      const q = url.searchParams;
      const items = all.filter(
        (p) =>
          (!q.get("eid") || p.eid === q.get("eid")) &&
          (!q.get("state") || p.state === q.get("state")) &&
          (!q.get("kind") || p.kind === q.get("kind")),
      );
      return json(200, { result: page(items) });
    },
    "/api/v1/eim": () => json(200, { result: identity }),
    "/api/v1/eim/configuration-data": (url, init) => {
      record(url, init);
      return json(200, { result: { der: "oAMCAQE=", hex: "A003020101" } });
    },
  };
  for (const p of all) {
    routes[`/api/v1/packages/${p.id}`] = () =>
      json(200, {
        result:
          p.id === listed.id ? listed : { ...p, der: "MAA=", results: [] },
      });
    routes[`/api/v1/packages/${p.id}/cancel`] = (url, init) => {
      record(url, init);
      return json(200, { result: { ...p, state: "cancelled" } });
    };
  }

  vi.stubGlobal("fetch", vi.fn(stubApi(routes)));
  return calls;
};
