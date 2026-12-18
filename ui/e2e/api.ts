import type { APIRequestContext } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";

export const AUTH_DIR = process.env.ELLA_E2E_AUTH_DIR ?? "e2e/.auth";
const TOKEN_FILE = `${AUTH_DIR}/admin-token.txt`;

export const ADMIN_EMAIL = "e2e-admin@ellanetworks.com";
export const ADMIN_PASSWORD = "E2eAdminPassw0rd!";

export const RoleID = {
  Admin: 1,
  ReadOnly: 2,
  NetworkManager: 3,
  Auditor: 4,
} as const;

type Method = "get" | "post" | "put" | "delete";

export async function send(
  request: APIRequestContext,
  method: Method,
  path: string,
  opts: { token?: string; data?: unknown } = {},
) {
  return request[method](path, {
    data: opts.data as never,
    headers: opts.token ? { Authorization: `Bearer ${opts.token}` } : undefined,
  });
}

export async function json<T>(
  request: APIRequestContext,
  method: Method,
  path: string,
  opts: { token?: string; data?: unknown } = {},
): Promise<T> {
  const response = await send(request, method, path, opts);

  if (!response.ok()) {
    throw new Error(
      `${method.toUpperCase()} ${path} -> ${response.status()} ${await response.text()}`,
    );
  }

  const body = await response.text();
  if (!body) return undefined as T;
  return (JSON.parse(body) as { result: T }).result;
}

export async function isInitialized(
  request: APIRequestContext,
): Promise<boolean> {
  const status = await json<{ initialized: boolean }>(
    request,
    "get",
    "/api/v1/status",
  );
  return status.initialized;
}

export async function ensureInitialized(
  request: APIRequestContext,
): Promise<void> {
  if (await isInitialized(request)) return;

  const response = await send(request, "post", "/api/v1/init", {
    data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
  });

  if (!response.ok() && !(await isInitialized(request))) {
    throw new Error(
      `could not initialize the SM-DP+: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function adminToken(request: APIRequestContext): Promise<string> {
  await ensureInitialized(request);

  if (existsSync(TOKEN_FILE)) {
    const cached = readFileSync(TOKEN_FILE, "utf8").trim();
    if (cached) return cached;
  }

  const login = await json<{ token: string }>(
    request,
    "post",
    "/api/v1/auth/login",
    { data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD } },
  );
  return login.token;
}

export const userPath = (email: string) =>
  `/api/v1/users/${encodeURIComponent(email)}`;

export async function ensureUser(
  request: APIRequestContext,
  token: string,
  email: string,
  password: string,
  roleId: number,
): Promise<void> {
  if ((await send(request, "get", userPath(email), { token })).ok()) return;

  const response = await send(request, "post", "/api/v1/users", {
    token,
    data: { email, password, role_id: roleId },
  });

  if (
    !response.ok() &&
    !(await send(request, "get", userPath(email), { token })).ok()
  ) {
    throw new Error(
      `could not create ${email}: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function deleteUserIfPresent(
  request: APIRequestContext,
  token: string,
  email: string,
): Promise<void> {
  const response = await send(request, "delete", userPath(email), { token });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(
      `could not delete ${email}: ${response.status()} ${await response.text()}`,
    );
  }
}

export const profileTypePath = (name: string) =>
  `/api/v1/profile-types/${encodeURIComponent(name)}`;

export const profileTypeSettings = {
  isim: true,
  suci_protection_scheme: "profile_a",
  spn: "Ella",
  smsc_address: "15550100",
  hplmnwact: [{ mcc: "001", mnc: "01", access_technologies: ["eutran"] }],
  oplmnwact: [],
  fplmn: [],
  usim_services: [],
  isim_services: [],
  pin: { pin1_enabled: false, pin_attempts: 3, puk_attempts: 10 },
};

export async function ensureProfileType(
  request: APIRequestContext,
  token: string,
  name: string,
): Promise<void> {
  if ((await send(request, "get", profileTypePath(name), { token })).ok()) {
    return;
  }

  const response = await send(request, "post", "/api/v1/profile-types", {
    token,
    data: { name, ...profileTypeSettings },
  });

  if (
    !response.ok() &&
    !(await send(request, "get", profileTypePath(name), { token })).ok()
  ) {
    throw new Error(
      `could not create ${name}: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function deleteProfileTypeIfPresent(
  request: APIRequestContext,
  token: string,
  name: string,
): Promise<void> {
  const response = await send(request, "delete", profileTypePath(name), {
    token,
  });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(
      `could not delete ${name}: ${response.status()} ${await response.text()}`,
    );
  }
}

export const iccidWithCheckDigit = (body: string) => {
  let sum = 0;
  for (let i = 0; i < body.length; i++) {
    let d = Number(body[body.length - 1 - i]);
    if (i % 2 === 0) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return body + String((10 - (sum % 10)) % 10);
};

export const WORKER = (process.env.TEST_PARALLEL_INDEX ?? "0").padStart(2, "0");

export const workerIccid = (file: string, seq: number) =>
  iccidWithCheckDigit(
    `8900010000${file}0${WORKER}${String(seq).padStart(4, "0")}`,
  );

export const workerImsi = (file: string, seq: number) =>
  `001010${file}0${WORKER}${String(seq).padStart(4, "0")}`;

export const profilePath = (iccid: string) =>
  `/api/v1/profiles/${encodeURIComponent(iccid)}`;

const PROFILE_KI = "000102030405060708090a0b0c0d0e0f";
export const PROFILE_OPC = "0102030405060708090a0b0c0d0e0f00";
export const SUCI_PUBLIC_KEY = "5a".repeat(32);
export const profileKi = (imsi: string) => PROFILE_KI.slice(0, 17) + imsi;

export async function ensureProfile(
  request: APIRequestContext,
  token: string,
  iccid: string,
  imsi: string,
  profileType: string,
): Promise<void> {
  await ensureProfileType(request, token, profileType);
  if ((await send(request, "get", profilePath(iccid), { token })).ok()) {
    return;
  }

  const response = await send(request, "post", "/api/v1/profiles", {
    token,
    data: {
      iccid,
      imsi,
      mnc_length: 2,
      profile_type: profileType,
      ki: profileKi(imsi),
      opc: PROFILE_OPC,
      msisdn: `1555${imsi.slice(-7)}`,
      suci: { key_id: 1, public_key: SUCI_PUBLIC_KEY },
    },
  });

  if (
    !response.ok() &&
    !(await send(request, "get", profilePath(iccid), { token })).ok()
  ) {
    throw new Error(
      `could not create ${iccid}: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function deleteProfileIfPresent(
  request: APIRequestContext,
  token: string,
  iccid: string,
): Promise<void> {
  await send(request, "delete", `${profilePath(iccid)}/order`, { token });
  const response = await send(request, "delete", profilePath(iccid), {
    token,
  });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(
      `could not delete ${iccid}: ${response.status()} ${await response.text()}`,
    );
  }
}

export const TRUST_ANCHOR = `-----BEGIN CERTIFICATE-----
MIIBxjCCAWugAwIBAgIURDJIAeOhzV7QQfba1NOqTaJwNDUwCgYIKoZIzj0EAwIw
LzERMA8GA1UECgwIRWxsYSBFMkUxGjAYBgNVBAMMEUUyRSBPcGVyYXRvciBDQSAx
MCAXDTI2MTIxNDIwMjk1OVoYDzIxMjYxMTIwMjAyOTU5WjAvMREwDwYDVQQKDAhF
bGxhIEUyRTEaMBgGA1UEAwwRRTJFIE9wZXJhdG9yIENBIDEwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAQkinlk0Xl4896Kq+0Qi8APYk4hsBL/oHNKLOWAb0TDGROz
jT4lyG7DQSv90hzTu92Nn2OTm3913e1RAKwt64RUo2MwYTAdBgNVHQ4EFgQUyCXH
powdoGJhCOg4pAyAk916EswwHwYDVR0jBBgwFoAUyCXHpowdoGJhCOg4pAyAk916
EswwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID
SQAwRgIhAPlRrsHHCLgohrk9G2YfOiE11n7cLlcfKRRav1DCg+h9AiEAvIGMRAYp
0vjfnz4Fk6hglHX9seGe/TySzjCz5r7M65A=
-----END CERTIFICATE-----
`;

export const OTHER_TRUST_ANCHOR = `-----BEGIN CERTIFICATE-----
MIIBxTCCAWugAwIBAgIUZw/LY4Xkxz0GCvW1B3buKqw24l4wCgYIKoZIzj0EAwIw
LzERMA8GA1UECgwIRWxsYSBFMkUxGjAYBgNVBAMMEUUyRSBPcGVyYXRvciBDQSAy
MCAXDTI2MTIxNDIwMjk1OVoYDzIxMjYxMTIwMjAyOTU5WjAvMREwDwYDVQQKDAhF
bGxhIEUyRTEaMBgGA1UEAwwRRTJFIE9wZXJhdG9yIENBIDIwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASXlmKUh1tPUceY1EkbT4y9SuR5T2yHvM4j/FyNl1MpzmNi
AC6xltHaCWFiSBh+qsW7Bp/B7Ke86a1ifCD3uKcBo2MwYTAdBgNVHQ4EFgQUVovS
cOUV33GR24Q1X/E/t9TmNDQwHwYDVR0jBBgwFoAUVovScOUV33GR24Q1X/E/t9Tm
NDQwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID
SAAwRQIgOzfCeFXiNPXGUa5oTZ/NF7kaPWRKfHsZ0eabwDzFTzcCIQCsAIaudVbg
MV9qn/6Z6W+2QqH3hTpzm7WroRj2gnXysA==
-----END CERTIFICATE-----
`;

export const ROLES_TRUST_ANCHOR = `-----BEGIN CERTIFICATE-----
MIIBxTCCAWugAwIBAgIUfOHMdrs7ziliBNKq+MsMueX9qRAwCgYIKoZIzj0EAwIw
LzERMA8GA1UECgwIRWxsYSBFMkUxGjAYBgNVBAMMEUUyRSBPcGVyYXRvciBDQSAz
MCAXDTI2MTIxNDIyMDc0OFoYDzIxMjYxMTIwMjIwNzQ4WjAvMREwDwYDVQQKDAhF
bGxhIEUyRTEaMBgGA1UEAwwRRTJFIE9wZXJhdG9yIENBIDMwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAS726zaDpVrb7gK2hIoKMzrZYqsR6re8r13NTBoAxsQwPW+
IaLY1Dq3DMZrCr53lkOmmOlJCJ009ptHrybt4exko2MwYTAdBgNVHQ4EFgQUTKAg
1zclfsflveoMrCB/6s91ruAwHwYDVR0jBBgwFoAUTKAg1zclfsflveoMrCB/6s91
ruAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID
SAAwRQIgW+SRsKQdD2AgFVaeJKe+OxNTO4suYdGj9c7TS7gOUp8CIQDqAEqpCUVj
sGnYILf8UOX69WoguY6GN9bqS+5Nee9ruA==
-----END CERTIFICATE-----
`;

export const es2plusClientPath = (name: string) =>
  `/api/v1/es2plus-clients/${encodeURIComponent(name)}`;

export async function ensureES2PlusClient(
  request: APIRequestContext,
  token: string,
  name: string,
  functionRequesterIdentifier: string,
): Promise<void> {
  if ((await send(request, "get", es2plusClientPath(name), { token })).ok()) {
    return;
  }

  const response = await send(request, "post", "/api/v1/es2plus-clients", {
    token,
    data: {
      name,
      function_requester_identifier: functionRequesterIdentifier,
      trust_anchor: ROLES_TRUST_ANCHOR,
      notification_url: "",
    },
  });

  if (
    !response.ok() &&
    !(await send(request, "get", es2plusClientPath(name), { token })).ok()
  ) {
    throw new Error(
      `could not create ${name}: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function deleteES2PlusClientIfPresent(
  request: APIRequestContext,
  token: string,
  name: string,
): Promise<void> {
  const response = await send(request, "delete", es2plusClientPath(name), {
    token,
  });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(
      `could not delete ${name}: ${response.status()} ${await response.text()}`,
    );
  }
}
