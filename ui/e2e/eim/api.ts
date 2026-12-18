import type { APIRequestContext } from "@playwright/test";
import { json, send } from "../api";

export const euiccPath = (eid: string) => `/api/v1/euiccs/${eid}`;

export async function resetEUICC(
  request: APIRequestContext,
  token: string,
  eid: string,
): Promise<void> {
  const { items } = await json<{ items: { id: number; state: string }[] }>(
    request,
    "get",
    `/api/v1/packages?eid=${eid}&per_page=100`,
    { token },
  );
  for (const p of items) {
    if (["queued", "delivered", "running"].includes(p.state)) {
      await send(request, "post", `/api/v1/packages/${p.id}/cancel`, { token });
    }
  }
  const response = await send(request, "delete", euiccPath(eid), { token });
  if (!response.ok() && response.status() !== 404) {
    throw new Error(
      `could not delete ${eid}: ${response.status()} ${await response.text()}`,
    );
  }
}

export async function ensureEUICC(
  request: APIRequestContext,
  token: string,
  eid: string,
): Promise<void> {
  if ((await send(request, "get", euiccPath(eid), { token })).ok()) return;
  const response = await send(request, "post", "/api/v1/euiccs", {
    token,
    data: { eid },
  });
  if (!response.ok() && response.status() !== 409) {
    throw new Error(
      `could not register ${eid}: ${response.status()} ${await response.text()}`,
    );
  }
}
