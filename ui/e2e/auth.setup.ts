import { test as setup } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import {
  ADMIN_EMAIL,
  ADMIN_PASSWORD,
  adminToken,
  AUTH_DIR,
  ensureInitialized,
  ensureUser,
  send,
} from "./api";
import { AUDITOR, ROLES, ROLE_PASSWORD } from "./roles";

const SESSION_FILE = `${AUTH_DIR}/admin.json`;
const TOKEN_FILE = `${AUTH_DIR}/admin-token.txt`;

setup("authenticate", async ({ request }) => {
  await ensureInitialized(request);

  const response = await send(request, "post", "/api/v1/auth/login", {
    data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
  });

  if (!response.ok()) {
    throw new Error(
      `could not authenticate: ${response.status()} ${await response.text()}`,
    );
  }

  await request.storageState({ path: SESSION_FILE });

  const { result } = (await response.json()) as { result: { token: string } };

  mkdirSync(AUTH_DIR, { recursive: true });
  writeFileSync(TOKEN_FILE, result.token);
});

setup("seed the other roles", async ({ request, playwright, baseURL }) => {
  const token = await adminToken(request);

  for (const role of [...Object.values(ROLES), AUDITOR]) {
    await ensureUser(request, token, role.email, ROLE_PASSWORD, role.roleId);

    const context = await playwright.request.newContext({ baseURL });
    const response = await context.post("/api/v1/auth/login", {
      data: { email: role.email, password: ROLE_PASSWORD },
    });

    if (!response.ok()) {
      throw new Error(
        `${role.email} could not log in: ${response.status()} ${await response.text()}`,
      );
    }

    await context.storageState({ path: role.session });
    await context.dispose();
  }
});
