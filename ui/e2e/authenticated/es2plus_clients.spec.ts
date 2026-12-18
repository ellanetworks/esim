import { expect, test } from "@playwright/test";
import {
  adminToken,
  deleteES2PlusClientIfPresent,
  deleteProfileIfPresent,
  ensureProfile,
  es2plusClientPath,
  json,
  OTHER_TRUST_ANCHOR,
  send,
  TRUST_ANCHOR,
  WORKER,
  workerIccid,
  workerImsi,
} from "../api";

const NAME = `e2e-created-client-${WORKER}`;
const FRI = `1.3.6.1.4.1.99999.101.${Number(WORKER)}`;
const PROFILE_TYPE = "e2e-es2plus-type";
const ICCID = workerIccid("02", 1);
const IMSI = workerImsi("02", 1);

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ request }) => {
  await deleteES2PlusClientIfPresent(request, await adminToken(request), NAME);
});

test("an admin creates an ES2+ client, edits it, and deletes it", async ({
  page,
  request,
}) => {
  const token = await adminToken(request);

  await page.goto("/");
  await page
    .getByRole("navigation", { name: "Main" })
    .getByRole("link", { name: "ES2+ Clients" })
    .click();
  await expect(page).toHaveURL(/\/es2plus-clients$/);

  await page.getByRole("button", { name: "Create" }).click();
  let dialog = page.getByRole("dialog", { name: "Create ES2+ Client" });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill(NAME);
  await dialog
    .getByRole("textbox", { name: /^Function requester identifier/ })
    .fill(FRI);
  await expect(dialog.getByRole("button", { name: "Create" })).toBeDisabled();
  await dialog
    .getByRole("textbox", { name: /^Trust anchor/ })
    .fill(TRUST_ANCHOR);
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    page.getByText("ES2+ client created successfully."),
  ).toBeVisible();
  await expect(dialog).toBeHidden();

  const grid = page.getByRole("grid", { name: "ES2+ clients" });
  const row = grid.getByRole("row").filter({ hasText: NAME });
  await expect(row).toContainText(FRI);
  await expect(row).toContainText("E2E Operator CA 1");
  await expect(row).toContainText("2126-11-");
  await expect(row.getByRole("gridcell").nth(2)).toHaveText("—");
  await expect(row.getByRole("button")).toHaveCount(0);

  expect(
    await json(request, "get", es2plusClientPath(NAME), { token }),
  ).toMatchObject({
    name: NAME,
    function_requester_identifier: FRI,
    notification_url: "",
  });

  await row.getByRole("link", { name: NAME }).click();
  await expect(page).toHaveURL(new RegExp(`/es2plus-clients/${NAME}$`));
  await expect(
    page.getByRole("heading", { level: 1, name: `ES2+ Clients / ${NAME}` }),
  ).toBeVisible();
  const card = page.getByRole("region", {
    name: "ES2+ Client",
    exact: true,
  });
  const value = (label: string) =>
    card.getByText(label, { exact: true }).locator("..");
  await expect(value("Function requester identifier")).toContainText(FRI);
  await expect(value("Notification URL")).toHaveText("Notification URL—");
  await expect(value("Trust anchor subject")).toContainText(
    "E2E Operator CA 1",
  );
  await expect(value("Trust anchor expires")).toContainText("2126-11-");
  await expect(card.getByLabel("Trust anchor PEM")).toContainText(
    "-----BEGIN CERTIFICATE-----",
  );
  await expect(
    card.getByRole("button", { name: "Copy trust anchor" }),
  ).toBeEnabled();

  await page.getByRole("button", { name: "Edit", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Edit ES2+ Client" });
  await dialog
    .getByRole("textbox", { name: /^Trust anchor/ })
    .fill(OTHER_TRUST_ANCHOR);
  await dialog
    .getByRole("textbox", { name: "Notification URL" })
    .fill("https://bss.e2e.example/es2plus");
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(
    page.getByText("ES2+ client updated successfully."),
  ).toBeVisible();
  await expect(dialog).toBeHidden();
  await expect(value("Trust anchor subject")).toContainText(
    "E2E Operator CA 2",
  );
  await expect(value("Notification URL")).toContainText(
    "https://bss.e2e.example/es2plus",
  );

  expect(
    await json(request, "get", es2plusClientPath(NAME), { token }),
  ).toMatchObject({
    function_requester_identifier: FRI,
    trust_anchor: OTHER_TRUST_ANCHOR,
    notification_url: "https://bss.e2e.example/es2plus",
  });

  await page.getByRole("button", { name: "Delete", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Delete ES2+ Client" });
  await expect(dialog).toContainText(`Delete ${NAME}?`);
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(
    page.getByText("ES2+ client deleted successfully."),
  ).toBeVisible();
  await expect(page).toHaveURL(/\/es2plus-clients$/);
  await expect(grid.getByRole("row").filter({ hasText: NAME })).toHaveCount(0);

  expect(
    (await send(request, "get", es2plusClientPath(NAME), { token })).status(),
  ).toBe(404);
});

test("the API rejects a trust anchor that is not one PEM certificate", async ({
  page,
}) => {
  await page.goto("/es2plus-clients");
  await page.getByRole("button", { name: "Create" }).click();
  const dialog = page.getByRole("dialog", { name: "Create ES2+ Client" });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill(NAME);
  await dialog
    .getByRole("textbox", { name: /^Function requester identifier/ })
    .fill(FRI);
  await dialog
    .getByRole("textbox", { name: /^Trust anchor/ })
    .fill(TRUST_ANCHOR + OTHER_TRUST_ANCHOR);
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    dialog.getByText(/trust_anchor must be one PEM certificate/),
  ).toBeVisible();
});

test("a profile without an ES2+ order shows — in the ES2+ rows", async ({
  page,
  request,
}) => {
  const token = await adminToken(request);
  await deleteProfileIfPresent(request, token, ICCID);
  await ensureProfile(request, token, ICCID, IMSI, PROFILE_TYPE);
  await json(request, "post", `/api/v1/profiles/${ICCID}/order`, {
    token,
    data: {},
  });

  await page.goto(`/profiles/${ICCID}`);
  const card = page.getByRole("region", { name: "ES2+ Notifications" });
  const grid = card.getByRole("grid", { name: "ES2+ notifications" });
  await expect(grid.getByRole("columnheader")).toHaveText([
    "Point",
    "Status",
    "Delivery state",
    "Attempts",
    "Created",
    "Delivered",
  ]);
  await expect(card).toContainText("No ES2+ notifications.");
  const order = page.getByRole("region", { name: "Download Order" });
  for (const label of ["ES2+ client", "SM-DS"]) {
    await expect(
      order.getByText(label, { exact: true }).locator(".."),
    ).toHaveText(`${label}—`);
  }
  await expect(
    page.getByRole("button", { name: "Reveal activation code" }),
  ).toBeEnabled();

  await deleteProfileIfPresent(request, token, ICCID);
});
