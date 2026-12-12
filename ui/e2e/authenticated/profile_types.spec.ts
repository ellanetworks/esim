import { expect, test } from "@playwright/test";
import {
  adminToken,
  deleteProfileTypeIfPresent,
  json,
  profileTypePath,
  send,
} from "../api";

const NAME = "e2e-created-type";

test.beforeEach(async ({ request }) => {
  await deleteProfileTypeIfPresent(request, await adminToken(request), NAME);
});

test("an admin creates a profile type, edits it, and deletes it", async ({
  page,
  request,
}) => {
  const token = await adminToken(request);

  await page.goto("/profile-types");
  await page.getByRole("button", { name: "Create" }).click();
  let dialog = page.getByRole("dialog", { name: "Create Profile Type" });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill(NAME);
  await dialog.getByLabel("ISIM application").check();
  await dialog
    .getByRole("combobox", { name: "SUCI protection scheme" })
    .click();
  await page.getByRole("option", { name: "ECIES Profile A" }).click();
  await dialog.getByLabel("Service provider name").fill("Ella");
  await dialog.getByLabel("SMSC address").fill("15550100");
  await dialog.getByRole("button", { name: "Add HPLMNwAcT" }).click();
  await dialog.getByLabel("HPLMNwAcT 1 MCC").fill("001");
  await dialog.getByLabel("HPLMNwAcT 1 MNC").fill("01");
  await dialog.getByLabel("NG-RAN").check();
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    page.getByText("Profile type created successfully."),
  ).toBeVisible();
  await expect(dialog).toBeHidden();

  expect(
    await json(request, "get", profileTypePath(NAME), { token }),
  ).toMatchObject({
    isim: true,
    five_g: true,
    suci_protection_scheme: "profile_a",
    spn: "Ella",
    smsc_address: "15550100",
    hplmnwact: [
      { mcc: "001", mnc: "01", access_technologies: ["eutran", "ngran"] },
    ],
  });

  await page.getByRole("link", { name: NAME }).click();
  await expect(page).toHaveURL(new RegExp(`/profile-types/${NAME}$`));
  await expect(page.getByText("001-01 (E-UTRAN, NG-RAN)")).toBeVisible();
  await expect(page.getByText("+15550100")).toBeVisible();

  await page.getByRole("button", { name: "Edit" }).click();
  dialog = page.getByRole("dialog", { name: "Edit Profile Type" });
  await dialog.getByLabel("PIN1 enabled").check();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(
    page.getByText("Profile type updated successfully."),
  ).toBeVisible();
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Delete" }).click();
  dialog = page.getByRole("dialog", { name: "Delete Profile Type" });
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(
    page.getByText("Profile type deleted successfully."),
  ).toBeVisible();
  await expect(page).toHaveURL(/\/profile-types$/);
  await expect(page.getByRole("link", { name: NAME })).toHaveCount(0);

  expect(
    (await send(request, "get", profileTypePath(NAME), { token })).status(),
  ).toBe(404);
});

test("the API rejects an invalid profile type with the reason", async ({
  request,
}) => {
  const token = await adminToken(request);
  const response = await send(request, "post", "/api/v1/profile-types", {
    token,
    data: {
      name: NAME,
      five_g: false,
      suci_protection_scheme: "profile_a",
      pin: { pin_attempts: 3, puk_attempts: 10 },
    },
  });

  expect(response.status()).toBe(400);
  expect(await response.json()).toEqual({
    error: "suci_protection_scheme: SUCI protection requires 5G",
  });
});
