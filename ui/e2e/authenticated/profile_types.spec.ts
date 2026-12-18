import { expect, test } from "@playwright/test";
import {
  adminToken,
  deleteProfileTypeIfPresent,
  json,
  profileTypePath,
  send,
  WORKER,
} from "../api";

const NAME = `e2e-created-type-${WORKER}`;
const INVALID_NAME = `e2e-invalid-type-${WORKER}`;

test("an admin creates a profile type, edits each card, and deletes it", async ({
  page,
  request,
}) => {
  const token = await adminToken(request);
  await deleteProfileTypeIfPresent(request, token, NAME);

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
  await expect(dialog.getByRole("button", { name: "Create" })).toBeDisabled();
  await dialog.getByLabel(/^SMSC address/).fill("15550199");
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    page.getByText("Profile type created successfully."),
  ).toBeVisible();
  await expect(dialog).toBeHidden();
  await expect(page).toHaveURL(new RegExp(`/profile-types/${NAME}$`));

  expect(
    await json(request, "get", profileTypePath(NAME), { token }),
  ).toMatchObject({
    isim: true,
    suci_protection_scheme: "profile_a",
    spn: "Ella",
    smsc_address: "15550199",
    profile_count: 0,
  });

  await page
    .getByRole("button", { name: "Edit service provider name" })
    .click();
  dialog = page.getByRole("dialog", { name: "Edit Service Provider Name" });
  await dialog
    .getByLabel("SIM service provider name (EF.SPN)")
    .fill("Ella Lab");
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Ella Lab")).toBeVisible();

  await page.getByRole("button", { name: "Edit SMS" }).click();
  dialog = page.getByRole("dialog", { name: "Edit SMS" });
  await dialog.getByLabel(/^SMSC address/).fill("15550100");
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("+15550100")).toBeVisible();

  await page.getByRole("button", { name: "Edit home networks" }).click();
  dialog = page.getByRole("dialog", { name: "Edit Home Networks (HPLMNwAcT)" });
  await dialog.getByRole("textbox", { name: "MCC" }).fill("001");
  await dialog.getByRole("textbox", { name: "MNC" }).fill("01");
  await dialog.getByRole("button", { name: "Add" }).click();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  const home = page.getByRole("table", { name: "Home networks" });
  await expect(home.getByText("LTE")).toBeVisible();
  await expect(home.getByText("5G")).toBeVisible();

  await page.getByRole("button", { name: "Edit USIM services" }).click();
  dialog = page.getByRole("dialog", { name: "Edit USIM Services" });
  await dialog.getByRole("combobox", { name: "Service" }).click();
  await page
    .getByRole("option", { name: "2 — Fixed Dialling Numbers" })
    .click();
  await dialog.getByRole("button", { name: "Add" }).click();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page
      .getByRole("table", { name: "USIM services" })
      .getByText("Fixed Dialling Numbers"),
  ).toBeVisible();

  await page.getByRole("button", { name: "Edit PIN policy" }).click();
  dialog = page.getByRole("dialog", { name: "Edit PIN Policy" });
  await dialog.getByLabel("PIN1 enabled").check();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Edit device display" }).click();
  dialog = page.getByRole("dialog", { name: "Edit Device Display" });
  await dialog.getByLabel(/^Profile name/).fill("Ella Private 5G");
  await dialog.getByLabel("Icon file").setInputFiles({
    name: "icon.png",
    mimeType: "image/png",
    buffer: Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
      "base64",
    ),
  });
  await expect(dialog.getByAltText("Icon")).toBeVisible();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Ella Private 5G")).toBeVisible();

  await page.getByRole("button", { name: "Edit profile policy" }).click();
  dialog = page.getByRole("dialog", { name: "Edit Profile Policy" });
  await expect(dialog.getByLabel("Forbid disabling (PPR1)")).toBeDisabled();
  await dialog.getByLabel("Include the profile owner").check();
  await dialog.getByLabel("Forbid disabling (PPR1)").check();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Included, from the IMSI")).toBeVisible();

  await page.getByRole("button", { name: "Edit notifications" }).click();
  dialog = page.getByRole("dialog", { name: "Edit Notifications" });
  await dialog
    .getByRole("button", { name: /^Remove smdp\.e2e\.example/ })
    .click();
  await dialog.getByLabel("Address").fill("notify.e2e.example");
  await dialog.getByLabel("Install").check();
  await dialog.getByRole("button", { name: "Add" }).click();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page
      .getByRole("table", { name: "Notifications" })
      .getByText("notify.e2e.example"),
  ).toBeVisible();

  expect(
    await json(request, "get", profileTypePath(NAME), { token }),
  ).toMatchObject({
    isim: true,
    suci_protection_scheme: "profile_a",
    spn: "Ella Lab",
    smsc_address: "15550100",
    hplmnwact: [
      { mcc: "001", mnc: "01", access_technologies: ["ngran", "eutran"] },
    ],
    usim_services: [2],
    pin: { pin1_enabled: true, pin_attempts: 3, puk_attempts: 10 },
    metadata: {
      service_provider_name: "Ella",
      profile_name: "Ella Private 5G",
      profile_owner: true,
      profile_policy_rules: ["ppr1"],
      notifications: [{ address: "notify.e2e.example", events: ["install"] }],
    },
  });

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
      name: INVALID_NAME,
      suci_protection_scheme: "profile_c",
      pin: { pin_attempts: 3, puk_attempts: 10 },
    },
  });

  expect(response.status()).toBe(400);
  expect(await response.json()).toEqual({
    error: "suci_protection_scheme: unknown SUCI protection scheme",
  });
});
