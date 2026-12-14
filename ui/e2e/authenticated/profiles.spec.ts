import { expect, test } from "@playwright/test";
import {
  adminToken,
  deleteProfileIfPresent,
  ensureProfile,
  ensureProfileType,
  iccidWithCheckDigit,
  json,
  PROFILE_OPC,
  profileKi,
  profilePath,
  send,
  SUCI_PUBLIC_KEY,
} from "../api";

const PROFILE_TYPE = "e2e-profiles-type";
const ICCID = iccidWithCheckDigit("8900010000000000001");
const IMSI = "001010000000001";
const OTHER_ICCID = iccidWithCheckDigit("8900010000000000002");
const EID = "89049032123451234512345678901235";
const ADM1 = "11111111";
const ES9_PORT = process.env.ELLA_E2E_ES9_PORT ?? "5043";

test.describe.configure({ mode: "serial" });

test.beforeEach(async ({ request }) => {
  const token = await adminToken(request);
  await ensureProfileType(request, token, PROFILE_TYPE);
  await deleteProfileIfPresent(request, token, ICCID);
  await deleteProfileIfPresent(request, token, OTHER_ICCID);
});

test("an admin creates a profile, orders its download, cancels it, and deletes it", async ({
  page,
  request,
}) => {
  const token = await adminToken(request);

  await page.goto("/profiles");
  await page.getByRole("button", { name: "Create" }).click();
  let dialog = page.getByRole("dialog", { name: "Create Profile" });
  await dialog.getByRole("textbox", { name: /^ICCID/ }).fill(ICCID);
  await dialog.getByRole("textbox", { name: /^IMSI/ }).fill(IMSI);
  await dialog.getByRole("combobox", { name: /^Profile type/ }).click();
  await page.getByRole("option", { name: PROFILE_TYPE }).click();
  await dialog.getByRole("textbox", { name: /^Ki/ }).fill(profileKi(IMSI));
  await dialog.getByRole("textbox", { name: /^OPc/ }).fill(PROFILE_OPC);
  await expect(dialog.getByRole("button", { name: "Create" })).toBeDisabled();
  await dialog.getByRole("textbox", { name: /^MSISDN/ }).fill("15550000001");
  await dialog.getByLabel("SUCI home network public key").fill(SUCI_PUBLIC_KEY);
  await dialog.getByLabel("SUCI key identifier").fill("1");
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("Profile created successfully.")).toBeVisible();
  await expect(dialog).toBeHidden();

  expect(
    await json(request, "get", profilePath(ICCID), { token }),
  ).toMatchObject({ iccid: ICCID, imsi: IMSI, state: "available" });

  await page.goto(`/profiles?profile_type=${PROFILE_TYPE}`);
  await expect(page.getByRole("combobox", { name: "Profile type" })).toHaveText(
    PROFILE_TYPE,
  );
  await expect(
    page.getByRole("link", { name: PROFILE_TYPE }).first(),
  ).toHaveAttribute("href", `/profile-types/${PROFILE_TYPE}`);
  await page.getByRole("link", { name: ICCID }).click();
  await expect(page).toHaveURL(new RegExp(`/profiles/${ICCID}$`));
  await expect(
    page.getByRole("button", { name: "Reveal activation code" }),
  ).toBeDisabled();
  await expect(page.getByLabel("QR code not revealed")).toBeVisible();

  await page.getByRole("button", { name: "Reveal codes" }).click();
  dialog = page.getByRole("dialog", { name: "Reveal Codes" });
  await dialog.getByLabel(/^Reason/).fill("Unlock the test SIM");
  await dialog.getByRole("button", { name: "Reveal" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page
      .getByText("PIN1", { exact: true })
      .locator("xpath=following-sibling::*[1]"),
  ).toHaveText("0000");
  await expect(
    page
      .getByText("ADM1", { exact: true })
      .locator("xpath=following-sibling::*[1]"),
  ).toHaveText(/^[0-9]{8}$/);

  await page.getByRole("button", { name: "Create", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Create Download Order" });
  await dialog.getByLabel("EID").fill(EID);
  await dialog.getByLabel(/^Confirmation code/).fill("1234");
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    page.getByText("Download order created successfully."),
  ).toBeVisible();

  const order = await json<{ matching_id: string; activation_code: string }>(
    request,
    "get",
    `${profilePath(ICCID)}/order/activation-code?reason=e2e`,
    { token },
  );
  expect(
    await json(request, "get", `${profilePath(ICCID)}/order`, { token }),
  ).not.toHaveProperty("activation_code");
  expect(order.activation_code).toBe(
    `LPA:1$smdp.e2e.example:${ES9_PORT}$${order.matching_id}$$1`,
  );
  await expect(page.getByText(order.activation_code)).toBeVisible();
  await expect(
    page.getByRole("img", { name: /^QR code of the activation code/ }),
  ).toBeVisible();
  await expect(page.getByText("Released")).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("img", { name: /^QR code of the activation code/ }),
  ).toBeHidden();
  const orderCard = page
    .locator(".MuiCard-root")
    .filter({ has: page.getByRole("heading", { name: "Download Order" }) });
  const before = await orderCard.boundingBox();
  await page.getByRole("button", { name: "Reveal activation code" }).click();
  dialog = page.getByRole("dialog", { name: "Reveal Activation Code" });
  await expect(dialog.getByRole("button", { name: "Reveal" })).toBeDisabled();
  await dialog.getByLabel(/^Reason/).fill("Print the QR code");
  await dialog.getByRole("button", { name: "Reveal" }).click();
  await expect(page.getByText(order.activation_code)).toBeVisible();
  expect(await orderCard.boundingBox()).toEqual(before);
  await page.getByRole("button", { name: "Hide activation code" }).click();
  await expect(page.getByText(order.activation_code)).toBeHidden();
  await expect(page.getByLabel("QR code not revealed")).toBeVisible();
  expect(await orderCard.boundingBox()).toEqual(before);
  await expect(page.getByRole("button", { name: "Delete" })).toBeDisabled();
  await expect(
    page.getByLabel("The profile has a pending download order."),
  ).toBeAttached();

  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Cancel Download Order" });
  await dialog.getByRole("button", { name: "Cancel Order" }).click();
  await expect(
    page.getByText("Download order cancelled successfully."),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Reveal activation code" }),
  ).toBeDisabled();
  await expect(page.getByLabel("QR code not revealed")).toBeVisible();

  await page.getByRole("button", { name: "Delete" }).click();
  dialog = page.getByRole("dialog", { name: "Delete Profile" });
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("Profile deleted successfully.")).toBeVisible();
  await expect(page).toHaveURL(/\/profiles$/);

  expect(
    (await send(request, "get", profilePath(ICCID), { token })).status(),
  ).toBe(404);
});

test("the API never returns the subscriber secrets", async ({ request }) => {
  const token = await adminToken(request);
  const created = await send(request, "post", "/api/v1/profiles", {
    token,
    data: {
      iccid: ICCID,
      imsi: IMSI,
      mnc_length: 2,
      profile_type: PROFILE_TYPE,
      ki: profileKi(IMSI),
      opc: PROFILE_OPC,
      msisdn: "15550000001",
      suci: { key_id: 1, public_key: SUCI_PUBLIC_KEY },
      adm1: ADM1,
    },
  });
  expect(created.status()).toBe(201);

  const body = await (
    await send(request, "get", profilePath(ICCID), { token })
  ).text();
  for (const secret of [profileKi(IMSI), PROFILE_OPC, ADM1]) {
    expect(body).not.toContain(secret);
  }

  expect(
    await json(request, "get", `${profilePath(ICCID)}/codes?reason=e2e`, {
      token,
    }),
  ).toMatchObject({ pin1: "0000", adm1: ADM1 });
});

test("a profile reusing a Ki is refused", async ({ page, request }) => {
  const token = await adminToken(request);
  await ensureProfile(request, token, ICCID, IMSI, PROFILE_TYPE);

  await page.goto("/profiles");
  await page.getByRole("button", { name: "Create" }).click();
  const dialog = page.getByRole("dialog", { name: "Create Profile" });
  await dialog.getByRole("textbox", { name: /^ICCID/ }).fill(OTHER_ICCID);
  await dialog.getByRole("textbox", { name: /^IMSI/ }).fill("001010000000002");
  await dialog.getByRole("combobox", { name: /^Profile type/ }).click();
  await page.getByRole("option", { name: PROFILE_TYPE }).click();
  await dialog.getByRole("textbox", { name: /^Ki/ }).fill(profileKi(IMSI));
  await dialog.getByRole("textbox", { name: /^OPc/ }).fill(PROFILE_OPC);
  await dialog.getByRole("textbox", { name: /^MSISDN/ }).fill("15550000002");
  await dialog.getByLabel("SUCI home network public key").fill(SUCI_PUBLIC_KEY);
  await dialog.getByLabel("SUCI key identifier").fill("1");
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(
    dialog.getByText(/A profile with this Ki already exists/),
  ).toBeVisible();

  expect(
    (await send(request, "get", profilePath(OTHER_ICCID), { token })).status(),
  ).toBe(404);
});
