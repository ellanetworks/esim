import { expect, test } from "@playwright/test";
import { assertNoA11yViolations } from "../../a11y";
import { adminToken } from "../../api";
import { resetEUICC } from "../api";

const EID = "89049032123451234512345678900168";
const ACTIVATION_CODE = "1$smdp.e2e.example$E2E-MATCHING-ID";

test.beforeEach(async ({ request }) => {
  await resetEUICC(request, await adminToken(request), EID);
});

test("registers an eUICC, queues a PSMO and a download, and cancels the download", async ({
  page,
}) => {
  await page.goto("/euiccs");
  await expect(
    page.getByRole("heading", { level: 1, name: /^eUICCs/ }),
  ).toBeVisible();
  await assertNoA11yViolations(page, "eUICCs");

  await page.getByRole("button", { name: "Register" }).click();
  const register = page.getByRole("dialog", { name: "Register eUICC" });
  await assertNoA11yViolations(page, "Register eUICC");
  await register.getByLabel(/^EID/).fill(EID);
  await register.getByLabel("Counter value").fill("2");
  await register.getByRole("button", { name: "Register" }).click();
  await expect(register).toBeHidden();

  await page.getByLabel("EID starts with").fill(EID.slice(0, 31));
  await page
    .getByRole("grid", { name: "eUICCs" })
    .getByRole("link", { name: EID })
    .click();
  await expect(page).toHaveURL(new RegExp(`/euiccs/${EID}$`));
  const card = page.getByRole("region", { name: "eUICC", exact: true });
  await expect(card).toContainText("Never");
  await expect(page.getByRole("table", { name: "Profiles" })).toContainText(
    "No profiles known yet.",
  );
  await assertNoA11yViolations(page, "eUICC");

  await page.getByRole("button", { name: "Device Settings" }).click();
  const psmo = page.getByRole("dialog", { name: "Device Settings" });
  await psmo.getByRole("combobox", { name: /^Setting/ }).click();
  await expect(page.getByRole("option")).toHaveText([
    "Configure immediate enable",
    "Set default SM-DP+ address",
  ]);
  await page.keyboard.press("Escape");
  await assertNoA11yViolations(page, "Device Settings");
  await psmo.getByRole("button", { name: "Cancel" }).click();
  await expect(psmo).toBeHidden();

  await page.getByRole("button", { name: "Refresh profiles" }).click();
  await expect(page.getByText(/^PSMO queued in package \d+\.$/)).toBeVisible();
  const section = page.getByRole("region", { name: "Packages" });
  const packages = section.getByRole("table", { name: "Packages" });
  await expect(packages.getByRole("row")).toHaveCount(2);
  await expect(packages).toContainText("PSMO");
  await expect(packages).toContainText("Queued");
  await expect(card).toContainText("Counter value3");

  await page.getByRole("button", { name: "Manage eIMs" }).click();
  await assertNoA11yViolations(page, "Manage eIMs");
  await page
    .getByRole("dialog", { name: "Manage eIMs" })
    .getByRole("button", { name: "Cancel" })
    .click();

  await page.getByRole("button", { name: "Download a Profile" }).click();
  const download = page.getByRole("dialog", { name: "Download a Profile" });
  await assertNoA11yViolations(page, "Download a Profile");
  await download
    .getByRole("textbox", { name: /^Activation code/ })
    .fill(ACTIVATION_CODE);
  await download.getByRole("button", { name: "Queue" }).click();
  await expect(download).toBeHidden();
  await expect(packages.getByRole("row")).toHaveCount(3);
  await expect(packages.getByRole("row").nth(1)).toContainText("Download");
  const id = (await packages.getByRole("link").first().textContent()) ?? "";

  await packages.getByRole("button", { name: `Cancel package ${id}` }).click();
  const confirm = page.getByRole("dialog", { name: "Cancel Package" });
  await assertNoA11yViolations(page, "Cancel Package");
  await confirm.getByRole("button", { name: "Cancel package" }).click();
  await expect(packages).toContainText("Cancelled");
  const cancelled = packages.getByRole("button", {
    name: `Cancel package ${id}`,
  });
  await expect(cancelled).toBeDisabled();
  await cancelled.locator("..").hover();
  await expect(page.getByRole("tooltip")).toContainText(
    "Only queued or delivered packages and downloads in progress can be cancelled.",
  );
  await expect(section.getByRole("combobox")).toHaveCount(0);

  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Delete eUICC" })
    .getByRole("button", { name: "Delete" })
    .click();
  await expect(page.getByText(/^Cannot delete the eUICC:/)).toBeVisible();

  await section
    .getByRole("link", { name: "All packages of this eUICC" })
    .click();
  await expect(page).toHaveURL(new RegExp(`/packages\\?eid=${EID}$`));
  const grid = page.getByRole("grid", { name: "Packages" });
  await expect(grid.getByRole("row")).toHaveCount(3);
  await expect(grid).toContainText("PSMO");
  await expect(grid).toContainText("Download");
  await assertNoA11yViolations(page, "Packages");

  await page.getByRole("combobox", { name: /^Kind/ }).click();
  await page.getByRole("option", { name: "PSMO" }).click();
  await expect(grid.getByRole("row")).toHaveCount(2);
  await grid.getByRole("link").first().click();
  await expect(page).toHaveURL(/\/packages\/\d+$/);
  await expect(
    page.getByRole("region", { name: "Package", exact: true }),
  ).toContainText("Queued");
  await expect(
    page.getByLabel("Package DER in base64", { exact: true }),
  ).not.toBeEmpty();
  await expect(page.getByText("No result yet.")).toBeVisible();
  await assertNoA11yViolations(page, "Package");
});
