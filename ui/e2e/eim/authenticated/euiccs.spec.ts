import { expect, test } from "@playwright/test";
import { assertNoA11yViolations } from "../../a11y";
import { adminToken } from "../../api";
import { resetEUICC } from "../api";

const EID = "89049032123451234512345678900011";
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
    "No verified profile list yet.",
  );
  await assertNoA11yViolations(page, "eUICC");

  await page.getByRole("button", { name: "Queue PSMO" }).click();
  const psmo = page.getByRole("dialog", { name: "Queue PSMO" });
  await assertNoA11yViolations(page, "Queue PSMO");
  await psmo.getByRole("button", { name: "Queue" }).click();
  await expect(psmo).toBeHidden();
  const pending = page.getByRole("table", { name: "Pending packages" });
  await expect(pending.getByRole("row")).toHaveCount(2);
  await expect(pending).toContainText("PSMO");
  await expect(pending).toContainText("Queued");
  await expect(card).toContainText("Counter value3");

  await page.getByRole("button", { name: "Queue eCO" }).click();
  await assertNoA11yViolations(page, "Queue eCO");
  await page
    .getByRole("dialog", { name: "Queue eCO" })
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
  const downloads = page.getByRole("table", { name: "Downloads" });
  await expect(downloads).toContainText("Queued");
  const id = (await downloads.getByRole("link").first().textContent()) ?? "";

  await downloads.getByRole("button", { name: `Cancel package ${id}` }).click();
  const confirm = page.getByRole("dialog", { name: "Cancel Package" });
  await assertNoA11yViolations(page, "Cancel Package");
  await confirm.getByRole("button", { name: "Cancel package" }).click();
  await expect(downloads).toContainText("Cancelled");
  await expect(
    downloads.getByRole("button", { name: /^Cancel package/ }),
  ).toHaveCount(0);

  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page
    .getByRole("dialog", { name: "Delete eUICC" })
    .getByRole("button", { name: "Delete" })
    .click();
  await expect(page.getByText(/^Cannot delete the eUICC:/)).toBeVisible();

  await page.getByRole("link", { name: "All packages of this eUICC" }).click();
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
