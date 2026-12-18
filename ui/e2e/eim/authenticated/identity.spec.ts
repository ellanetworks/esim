import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { assertNoA11yViolations } from "../../a11y";

test("shows the eIM identity and exports the configuration data", async ({
  page,
}) => {
  await page.goto("/eim");
  const card = page.getByRole("region", { name: "eIM", exact: true });
  await expect(card).toContainText("eim.e2e.example");
  await expect(card).toContainText("FQDN");
  await expect(card).toContainText("127.0.0.1:5071");
  await expect(
    page.getByLabel("eIM public key PEM", { exact: true }),
  ).toContainText("BEGIN PUBLIC KEY");
  await expect(page).toHaveTitle("eIM Identity · Ella eIM");
  await assertNoA11yViolations(page, "eIM Identity");

  await page.getByRole("button", { name: "Export configuration data" }).click();
  const dialog = page.getByRole("dialog", {
    name: "Export Configuration Data",
  });
  await assertNoA11yViolations(page, "Export Configuration Data");
  await dialog.getByLabel("Counter value").fill("1");
  await dialog.getByRole("checkbox", { name: /association token/ }).check();

  const hexDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export" }).click();
  const hex = await hexDownload;
  expect(hex.suggestedFilename()).toBe("eim-configuration-data.hex");
  const text = readFileSync(await hex.path(), "utf8");
  expect(text).toMatch(/^[0-9A-F]+\n$/);
  await expect(dialog).toBeHidden();

  await page.getByRole("button", { name: "Export configuration data" }).click();
  await dialog.getByLabel("Counter value").fill("1");
  await dialog.getByRole("checkbox", { name: /association token/ }).check();
  await dialog.getByRole("radio", { name: "DER" }).check();
  const derDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export" }).click();
  const der = await derDownload;
  expect(der.suggestedFilename()).toBe("eim-configuration-data.der");
  const bytes = readFileSync(await der.path());
  expect(bytes.toString("hex").toUpperCase()).toBe(text.trim());
});
