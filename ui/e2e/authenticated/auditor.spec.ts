import { expect, test } from "@playwright/test";
import { AUDITOR } from "../roles";

const REASON = "Your role cannot change the retention policy.";

test.describe("Auditor", () => {
  test.use({ storageState: AUDITOR.session });

  test("lands on the Audit Logs, and cannot open other pages", async ({
    page,
  }) => {
    await page.goto("/");

    await expect(page).toHaveURL(/\/audit-logs$/);
    await expect(
      page.getByRole("heading", { level: 1, name: "Audit Logs" }),
    ).toBeVisible();
    await expect(
      page.getByRole("navigation", { name: "Main" }).getByRole("link"),
    ).toHaveText(["Audit Logs"]);

    for (const path of [
      "/dashboard",
      "/profiles",
      "/users",
      "/es2plus-clients",
    ]) {
      await page.goto(path);
      await expect(page).toHaveURL(/\/audit-logs$/);
    }

    await page.goto("/profile");
    await expect(page.getByText("Auditor", { exact: true })).toBeVisible();
  });

  test("reads the audit logs, but cannot change the retention policy", async ({
    page,
  }) => {
    await page.goto("/audit-logs");

    const edit = page.getByRole("button", {
      name: "Edit audit log retention",
    });
    await expect(edit).toBeDisabled();
    await edit.locator("..").hover();
    await expect(page.getByRole("tooltip")).toContainText(REASON);
  });
});

test.describe("Admin", () => {
  test("changes the retention policy", async ({ page }) => {
    await page.goto("/audit-logs");

    const edit = page.getByRole("button", {
      name: "Edit audit log retention",
    });
    await expect(edit).toBeEnabled();
    await edit.click();

    const dialog = page.getByRole("dialog");
    const days = dialog.getByLabel("Days");
    const next = (await days.inputValue()) === "8" ? "9" : "8";
    await days.fill(next);
    await dialog.getByRole("button", { name: "Update" }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByText("Retention:")).toContainText(next);
  });
});
