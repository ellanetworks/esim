import { expect, test } from "@playwright/test";
import { assertNoA11yViolations } from "../../a11y";
import { adminToken, json } from "../../api";
import { AUDITOR, ROLES } from "../../roles";
import { ensureEUICC } from "../api";

const EID = "89049032123451234512345678900265";

let packageId = 0;

test.beforeAll(async ({ request }) => {
  const token = await adminToken(request);
  await ensureEUICC(request, token, EID);
  const pkg = await json<{ id: number }>(
    request,
    "post",
    `/api/v1/euiccs/${EID}/psmos`,
    { token, data: { psmos: [{ get_rat: {} }] } },
  );
  packageId = pkg.id;
});

for (const [name, role] of Object.entries(ROLES)) {
  test.describe(name, () => {
    test.use({ storageState: role.session });
    const writes = name === "Network Manager";

    test("lands on the eUICCs, and sees the actions of the role", async ({
      page,
    }) => {
      await page.goto("/");
      await expect(page).toHaveURL(/\/euiccs$/);
      await expect(
        page.getByRole("navigation", { name: "Main" }).getByRole("link"),
      ).toHaveText(["eUICCs", "Packages", "eIM Identity"]);
      const register = page.getByRole("button", { name: "Register" });
      if (writes) await expect(register).toBeEnabled();
      else await expect(register).toBeDisabled();

      await page.goto("/users");
      await expect(page).toHaveURL(/\/euiccs$/);

      await page.goto(`/euiccs/${EID}`);
      await expect(
        page.getByRole("region", { name: "eUICC", exact: true }),
      ).toContainText(EID);
      for (const label of [
        "Refresh profiles",
        "Download a Profile",
        "Device Settings",
        "Delete",
      ]) {
        const button = page.getByRole("button", { name: label, exact: true });
        if (writes) await expect(button).toBeEnabled();
        else await expect(button).toBeDisabled();
      }
      const eco = page.getByRole("button", { name: "Manage eIMs" });
      await expect(eco).toBeDisabled();
      await eco.locator("..").hover();
      await expect(page.getByRole("tooltip")).toContainText(
        "Only Admins can queue eCOs.",
      );
      await assertNoA11yViolations(page, `eUICC as ${name}`);

      await page.goto(`/packages/${packageId}`);
      const cancel = page.getByRole("button", {
        name: `Cancel package ${packageId}`,
      });
      await expect(cancel).toBeVisible();
      if (writes) await expect(cancel).toBeEnabled();
      else await expect(cancel).toBeDisabled();

      await page.goto("/eim");
      await expect(
        page.getByRole("button", { name: "Export configuration data" }),
      ).toBeEnabled();
    });
  });
}

test.describe("Auditor", () => {
  test.use({ storageState: AUDITOR.session });

  test("sees only the audit logs", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/audit-logs$/);
    await expect(
      page.getByRole("navigation", { name: "Main" }).getByRole("link"),
    ).toHaveText(["Audit Logs"]);
    for (const path of ["/euiccs", `/euiccs/${EID}`, "/packages", "/eim"]) {
      await page.goto(path);
      await expect(page).toHaveURL(/\/audit-logs$/);
    }
  });
});

test.describe("Admin", () => {
  test("can queue eCOs, and reads the platform pages", async ({ page }) => {
    await page.goto(`/euiccs/${EID}`);
    await expect(
      page.getByRole("button", { name: "Manage eIMs" }),
    ).toBeEnabled();

    for (const [path, heading] of [
      ["/users", /^Users/],
      ["/single-sign-on", /^Single Sign-On/],
      ["/audit-logs", /^Audit Logs/],
      ["/profile", /^Profile/],
    ] as const) {
      await page.goto(path);
      await expect(
        page.getByRole("heading", { level: 1, name: heading }),
      ).toBeVisible();
      await assertNoA11yViolations(page, path);
    }
  });
});
