import { expect, test } from "@playwright/test";
import { adminToken, ensureProfileType } from "../api";
import { ROLES } from "../roles";

const PROFILE_TYPE = "e2e-roles-type";

test.beforeAll(async ({ request }) => {
  await ensureProfileType(request, await adminToken(request), PROFILE_TYPE);
});

for (const [name, role] of Object.entries(ROLES)) {
  test.describe(name, () => {
    test.use({ storageState: role.session });

    test("lands on the Dashboard, and cannot open Users", async ({ page }) => {
      await page.goto("/");

      await expect(page).toHaveURL(/\/dashboard$/);
      await expect(
        page.getByRole("heading", { level: 1, name: "Dashboard" }),
      ).toBeVisible();
      const links = page
        .getByRole("navigation", { name: "Main" })
        .getByRole("link");
      await expect(links).toHaveText(["Dashboard", "Profile Types"]);

      await page.goto("/users");
      await expect(page).toHaveURL(/\/dashboard$/);

      await page.goto("/profile");
      await expect(page.getByText(name, { exact: true })).toBeVisible();
    });

    test(`${role.roleId === 2 ? "reads" : "changes"} profile types`, async ({
      page,
    }) => {
      const writes = role.roleId !== 2;

      await page.goto("/profile-types");
      await expect(
        page.getByRole("link", { name: PROFILE_TYPE }),
      ).toBeVisible();
      await expect(page.getByRole("button", { name: "Create" })).toHaveCount(
        writes ? 1 : 0,
      );

      await page.goto(`/profile-types/${PROFILE_TYPE}`);
      await expect(page.getByText("ECIES Profile A")).toBeVisible();
      await expect(page.getByRole("button", { name: "Edit" })).toHaveCount(
        writes ? 1 : 0,
      );
      await expect(page.getByRole("button", { name: "Delete" })).toHaveCount(
        writes ? 1 : 0,
      );
    });
  });
}
